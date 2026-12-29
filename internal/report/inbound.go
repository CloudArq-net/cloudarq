package report

import (
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// Inbound hops. A grant to an AWS principal lets in whoever can act as
// that principal, and the classifier, which reads one grant, places one
// pinned to an account of the reader's as theirs. Who can act as the
// principal is followed here, after it: a role of the account a scan read
// is followed through the roles the scan lists, which say who can assume
// each, so a role that trusts a role an outsider can assume lets that
// outsider in, through it; a user of an account is followed no further,
// since no trust policy lets anyone become one; and every other principal,
// the account's root among them, a principal of an account or an
// organisation no scan read, and a role no scan lists, is not followed, so
// its population is moved to anyone, not known (ring.CallersNotFollowed),
// never left the reader's on what was not read.

// callers is what a placement is told of the roles a scan read, to follow
// a grant to one of them: each role by its ARN and by its name, which IAM
// keeps unique in an account whatever the case of its ASCII letters, the
// only letters a role name holds, and, once every
// role was answered without following any of them, whether someone
// outside the reader's company may assume each (reach). A nil callers is
// that of a policy read alone, which read no other role, so no grant to a
// role is followed; an answer re-marked read none either, and has only what
// the scan proved of its grant (proven).
type callers struct {
	byARN map[string]int
	// byName is each role by its name with its ASCII letters in lower
	// case (foldASCII), never by the toolchain's Unicode tables, -1 where
	// two roles of the bundle share it but for case, which IAM does not
	// let them, so which one a trust names is not known.
	byName map[string]int
	names  []string
	// reach is nil while the roles are answered the first time, each
	// grant to a role of the bundle taken as the reader's.
	reach []roleReach
	// proven are the terms of a grant re-marked that the scan followed to
	// the reader's own, and that still are theirs (provenYours).
	proven []int
}

// provenYours is the callers of one grant kept, as a re-mark follows it:
// the populations the scan placed as the reader's stand while the owners are
// the ones it was scanned with (same). Any other may open the role further
// on, which only the bundle shows: a No does where an Organization declared
// had made the account theirs, and a Yes where the id it gives says that the
// name the role is held to is another's.
func provenYours(kept []Population, same bool) *callers {
	c := &callers{}
	for _, p := range kept {
		if same && p.Place == ring.Yours.String() {
			c.proven = append(c.proven, p.Term)
		}
	}
	return c
}

// roleReach is what following the roles of a bundle found of one: whether
// someone outside the reader's company may assume it; and, where so, the
// role an outsider comes in by, whose own grants let them in, which is the
// role itself where its own do, and who can assume that one, as its
// answer says (assumedBy).
type roleReach struct {
	outside bool
	entry   int
	who     string
}

// notFollowed is why a population placed as the reader's was moved to
// anyone, not known: the role of the bundle it trusts that someone outside
// may assume, the role they come in by and who can assume that one; or the
// role it names that no read followed. The owners it is pinned to are the
// population's own, which it keeps.
type notFollowed struct {
	term             int
	role, entry, who string
	named            string
}

// accountReadFollowed is whether a grant to every principal of the account
// a scan read, its root or aws:PrincipalAccount alone, is followed to the
// reader's own: it is not. AWS lets any principal of the account whose own
// policies allow it use such a grant, and those policies are not read,
// users' and roles' alike, so who can act as them is not followed even
// where every role the scan lists is the reader's own and the list is
// whole. It is the one place that rule is written.
const accountReadFollowed = false

// following is the callers of a bundle's roles with the owners declared:
// every role answered once with no fix (Bundle.unfixed), each grant to a
// role of the bundle taken as the reader's, which says whose own grants let
// someone outside in and which roles of the bundle each trusts; then those
// followed (reachedFrom).
func (b Bundle) following(owners []byte) *callers {
	c := &callers{byARN: map[string]int{}, byName: map[string]int{}}
	for i, role := range b.Roles {
		c.byARN[role.Arn] = i
		name := foldASCII(role.Name)
		if _, twice := c.byName[name]; twice {
			c.byName[name] = -1
		} else {
			c.byName[name] = i
		}
		c.names = append(c.names, role.Name)
	}
	own, who, trusts := make([]bool, len(b.Roles)), make([]string, len(b.Roles)), make([][]int, len(b.Roles))
	for i, role := range b.Roles {
		a, p := b.unfixed(role, owners, c)
		v := a.bundled()
		own[i] = v.NotExact || v.Reaches && v.Outermost < ring.Yours
		who[i] = assumedBy(a)
		var through bool
		trusts[i], through = c.trusted(p, b.Account)
		own[i] = own[i] || through
	}
	c.reach = reachedFrom(own, who, trusts)
	return c
}

// trusted are the roles of the bundle a role's grants let in as the
// reader's, placed with every such grant taken as the reader's: those
// followed; and whether one lets in a service through a role of another
// account (ring.Population.Through), who makes which act is not read, so
// that a role trusting this one is not followed. A role not placed lets in
// none.
func (c *callers) trusted(p *placing, account string) (out []int, through bool) {
	if p == nil {
		return nil, false
	}
	for _, g := range p.placed {
		if g.grant == nil || g.issuer != aws.AWSPrincipalIssuer {
			continue
		}
		terms := g.grant.Admits.Terms()
		for _, pop := range g.placement.Populations {
			through = through || pop.Through != nil
			if pop.Place != ring.Yours {
				continue
			}
			if i, ok := c.roleNamed(terms[pop.Term], account); ok && !slices.Contains(out, i) {
				out = append(out, i)
			}
		}
	}
	return out, through
}

// reachedFrom is, for each of a bundle's roles, whether someone outside the
// reader's company may assume it: where its own grants let someone
// outside in (own), or it trusts a role so reached (trusts, by index).
// The roles are followed breadth first from those their own grants open,
// in the bundle's order, so a cycle ends, a role trusting itself adds no
// one, and each role reached names the nearest role an outsider comes in
// by, the first in the bundle's order among the nearest, and who can
// assume that one (who).
func reachedFrom(own []bool, who []string, trusts [][]int) []roleReach {
	out := make([]roleReach, len(own))
	trustedBy := make([][]int, len(own))
	for i, roles := range trusts {
		for _, j := range roles {
			trustedBy[j] = append(trustedBy[j], i)
		}
	}
	var queue []int
	for i := range own {
		if own[i] {
			out[i] = roleReach{outside: true, entry: i, who: who[i]}
			queue = append(queue, i)
		}
	}
	for len(queue) > 0 {
		j := queue[0]
		queue = queue[1:]
		for _, i := range trustedBy[j] {
			if !out[i].outside {
				out[i] = roleReach{outside: true, entry: out[j].entry, who: out[j].who}
				queue = append(queue, i)
			}
		}
	}
	return out
}

// assumedBy is who can assume a role, as its answer says, for a sentence
// that names the role: the outermost ring its grants reach outside the
// reader's own, with its verb, or else a line beside the rings that holds
// a grant; "" where neither holds one, as of an answer not known, whose
// sentence says so.
func assumedBy(a Answer) string {
	for _, r := range a.Rings {
		if r.Place == ring.Yours.String() {
			break
		}
		if len(r.GrantNumbers) > 0 {
			return lowered(r.Label) + " " + verbOf(r.State == ring.StateExact.String())
		}
	}
	for _, r := range a.Beside {
		if r.Place == ring.Service.String() {
			return "cloud services can"
		}
		return "SAML sign-ins can"
	}
	return ""
}

// follow is placement with each population of an AWS principal's grant it
// places as the reader's moved to anyone, not known
// (ring.Placement.NotFollowed), where whoever can act as the principal it
// is pinned to is not followed to the reader's own, and why for each.
// account is the account read, "" where nobody said. user is whether the
// grant's Principal is one user: no trust policy lets anyone become one, so
// let in by any name (aws.RestsOnAName) it is still its account's own.
func (c *callers) follow(g trust.Grant, placement ring.Placement, account string, user bool) (ring.Placement, []notFollowed) {
	if g.Issuer != aws.AWSPrincipalIssuer || user && aws.RestsOnAName(g) {
		return placement, nil
	}
	terms := g.Admits.Terms()
	var out []notFollowed
	for _, pop := range placement.Populations {
		// a service acting for the reader's Organization is no principal to
		// follow
		if pop.Place != ring.Yours || pop.Through != nil || c != nil && slices.Contains(c.proven, pop.Term) {
			continue
		}
		if why, followed := c.caller(terms[pop.Term], pop, account); !followed {
			why.term = pop.Term
			out = append(out, why)
		}
	}
	return placement.NotFollowed(func(pop ring.Population) bool {
		return pop.Place == ring.Yours && slices.ContainsFunc(out, func(w notFollowed) bool { return w.term == pop.Term })
	}), out
}

// caller is whether whoever can act as the principal a population placed
// as the reader's is pinned to is followed to the reader's own, and why
// not where it is not. A term with no aws:PrincipalArn lets in every
// principal of an account or an organisation (everyPrincipal); one with
// an exact ARN, the user, or the role, it names; one with any other ARN
// is not followed. A user is followed no further, a role of the account
// read that the scan lists is followed through the roles it lists, and
// every other role is not followed.
func (c *callers) caller(term eval.Term, pop ring.Population, account string) (notFollowed, bool) {
	why := notFollowed{}
	set, named := term[aws.PrincipalARNClaim]
	if !named {
		return why, everyPrincipal(pop, account)
	}
	shape := eval.ShapeOf(set)
	kind, _, name := identityOf(shape.Text)
	switch {
	case shape.Kind != eval.ShapeExact || kind == "":
		return why, false
	case kind == "user":
		return why, true
	}
	why.named = withoutControls(name)
	i, read := c.roleNamed(term, account)
	switch {
	case !read:
		return why, false
	case c.reach == nil || !c.reach[i].outside:
		return why, true
	}
	why.role, why.entry, why.who = withoutControls(c.names[i]), withoutControls(c.names[c.reach[i].entry]), c.reach[i].who
	return why, false
}

// everyPrincipal is whether a grant to every principal of an account or an
// organisation is followed to the reader's own: of the account read, as
// accountReadFollowed says; of any other, never, since no scan read its
// principals.
func everyPrincipal(pop ring.Population, account string) bool {
	if account == "" || slices.ContainsFunc(pop.Owners, func(o ring.Owner) bool { return o.Scope != ring.ScopeAccount || o.Value != account }) {
		return false
	}
	return accountReadFollowed
}

// roleNamed is the role of the bundle a term's exact aws:PrincipalArn
// names, where it is a role of the account read that the bundle lists: by
// its ARN, or by its name, which IAM keeps unique in the account
// whatever the case of its ASCII letters and its path.
func (c *callers) roleNamed(term eval.Term, account string) (int, bool) {
	shape := eval.ShapeOf(term[aws.PrincipalARNClaim])
	kind, in, name := identityOf(shape.Text)
	if c == nil || shape.Kind != eval.ShapeExact || kind != "role" || in != account {
		return 0, false
	}
	if i, ok := c.byARN[shape.Text]; ok {
		return i, true
	}
	i, ok := c.byName[foldASCII(name)]
	return i, ok && i >= 0
}

// identityOf is what an ARN names, as aws:PrincipalArn holds it: an IAM
// role, by its account and its name, the last segment of its path; an
// IAM user or a federated user's session, "user", which no trust policy
// lets anyone become; or "" for anything else, the account's root among
// them.
func identityOf(arn string) (kind, account, name string) {
	fields := strings.SplitN(arn, ":", 6)
	if len(fields) != 6 || fields[0] != "arn" {
		return "", "", ""
	}
	service, resource := fields[2], fields[5]
	switch {
	case service == "iam" && strings.HasPrefix(resource, "user/"), service == "sts" && strings.HasPrefix(resource, "federated-user/"):
		return "user", fields[4], ""
	case service == "iam" && strings.HasPrefix(resource, "role/"):
		return "role", fields[4], resource[strings.LastIndexByte(resource, '/')+1:]
	}
	return "", fields[4], ""
}

// notFollowedOf is why the population of term was moved to anyone, not
// known, as the grant's placement recorded it; ok is false for a
// population nothing moved.
func (p *placed) notFollowedOf(term int) (notFollowed, bool) {
	i := slices.IndexFunc(p.followed, func(w notFollowed) bool { return w.term == term })
	if i < 0 {
		return notFollowed{}, false
	}
	return p.followed[i], true
}

// words is why the population was not followed, as a clause after
// "Anyone could assume this role: ": the role of the bundle it trusts and
// who can assume that one; or the principal it trusts, a role named or
// every principal of the owners it is pinned to, named as a ring of the
// reader's own names them, by what makes each theirs and the vendor that
// publishes it (yoursNamed), and that who can act as it is not followed.
func (w notFollowed) words(p population) []Span {
	switch {
	case w.role != "" && w.who == "":
		return spans(Span{Text: "it trusts role "}, Span{Text: w.role, Mark: "code"}, Span{Text: ", and who can assume that role is not known."})
	case w.role != "" && w.entry == w.role:
		return spans(Span{Text: "it trusts role "}, Span{Text: w.role, Mark: "code"}, Span{Text: ", which " + w.who + " assume."})
	case w.role != "":
		return spans(Span{Text: "it trusts role "}, Span{Text: w.role, Mark: "code"}, Span{Text: ", which " + w.who + " assume through role "}, Span{Text: w.entry, Mark: "code"}, Span{Text: "."})
	}
	owners := yoursNamed([]population{p})
	if w.named != "" {
		s := spans(Span{Text: "it trusts role "}, Span{Text: w.named, Mark: "code"}, Span{Text: " of "})
		return append(append(s, owners...), Span{Text: "; who can assume that role is not followed."})
	}
	s := spans(Span{Text: "it trusts the principals of "})
	return append(append(s, owners...), Span{Text: "; who can act as them is not followed."})
}

// yoursNamed is the owners declared or recognised as the reader's that
// populations are pinned to, each once, as a ring of their own names them:
// one or two one by one, each followed by what makes it theirs and the
// vendor that publishes it, if one does; more, counted, as recognised too
// where one is (countedYours).
func yoursNamed(pops []population) []Span {
	var owners []named
	for _, p := range pops {
		for _, o := range p.Owners {
			name := ownerName(o)
			if !o.Declared || slices.ContainsFunc(owners, func(n named) bool { return n.name == name }) {
				continue
			}
			declared, recognised := p.grant.mine.marks(o, p.grant.facts)
			owners = append(owners, named{Owner: o, name: name, recognised: recognised && !declared, listed: p.grant.listed(o)})
		}
	}
	switch len(owners) {
	case 0:
		return nil
	case 1, 2:
		var s []Span
		for i, o := range listedFirst(owners) {
			if i > 0 {
				s = append(s, Span{Text: ", and "})
			}
			s = append(s, ownerSpan(o, "", false), Span{Text: ", " + yoursBy(o) + listedWords(o)})
		}
		return s
	}
	if slices.ContainsFunc(owners, func(o named) bool { return o.recognised }) {
		return spans(Span{Text: strconv.Itoa(len(owners)) + " owners declared or recognised as yours"})
	}
	return spans(Span{Text: strconv.Itoa(len(owners)) + " owners declared as yours"})
}

// principalsWords is why the populations of a ring of anyone are there,
// where each was moved as not followed and pinned to owners of the
// reader's, no role named: "it trusts the principals of" those owners, as
// yoursNamed names them, "; who can act as them is not followed"; ok is
// false where one is there for another reason or names a role.
func principalsWords(pops []population) ([]Span, bool) {
	for _, p := range pops {
		w, ok := p.grant.notFollowedOf(p.Term)
		if !ok || p.Basis != ring.CallersNotFollowed || w.role != "" || w.named != "" {
			return nil, false
		}
	}
	owners := yoursNamed(pops)
	if len(owners) == 0 {
		return nil, false
	}
	s := spans(Span{Text: "it trusts the principals of "})
	return append(append(s, owners...), Span{Text: "; who can act as them is not followed."}), true
}

// throughNamed is what a headline names a population moved as not
// followed by: the role of the bundle or the role named, or else the
// owners it is pinned to that are the reader's, a vendor's account with
// the vendor.
func throughNamed(w notFollowed, p population) string {
	switch {
	case w.role != "":
		return "role " + w.role
	case w.named != "":
		return "role " + w.named
	}
	var names []string
	for _, o := range p.Owners {
		if o.Declared {
			names = append(names, ownerName(o)+listedWords(named{Owner: o, listed: p.grant.listed(o)}))
		}
	}
	return strings.Join(names, ", ")
}

// through is what a headline names a ring of anyone through, where every
// population there was moved to it as not followed, and through one
// principal: the role of the bundle, the role named, or the owners it is
// pinned to; "" otherwise.
func (r row) through() string {
	said := ""
	for _, p := range r.populations() {
		w, ok := p.grant.notFollowedOf(p.Term)
		if !ok || p.Basis != ring.CallersNotFollowed {
			return ""
		}
		name := throughNamed(w, p)
		if name == "" || said != "" && said != name {
			return ""
		}
		said = name
	}
	return said
}
