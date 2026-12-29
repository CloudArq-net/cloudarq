package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/issuers/tenancy"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/registry"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// The budgets of the answer's shortest words: the headline, the five ring
// labels, the labels of the lines beside them, the question and a row's
// sentence are what a reader sees before anything else, so each is held to
// a count of words that reads at a glance.
const (
	headlineBudget   = 14
	ringLabelBudget  = 5
	lineLabelBudget  = 2
	questionBudget   = 4
	rowBudget        = 16
	emptyRingsBudget = 12
)

func words(s string) int { return len(strings.Fields(s)) }

// platformNames is every platform a sentence can name: each census entry's,
// as platformName reads it for an issuer the entry matches, with the names
// the registry gives that issuer, and AWS. Each is at most two words, which
// is what the budgets below are counted with.
func platformNames(t *testing.T) []string {
	t.Helper()
	names := []string{platformName(aws.AWSPrincipalIssuer, registry.Names{})}
	for _, e := range tenancy.All() {
		issuer := instanceOf(e)
		_, census := registry.Facts(issuer)
		if census.Entry != e.Name {
			t.Fatalf("%s: its instance %q reaches %q", e.Name, issuer, census.Entry)
		}
		names = append(names, platformName(issuer, census))
	}
	longest := ""
	for _, n := range names {
		if words(n) > 2 {
			t.Errorf("the platform %q is %d words; a ring's label has room for two", n, words(n))
		}
		if words(n) > words(longest) || words(n) == words(longest) && len(n) > len(longest) {
			longest = n
		}
	}
	if len(names) < 25 || words(longest) != 2 {
		t.Fatalf("%d platforms, the longest %q; the budgets would be counted with too little", len(names), longest)
	}
	return names
}

// instanceOf is an issuer the census entry matches: its issuer with every
// placeholder filled, by a GUID where the census records the tenant as one.
func instanceOf(e tenancy.Issuer) trust.IssuerRef {
	fill := "p"
	if e.TenantSyntax == "guid" {
		fill = "ffffffff-eeee-dddd-cccc-bbbbbbbbbbb0"
	}
	issuer := e.Issuer
	for strings.Contains(issuer, "<") {
		open := strings.Index(issuer, "<")
		issuer = issuer[:open] + fill + issuer[open+strings.Index(issuer[open:], ">")+1:]
	}
	if !strings.HasPrefix(issuer, "https://") {
		issuer = "https://" + issuer
	}
	return trust.IssuerRef(issuer)
}

// grantAt is a placed grant at one place, its populations of the given
// bases, each naming the owners given.
func grantAt(number int, issuer trust.IssuerRef, platform string, place ring.Place, state ring.State, owners []ring.Owner, bases ...ring.Basis) placed {
	p := ring.Placement{Outcome: ring.Placed, Places: []ring.Place{place}, State: state, Owners: owners}
	for i, b := range bases {
		p.Populations = append(p.Populations, ring.Population{Term: i, Place: place, State: state, Basis: b, Owners: owners})
	}
	return placed{number: number, issuer: issuer, platform: platform, placement: p}
}

// budgetRows is every row the words compose, filled with the longest
// values: every basis alone and mixed, one, two and several platforms,
// owners and providers and services, in both states, populations a grant
// lets in for certain beside ones it does not, owners of every kind
// together, and every ring empty. Each row is made the way the answer
// makes it, by rowOf, so its state is the one its populations give it.
func budgetRows(t *testing.T) []row {
	t.Helper()
	var longestPlatform string
	for _, n := range platformNames(t) {
		if words(n) > words(longestPlatform) || words(n) == words(longestPlatform) && len(n) > len(longestPlatform) {
			longestPlatform = n
		}
	}
	const issuer = trust.IssuerRef("https://a-long-issuer-host.example.com/with/a/tenant/path")
	repository := ring.Owner{Issuer: issuer, Namespace: ring.NamespaceGitHub, Scope: ring.ScopeRepository, Kind: ring.KindName, Value: "a-long-owner/a-long-repository"}
	enterprise := ring.Owner{Issuer: issuer, Namespace: ring.NamespaceGitHub, Scope: ring.ScopeEnterprise, Kind: ring.KindID, Value: "4200000000"}
	named := func(declared bool) []ring.Owner {
		r, e := repository, enterprise
		r.Declared, e.Declared = declared, declared
		return []ring.Owner{r, e}
	}
	provider := func(name string) ring.Owner {
		return ring.Owner{Issuer: "arn:aws:iam::123456789012:saml-provider/" + trust.IssuerRef(name), Namespace: ring.NamespaceSAML, Scope: ring.ScopeProvider, Value: "arn:aws:iam::123456789012:saml-provider/" + name, Declared: true}
	}
	service := func(name string) trust.IssuerRef { return trust.IssuerRef(aws.ServiceIssuerPrefix + name) }
	var rows []row
	for _, state := range []ring.State{ring.StateExact, ring.StateUnknown} {
		at := func(place ring.Place, grants ...placed) row { return rowOf(place, grants) }
		for _, b := range []ring.Basis{ring.IssuerNotSurveyed, ring.TokensWithoutAccount, ring.AccountNotVerified, ring.AnyIssuer, ring.PrincipalNotModelled} {
			rows = append(rows, at(ring.Anyone, grantAt(1, issuer, longestPlatform, ring.Anyone, state, nil, b)))
		}
		rows = append(rows,
			at(ring.Anyone, grantAt(1, issuer, longestPlatform, ring.Anyone, state, nil, ring.IssuerNotSurveyed, ring.AnyIssuer)),
			at(ring.Anyone, grantAt(10, issuer, longestPlatform, ring.Anyone, state, nil, ring.IssuerNotSurveyed), grantAt(11, "https://another.example.com", longestPlatform, ring.Anyone, state, nil, ring.IssuerNotSurveyed)),
			at(ring.Anyone, grantAt(10, issuer, longestPlatform, ring.Anyone, state, nil, ring.IssuerNotSurveyed), grantAt(11, "https://another.example.com", longestPlatform, ring.Anyone, state, nil, ring.AccountNotVerified), grantAt(12, issuer, longestPlatform, ring.Anyone, state, nil, ring.PrincipalNotModelled)))
		for _, b := range []ring.Basis{ring.Unpinned, ring.OpenTenant, ring.TenancyNotRecorded, ring.UnreadConstraint, ring.MembershipNotVerified} {
			rows = append(rows, at(ring.Platform, grantAt(1, issuer, longestPlatform, ring.Platform, state, nil, b)))
		}
		rows = append(rows,
			at(ring.Platform, grantAt(1, issuer, longestPlatform, ring.Platform, state, nil, ring.Unpinned, ring.UnreadConstraint)),
			at(ring.Platform, grantAt(10, issuer, longestPlatform, ring.Platform, state, nil, ring.Unpinned), grantAt(11, issuer, longestPlatform, ring.Platform, state, nil, ring.UnreadConstraint)),
			at(ring.Platform, grantAt(1, issuer, longestPlatform, ring.Platform, state, nil, ring.Unpinned), grantAt(2, issuer, "HCP Terraform", ring.Platform, state, nil, ring.Unpinned)),
			at(ring.Platform, grantAt(1, issuer, longestPlatform, ring.Platform, state, nil, ring.Unpinned), grantAt(2, issuer, "HCP Terraform", ring.Platform, state, nil, ring.Unpinned), grantAt(3, issuer, "AWS", ring.Platform, state, nil, ring.Unpinned)))
		for _, declared := range []bool{false, true} {
			place := map[bool]ring.Place{false: ring.Outsider, true: ring.Yours}[declared]
			owners := named(declared)
			rows = append(rows,
				at(place, grantAt(1, issuer, longestPlatform, place, state, owners[:1], ring.Pinned)),
				at(place, grantAt(1, issuer, longestPlatform, place, state, owners, ring.Pinned)),
				at(place, grantAt(1, issuer, longestPlatform, place, state, owners, ring.Pinned), grantAt(2, issuer, longestPlatform, place, state, []ring.Owner{func() ring.Owner { o := repository; o.Value += "-2"; o.Declared = declared; return o }()}, ring.Pinned)))
		}
		rows = append(rows,
			at(ring.People, grantAt(1, "arn:aws:iam::123456789012:saml-provider/AVeryLongProviderName", "", ring.People, state, []ring.Owner{provider("AVeryLongProviderName")}, ring.SAMLProvider)),
			at(ring.People, grantAt(1, "p1", "", ring.People, state, []ring.Owner{provider("One")}, ring.SAMLProvider), grantAt(2, "p2", "", ring.People, state, []ring.Owner{provider("Two")}, ring.SAMLProvider)))
	}
	rows = append(rows, mixedRows(t, issuer, longestPlatform, repository, enterprise)...)
	unknownRow := func(place ring.Place, grants ...placed) row {
		r := row{place: place, state: ring.StateUnknown}
		for i := range grants {
			r.grants = append(r.grants, &grants[i])
		}
		return r
	}
	rows = append(rows,
		unknownRow(ring.SAML, grantAt(1, "", "", ring.SAML, ring.StateUnknown, nil, ring.AccountSAMLProviders)),
		unknownRow(ring.SAML, grantAt(1, "arn:aws:iam::123456789012:saml-provider/AVeryLongProviderName", "", ring.SAML, ring.StateUnknown, []ring.Owner{provider("AVeryLongProviderName")}, ring.SAMLProvider)),
		unknownRow(ring.SAML, grantAt(1, "p1", "", ring.SAML, ring.StateUnknown, []ring.Owner{provider("One")}, ring.SAMLProvider), grantAt(2, "p2", "", ring.SAML, ring.StateUnknown, []ring.Owner{provider("Two")}, ring.SAMLProvider)),
		unknownRow(ring.Service, grantAt(1, "", "", ring.Service, ring.StateUnknown, nil, ring.AnyService)),
		unknownRow(ring.Service, grantAt(1, service("a-very-long-service-name.amazonaws.com"), "", ring.Service, ring.StateUnknown, nil, ring.ServicePrincipal)),
		unknownRow(ring.Service, grantAt(1, service("one.amazonaws.com"), "", ring.Service, ring.StateUnknown, nil, ring.ServicePrincipal), grantAt(2, service("two.amazonaws.com"), "", ring.Service, ring.StateUnknown, nil, ring.ServicePrincipal)))
	// a service that assumes a role for identities outside IAM names whom
	// it acts for, and every row of the table must fit
	for _, i := range aws.Intermediaries() {
		rows = append(rows, unknownRow(ring.Service, grantAt(1, service(i.Service), "", ring.Service, ring.StateUnknown, nil, ring.ServiceIntermediary)))
	}
	// a grant of two terms, one pinned and one open, lands at the platform
	// and is worded by its term there: the reader of another dialect than
	// AWS's gives a grant several terms, where AWS's gives one
	twoTerms := grantAt(1, issuer, longestPlatform, ring.Platform, ring.StateExact, nil, ring.Unpinned)
	twoTerms.placement.Populations = append(twoTerms.placement.Populations, ring.Population{Term: 1, Place: ring.Outsider, State: ring.StateExact, Basis: ring.Pinned, Owners: named(false)[:1]})
	rows = append(rows, row{place: ring.Platform, state: ring.StateExact, grants: []*placed{&twoTerms}})
	if s := plain(rowWords(rows[len(rows)-1])); s != "Anyone on "+longestPlatform+" can assume this role; no condition confines its tokens to one owner." {
		t.Errorf("a grant of a pinned and an open term is worded %q", s)
	}
	for place := ring.Anyone; place <= ring.People; place++ {
		rows = append(rows, row{place: place, state: ring.StateExact})
	}
	return rows
}

// mixedRows are the rows whose populations differ: every split of up to
// six platforms, and of up to five owners of every kind, into those a grant
// lets in for certain and those it does not, and an Anyone row whose
// certain reason and unknown one differ. The owners are the longest a
// sentence names: a declared and an undeclared owner by name, and a
// repository and an enterprise, which cannot be declared and take two
// words each.
func mixedRows(t *testing.T, issuer trust.IssuerRef, longestPlatform string, repository, enterprise ring.Owner) []row {
	t.Helper()
	var rows []row
	stateOf := func(i, sure int) ring.State {
		if i < sure {
			return ring.StateExact
		}
		return ring.StateUnknown
	}
	for n := 1; n <= 6; n++ {
		for sure := 0; sure <= n; sure++ {
			var grants []placed
			for i := range n {
				platform := "Platform " + string(rune('A'+i))
				grants = append(grants, grantAt(i+1, trust.IssuerRef("https://p"+strconv.Itoa(i)+".example.com"), platform, ring.Platform, stateOf(i, sure), nil, ring.Unpinned))
			}
			rows = append(rows, rowOf(ring.Platform, grants))
		}
	}
	// the kinds of owner: 0 undeclared, 1 a repository, 2 an enterprise, 3
	// declared, each spelled apart by its position
	kinds := func(kind, i int) ring.Owner {
		o := ring.Owner{Issuer: issuer, Namespace: ring.NamespaceGitHub, Scope: ring.ScopeOwner, Kind: ring.KindName, Value: "a-long-owner-name-" + strconv.Itoa(i)}
		switch kind {
		case 1:
			o = repository
			o.Value += "-" + strconv.Itoa(i)
		case 2:
			o = enterprise
			o.Value += strconv.Itoa(i)
		case 3:
			o.Declared = true
		}
		return o
	}
	examined := 0
	for n := 1; n <= 5; n++ {
		combinations := 1
		for range n {
			combinations *= 4
		}
		for c := range combinations {
			var owners []ring.Owner
			undeclared := false
			for i, code := 0, c; i < n; i, code = i+1, code/4 {
				owners = append(owners, kinds(code%4, i))
				undeclared = undeclared || code%4 != 3
			}
			for sure := 0; sure <= n; sure++ {
				var outside, yours []placed
				for i, o := range owners {
					outside = append(outside, grantAt(i+1, issuer, longestPlatform, ring.Outsider, stateOf(i, sure), []ring.Owner{o}, ring.Pinned))
					declared := o
					declared.Declared = true
					yours = append(yours, grantAt(i+1, issuer, longestPlatform, ring.Yours, stateOf(i, sure), []ring.Owner{declared}, ring.Pinned))
				}
				// an outsider's population always names an owner nobody
				// declared, or it would be the user's own
				if undeclared {
					rows = append(rows, rowOf(ring.Outsider, outside))
				}
				rows = append(rows, rowOf(ring.Yours, yours))
				examined++
			}
		}
	}
	if examined < 1000 {
		t.Fatalf("%d owner mixes built; the budgets would be held over too few", examined)
	}
	rows = append(rows, rowOf(ring.Anyone, []placed{
		grantAt(1, issuer, longestPlatform, ring.Anyone, ring.StateExact, nil, ring.TokensWithoutAccount),
		grantAt(2, "https://another.example.com", longestPlatform, ring.Anyone, ring.StateUnknown, nil, ring.IssuerNotSurveyed),
	}))
	return rows
}

// TestTheWordBudgets holds every template to its budget, filled with the
// longest platform name the census gives and the longest owners, providers
// and services a sentence can name, in every state and with every line
// beside the rings: the headline with its clause, a ring's label, a line's
// label, a row's sentence, and the sentence for an empty set of rings.
func TestTheWordBudgets(t *testing.T) {
	rows := budgetRows(t)
	questions := 0
	byPlace := map[ring.Place][]row{}
	for _, r := range rows {
		byPlace[r.place] = append(byPlace[r.place], r)
		budget := ringLabelBudget
		if !r.place.Ring() {
			budget = lineLabelBudget
		}
		if l := label(r); words(l) > budget {
			t.Errorf("%s: the label %q is %d words, over %d", r.place, l, words(l), budget)
		}
		if s := plain(rowWords(r)); words(s) > rowBudget || s == "" || strings.Contains(" "+strings.ToLower(s)+" ", " only ") {
			t.Errorf("%s %s: the sentence %q is %d words, over %d, or says only", r.place, r.state, s, words(s), rowBudget)
		}
		for _, o := range r.questions() {
			questions++
			if q := plain(questionWords(o)); words(q) > questionBudget {
				t.Errorf("%s: the question %q is %d words, over %d", r.place, q, words(q), questionBudget)
			}
		}
	}
	// the headline: every outermost ring reached, with every set of lines
	// beside it; every set of lines alone; every ring of the user's own
	// whose place is not established; and nothing at all
	lineSets := [][]row{nil}
	for _, saml := range byPlace[ring.SAML] {
		lineSets = append(lineSets, []row{saml})
		for _, service := range byPlace[ring.Service] {
			lineSets = append(lineSets, []row{saml, service})
		}
	}
	for _, service := range byPlace[ring.Service] {
		lineSets = append(lineSets, []row{service})
	}
	empty := func() []row {
		out := make([]row, 0, 5)
		for place := ring.Anyone; place <= ring.People; place++ {
			out = append(out, row{place: place, state: ring.StateExact})
		}
		return out
	}
	headlines := 0
	check := func(rings, lines []row) string {
		h := plain(headline(rings, lines, nil))
		budget := headlineBudget
		if h == "Nothing outside your company can assume this role." {
			budget = emptyRingsBudget
		}
		if words(h) > budget || strings.Contains(" "+strings.ToLower(h)+" ", " only ") {
			t.Errorf("the headline %q is %d words, over %d, or says only", h, words(h), budget)
		}
		// every line beside the rings is named: by its class beside a ring,
		// by its own population when it is the headline's whole subject
		for _, l := range lines {
			class := map[ring.Place]string{ring.SAML: "SAML", ring.Service: "cloud service"}[l.place]
			if !strings.Contains(h, class) && !strings.HasPrefix(h, rowWords(l)[0].Text) {
				t.Errorf("the headline %q omits the line %s", h, l.place)
			}
		}
		headlines++
		return h
	}
	for _, lines := range lineSets {
		for _, place := range []ring.Place{ring.Anyone, ring.Platform, ring.Outsider} {
			for _, r := range byPlace[place] {
				if len(r.grants) == 0 {
					continue
				}
				rings := empty()
				rings[place] = r
				check(rings, lines)
			}
		}
		check(empty(), lines)
	}
	for _, place := range []ring.Place{ring.Yours, ring.People} {
		for _, r := range byPlace[place] {
			rings := empty()
			rings[place] = r
			check(rings, nil)
		}
	}
	if h := check(empty(), nil); h != "Nothing outside your company can assume this role." {
		t.Errorf("no ring and no line reached: %q", h)
	}
	if h := plain(noStatementWords()); words(h) > headlineBudget {
		t.Errorf("the headline of a document with no statement %q is %d words, over %d", h, words(h), headlineBudget)
	}
	for place := ring.Anyone; place <= ring.Service; place++ {
		reached := 0
		for _, r := range byPlace[place] {
			if len(r.grants) > 0 {
				reached++
			}
		}
		if reached == 0 {
			t.Errorf("no row at %s holds a grant; its sentences went uncounted", place)
		}
	}
	if headlines < 150 || questions < 100 {
		t.Fatalf("%d headlines and %d questions counted; the budgets were held over too little", headlines, questions)
	}
	t.Logf("%d rows, %d headlines and %d questions within their budgets", len(rows), headlines, questions)
}

// TestNoRepositoryWordsHoldTheCensus holds the sentence a grant no token
// GitHub mints satisfies ends with to the census it rests on: the one entry
// that gives a repository's characters is GitHub's, and they are ASCII
// letters, digits, dots, hyphens and underscores, so a * and a ? are not
// among them.
func TestNoRepositoryWordsHoldTheCensus(t *testing.T) {
	var giving []string
	for _, e := range tenancy.All() {
		if len(e.RepositoryNameCharacters) == 0 {
			continue
		}
		giving = append(giving, e.Name)
		if e.Platform != "GitHub" || !slices.Equal(e.RepositoryNameCharacters, []string{"A-Z", "a-z", "0-9", ".", "-", "_"}) {
			t.Errorf("%s, on %q, gives a repository's characters as %q, which the sentence %q does not say", e.Name, e.Platform, e.RepositoryNameCharacters, noRepositoryWords)
		}
	}
	if !slices.Equal(giving, []string{"GitHub Actions"}) {
		t.Errorf("the entries that give a repository's characters are %q, where the sentence names GitHub's alone", giving)
	}
}

// TestAServiceGrantActsForWhoeverCanMakeItAct: an unconstrained grant to a
// service admits the service, acting for whoever can make it act, which is
// who a service's grant lets in: no service issues a token, so no sentence
// says the grant admits every identity a service issues one to. The phrase
// is marked beyond on an Allow, as every unconstrained identity is, since
// nothing read bounds who can make the service act; a Deny's is not marked,
// and a statement whose effect could not be read says it may admit. Its
// caption says who can make the service act is not read, never that the set
// is known exactly or that no construct went unevaluated: who can make the
// service act is the construct nobody evaluated. The sweep asks every trust
// policy of testdata's policies, grants and rings, and counts what it asked.
func TestAServiceGrantActsForWhoeverCanMakeItAct(t *testing.T) {
	read := func(path string) []byte {
		raw, err := os.ReadFile(filepath.Join(testdata, path))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	one := func(effect, service string) []byte {
		return policyOf(`{"Sid":"OneService","Effect":"` + effect + `","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole"}`)
	}
	const (
		notRead = "Who can make the service act, or receives its session, is not read: who gets in through it is not known."
		aDeny   = "A Deny subtracts from what the Allow statements admit; it admits nobody by itself."
	)
	cases := []struct {
		name, sid string
		doc       []byte
		want      string
		mark      string
		caption   string
	}{
		{"policy 11", "ServicePrincipal", read("policies/11-principal-shapes.json"), "This role admits ec2.amazonaws.com, acting for whoever can make it act: no condition constrains this statement.", "beyond", notRead},
		{"policy 22", "DenyTheCognitoService", read("policies/22-service-and-federated-share-a-host.json"), "This role refuses cognito-identity.amazonaws.com, acting for whoever can make it act: no condition constrains this statement.", "", aDeny},
		{"ring 21", "ServiceAssumes", read("rings/21-service-without-source-account/aws.json"), "This role admits sns.amazonaws.com, acting for whoever can make it act: no condition constrains this statement.", "beyond", notRead},
		{"a service the table lists", "OneService", one("Allow", "RolesAnywhere.amazonaws.com"), "This role admits rolesanywhere.amazonaws.com, acting for whoever can make it act: no condition constrains this statement.", "beyond", notRead},
		{"an effect not read", "OneService", one("Maybe", "sns.amazonaws.com"), "This statement, whose effect could not be read, may admit sns.amazonaws.com, acting for whoever can make it act: no condition constrains this statement.", "", notRead},
	}
	for _, c := range cases {
		a := AnswerOf(c.doc)
		i := slices.IndexFunc(a.Grants, func(g Grant) bool { return g.Sid == c.sid })
		if i < 0 {
			t.Fatalf("%s: no grant of %s", c.name, c.sid)
		}
		g := a.Grants[i]
		if g.Sentence != c.want || len(g.Spans) != 3 || g.Spans[1].Mark != c.mark {
			t.Errorf("%s: %q, the phrase marked %q; want %q, marked %q", c.name, g.Sentence, g.Spans[min(1, len(g.Spans)-1)].Mark, c.want, c.mark)
		}
		if g.Caption != c.caption {
			t.Errorf("%s: captioned %q, want %q", c.name, g.Caption, c.caption)
		}
	}
	docs := corpus(t)
	for _, name := range ringsCases(t) {
		docs[name], _ = ringsCase(t, name)
	}
	examined := 0
	for name, doc := range docs {
		for _, g := range AnswerOf(doc).Grants {
			if !strings.HasPrefix(g.Issuer, aws.ServiceIssuerPrefix) {
				continue
			}
			examined++
			unconstrained := g.Top && g.Exact && !g.Empty
			if strings.Contains(g.Sentence, "issues a token") || unconstrained && !strings.Contains(g.Sentence, ", acting for whoever can make it act: ") {
				t.Errorf("%s: grant %d on %s says %q", name, g.Number, g.Issuer, g.Sentence)
			}
			if strings.Contains(g.Caption, "known exactly") || strings.Contains(g.Caption, "no construct went unevaluated") {
				t.Errorf("%s: grant %d on %s says %q and is captioned %q", name, g.Number, g.Issuer, g.Sentence, g.Caption)
			}
		}
	}
	// the policies and grants hold two service grants and the rings cases
	// sixteen; fewer than that and the sweep has lost its inputs
	if examined < 18 {
		t.Fatalf("%d service grants examined; the sweep held over too little", examined)
	}
	t.Logf("%d service grants examined", examined)
}

// TestTheRefusalsAreWorded: every reason a declared line is refused has
// words of its own, and a reason this version does not know says so.
func TestTheRefusalsAreWorded(t *testing.T) {
	seen := map[string]bool{}
	for r := ring.NotUTF8; r <= ring.NotATerraformOrganization; r++ {
		refusals := []ring.Refusal{{Reason: r}}
		if r == ring.NoOwner {
			// A line with no owner is offered its namespace's forms, so
			// every namespace that declares owners by name needs words.
			refusals = nil
			for _, n := range ring.NamespacesByName() {
				refusals = append(refusals, ring.Refusal{Reason: r, Namespace: n})
			}
			if len(refusals) < 2 {
				t.Fatalf("%d namespaces declare owners by name; github and terraform do", len(refusals))
			}
		}
		for _, refusal := range refusals {
			w := refusalWords(refusal)
			if w == "" || strings.HasSuffix(w, ": ") || seen[w] || strings.Contains(w, "does not know") {
				t.Errorf("%s in %q is worded %q", r, refusal.Namespace, w)
			}
			seen[w] = true
		}
	}
	if w := refusalWords(ring.Refusal{Reason: ring.Reason(99)}); w != "not read, for a reason this version does not know: reason(99)" {
		t.Errorf("an unknown reason is worded %q", w)
	}
}

// TestEachNamespaceIsOfferedItsOwnForms: a line refused in a namespace that
// declares owners by name is offered that namespace's forms alone, and
// every sentence that offers terraform says the organizations it holds are
// those at app.terraform.io. A name refused under terraform or github is
// told the rule it broke, whichever character broke it, in the characters
// the census says a name there holds. The owners whose claims are
// not read are GitLab's and Buildkite's, no longer HCP Terraform's.
func TestEachNamespaceIsOfferedItsOwnForms(t *testing.T) {
	const notAName = "not the name of an organization at app.terraform.io: declare the name alone, as terraform:acme, holding only A-Z, a-z, 0-9, - and _"
	const notAnOwner = "not a GitHub owner: a name holding only A-Z, a-z, 0-9, - and _, a name@id or @id, where the id is a number"
	for _, c := range []struct{ line, want string }{
		{"github:", "no owner: declare it as github:acme, github:acme@123456 or github:@123456"},
		{"terraform:", "no owner: declare an organization at app.terraform.io by its name, as terraform:acme"},
		{"terraform: acme", notAName},
		{"terraform:\u00e4cme", notAName},
		{"terraform:acme:project:Default Project", notAName},
		{"terraform:acme@org-AbC123", notAName},
		{"terraform:acme/prod", notAName},
		{"terraform:acme*", notAName},
		{"terraform:acme.corp", notAName},
		{"github:acme.corp", notAnOwner},
		{"github:octo-*", notAnOwner},
		{"github:acme@12a", notAnOwner},
		{"acme", "no namespace: declare an owner as github:acme, aws:111122223333, saml:<provider ARN>, issuer:<issuer URL>, or terraform:acme for an organization at app.terraform.io"},
		{"bitbucket:acme", "not a namespace owners are declared in: github, terraform, aws, saml or issuer"},
		{"gitlab:acme", "owners on GitLab and Buildkite cannot be declared: their claims are not read"},
	} {
		if got := OwnerRefused(c.line); got != c.want {
			t.Errorf("%q is refused with\n %q\nwant\n %q", c.line, got, c.want)
		}
	}
}

// TestTheHeadlineCountsWhatTheLabelCounts: when the platform ring is the
// outermost reached, the headline and the ring's label on the same first
// screen count the same platforms. A ring holding platforms a grant lets in
// for certain beside platforms it does not is headed by a range, from the
// certain ones, of which "can" is said, to the label's count, whose excess
// is marked unknown; a ring no platform of which is let in for certain is
// said not ruled out, by its label; any other is headed by its label.
func TestTheHeadlineCountsWhatTheLabelCounts(t *testing.T) {
	empty := func() []row {
		out := make([]row, 0, 5)
		for place := ring.Anyone; place <= ring.People; place++ {
			out = append(out, row{place: place, state: ring.StateExact})
		}
		return out
	}
	mixed := 0
	for _, r := range budgetRows(t) {
		if r.place != ring.Platform || len(r.grants) == 0 {
			continue
		}
		rings := empty()
		rings[ring.Platform] = r
		h := headline(rings, nil, nil)
		sure := map[string]bool{}
		all := map[string]bool{}
		for _, p := range r.populations() {
			all[p.grant.platform] = true
			sure[p.grant.platform] = sure[p.grant.platform] || p.State == ring.StateExact
		}
		certain := 0
		for _, s := range sure {
			if s {
				certain++
			}
		}
		l := label(r)
		if certain == 0 {
			// not ruled out, the label continuing the sentence after a colon
			if want := "Not ruled out: " + strings.ToLower(l[:1]) + l[1:] + "."; plain(h) != want {
				t.Errorf("%d platforms, none of them certain: the headline %q, not %q", len(all), plain(h), want)
			}
			continue
		}
		if certain == len(all) {
			if !strings.HasPrefix(plain(h), l+" ") {
				t.Errorf("%d platforms, %d of them certain: the headline %q is not headed by the label %q", len(all), certain, plain(h), l)
			}
			continue
		}
		mixed++
		upper := "-" + strconv.Itoa(len(all))
		if l != "Anyone on "+strconv.Itoa(len(all))+" platforms" || !strings.HasPrefix(plain(h), "Anyone on "+strconv.Itoa(certain)+upper+" platforms can assume this role") {
			t.Errorf("%d platforms, %d of them certain: the headline %q does not count what the label %q counts", len(all), certain, plain(h), l)
			continue
		}
		if i := slices.IndexFunc(h, func(s Span) bool { return s.Text == upper }); i < 0 || h[i].Mark != "unknown" {
			t.Errorf("%d platforms, %d of them certain: the uncertain count is not marked unknown in %+v", len(all), certain, h)
		}
	}
	if mixed < 10 {
		t.Fatalf("%d platform rings mixed certain and uncertain platforms; the headline was held over too few", mixed)
	}
}

// TestAnUnknownRingIsHeadedAsNotRuledOut: a ring reached by no population
// let in for certain heads the answer with what the engine could not rule
// out, never with who could assume the role: "Not ruled out: anyone on
// GitHub." The opening carries the unknown mark, so the state shows before
// the ring is named, and the ring keeps the mark its population takes. A
// line beside the rings that holds a grant follows as what can assume the
// role, named and marked as it is beside a ring reached for certain: "Not
// ruled out: anyone; SAML and cloud services can assume it." Every ring
// reached for certain keeps "can".
func TestAnUnknownRingIsHeadedAsNotRuledOut(t *testing.T) {
	rows := budgetRows(t)
	var saml, one, several *row
	for i, r := range rows {
		switch {
		case len(r.grants) == 0:
		case r.place == ring.SAML && saml == nil:
			saml = &rows[i]
		case r.place == ring.Service && r.oneService() && one == nil:
			one = &rows[i]
		case r.place == ring.Service && !r.oneService() && several == nil:
			several = &rows[i]
		}
	}
	if saml == nil || one == nil || several == nil {
		t.Fatal("budgetRows holds no SAML line, no line of one service or none of several")
	}
	lineSets := []struct {
		lines []row
		who   string
	}{
		{nil, ""},
		{[]row{*saml}, "SAML sign-ins"},
		{[]row{*one}, "a cloud service"},
		{[]row{*several}, "cloud services"},
		{[]row{*saml, *one}, "SAML and cloud services"},
		{[]row{*saml, *several}, "SAML and cloud services"},
	}
	empty := func() []row {
		out := make([]row, 0, 5)
		for place := ring.Anyone; place <= ring.People; place++ {
			out = append(out, row{place: place, state: ring.StateExact})
		}
		return out
	}
	unknown, beside, certain := 0, 0, 0
	for _, r := range rows {
		if !r.place.Ring() || r.place == ring.People || len(r.grants) == 0 {
			continue
		}
		sets := lineSets
		if r.place == ring.Yours {
			// a line beside the rings heads the answer before a ring of the
			// user's own
			sets = lineSets[:1]
		}
		for _, set := range sets {
			rings := empty()
			rings[r.place] = r
			h := headline(rings, set.lines, nil)
			if r.state == ring.StateExact {
				if s := plain(h); strings.HasPrefix(s, "Not ruled out") || !strings.Contains(s, " can assume this role") {
					t.Errorf("%s reached for certain, beside %q: the headline %q", r.place, set.who, s)
				}
				certain++
				continue
			}
			l := label(r)
			subject := strings.ToLower(l[:1]) + l[1:]
			want := []Span{{Text: "Not ruled out", Mark: "unknown"}, {Text: ": "}, {Text: subject, Mark: "unknown"}, {Text: "."}}
			if set.who != "" {
				want = append(want[:3:3], Span{Text: "; "}, Span{Text: set.who, Mark: "unknown"}, Span{Text: " can assume it."})
			}
			if plain(h) != plain(want) {
				t.Errorf("%s not established, beside %q: the headline %q, want %q", r.place, set.who, plain(h), plain(want))
				continue
			}
			if !slices.Equal(h, want) {
				t.Errorf("%s not established, beside %q: the headline's marks %+v, want %+v", r.place, set.who, h, want)
			}
			unknown++
			if set.who != "" {
				beside++
			}
		}
	}
	if unknown < 1000 || beside < 1000 || certain < 1000 {
		t.Fatalf("%d headlines of a ring not established, %d of them beside a line, and %d of one reached for certain; the rule went unexamined", unknown, beside, certain)
	}
	t.Logf("%d headlines of a ring not established, %d of them beside a line, %d of one reached for certain", unknown, beside, certain)
}

// TestALineIsNamedOnceForHeadlineAndRow: when a line beside the rings is
// the whole of what the headline names, the headline names its population
// in exactly the words the line's own row leads with, for every population
// a line can hold: the face of "*", one provider or service, and several.
func TestALineIsNamedOnceForHeadlineAndRow(t *testing.T) {
	empty := make([]row, 0, 5)
	for place := ring.Anyone; place <= ring.People; place++ {
		empty = append(empty, row{place: place, state: ring.StateExact})
	}
	compared := 0
	for _, r := range budgetRows(t) {
		if r.place.Ring() {
			continue
		}
		h, own := headline(empty, []row{r}, nil), rowWords(r)
		if h[0].Text != own[0].Text || h[0].Mark != own[0].Mark {
			t.Errorf("%s: the headline names %+v, the row %+v", r.place, h[0], own[0])
		}
		compared++
	}
	if compared < 6 {
		t.Fatalf("%d lines compared; every population a line can hold was not", compared)
	}
}

// TestTheLongestRemarkIsMeasured: the remarks on recyclable owners have no
// budget of their own. Their longest line is measured, and logged, over
// every row the word budgets are held over with each owner there made
// recyclable, each row alone, and over the answers of every ring case and
// of the corpus, with their owners declared and without.
func TestTheLongestRemarkIsMeasured(t *testing.T) {
	type measure struct {
		lines   int
		longest string
	}
	take := func(m *measure, lines []string) {
		for _, l := range lines {
			m.lines++
			if words(l) > words(m.longest) || words(l) == words(m.longest) && len(l) > len(m.longest) {
				m.longest = l
			}
		}
	}
	var templates, answers measure
	for _, r := range budgetRows(t) {
		for i := range r.grants {
			p := &r.grants[i].placement
			p.Populations = slices.Clone(p.Populations)
			for j := range p.Populations {
				owners := slices.Clone(p.Populations[j].Owners)
				for k := range owners {
					owners[k].Recyclable = true
				}
				p.Populations[j].Owners = owners
			}
		}
		take(&templates, remarksOf([]row{r}))
	}
	docs := corpus(t)
	owners := map[string][]byte{}
	for _, c := range ringsCases(t) {
		doc, declared := ringsCase(t, c)
		docs[c] = doc
		owners[c] = declared
	}
	for name, doc := range docs {
		for _, declared := range [][]byte{nil, owners[name]} {
			var a struct {
				Remarks []string `json:"remarks"`
			}
			if err := json.Unmarshal(AdmitsFor(doc, declared), &a); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			take(&answers, a.Remarks)
		}
	}
	if templates.lines == 0 || answers.lines == 0 {
		t.Fatalf("%d remarks over the templates and %d over the answers; the measure examined too little", templates.lines, answers.lines)
	}
	t.Logf("%d remarks over the templates, the longest %d words: %q", templates.lines, words(templates.longest), templates.longest)
	t.Logf("%d remarks over the answers of %d documents, the longest %d words: %q", answers.lines, len(docs), words(answers.longest), answers.longest)
}

// orgPathsProbes are the shapes of a grant placed by the organisation its
// aws:PrincipalOrgPaths requires, by name, each with what it declares:
// one path under StringLike, the same beside an account pin, a list of
// whole paths, and the first with its organisation declared. Declared,
// the organisation is the reader's, and who can act as its principals is
// not read, so that grant is placed with anyone, not known, by what the
// path reads exactly.
var orgPathsProbes = []struct{ name, condition, owners string }{
	{"one path", `"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-aaaaaaaaaa/*"}`, ""},
	{"beside an account pin", `"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-aaaaaaaaaa/*"},"StringEquals":{"aws:PrincipalAccount":"111122223333"}`, ""},
	{"whole paths", `"ForAnyValue:StringEquals":{"aws:PrincipalOrgPaths":["o-aaaaaaaaaa/r-ab12/ou-ab12-11111111/","o-bbbbbbbbbb/r-cd34/"]}`, ""},
	{"declared", `"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-aaaaaaaaaa/*"}`, "aws:o-aaaaaaaaaa\n"},
}

// placedByPaths is the state a probe of orgPathsProbes is placed in:
// exact, and with its organisation declared not known, since who can act
// as the principals of the reader's organisation is not read.
func placedByPaths(owners string) string {
	if owners != "" {
		return "unknown"
	}
	return "exact"
}

func orgPathsPolicy(condition string) []byte {
	return []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole","Condition":{` + condition + `}}]}`)
}

// TestOrganisationPathsReadFromTheStatement holds the lines of a grant
// placed by its aws:PrincipalOrgPaths to what was read: the organisation,
// from the statement, and not the rest of the path, in one sentence; and
// neither line calls the set an upper bound, or who it admits not known,
// beside an exact place, or beside the probe declared, which is not known
// only for the callers of the principals it admits.
func TestOrganisationPathsReadFromTheStatement(t *testing.T) {
	for _, p := range orgPathsProbes {
		var a Answer
		if err := json.Unmarshal(AdmitsFor(orgPathsPolicy(p.condition), []byte(p.owners)), &a); err != nil {
			t.Fatalf("%s: %v", p.name, err)
		}
		i := slices.IndexFunc(a.Grants, func(g Grant) bool { return g.Issuer == string(aws.AWSPrincipalIssuer) })
		if i < 0 {
			t.Fatalf("%s: no grant on AWS principals", p.name)
		}
		g := a.Grants[i]
		if want := placedByPaths(p.owners); g.PlacementState != want {
			t.Fatalf("%s: placed %v %s, want %s", p.name, g.Placement, g.PlacementState, want)
		}
		s := g.Sentence
		if !strings.Contains(s, "o-aaaaaaaaaa") || !strings.Contains(s, "read from the statement") || !strings.Contains(s, "the rest of the path is not") || strings.Contains(s, ". ") {
			t.Errorf("%s: the sentence is %q", p.name, s)
		}
		for _, line := range []string{s, g.Caption} {
			if strings.Contains(line, "upper bound") || strings.Contains(line, "not evaluated") || strings.Contains(line, "is not known") {
				t.Errorf("%s: placed exactly and says %q", p.name, line)
			}
		}
	}
}

// TestRemarkReadsOrganisationPathsAsKept holds what Remark does with an
// answer that holds a condition on aws:PrincipalOrgPaths. The
// reading of the key is made once a statement, from its bytes, where the
// document is read; Remark reads no document, so each grant of AWS
// principals keeps the reading it was placed by (Grant.OrgPaths), and a
// re-mark places it again by that reading: whatever the owners declared
// now, the answer re-marked is the one the policy gives with them, never
// declined as one this build does not write.
func TestRemarkReadsOrganisationPathsAsKept(t *testing.T) {
	for _, p := range orgPathsProbes {
		kept := AdmitsFor(orgPathsPolicy(p.condition), []byte(p.owners))
		for _, now := range []string{p.owners, "", "aws:o-cccccccccc", "aws:o-aaaaaaaaaa"} {
			if got, want := Remark(kept, []byte(now), thisBuild, thisBuild), asPlacedAgain(AdmitsFor(orgPathsPolicy(p.condition), []byte(now))); !bytes.Equal(got, want) {
				t.Errorf("%s, declared now %q: re-marked otherwise than the policy reads\n got %s\nwant %s", p.name, now, got, want)
			}
		}
	}
}

// TestNoGrantPlacedExactByOrganisationPathsIsNotKnown holds the lines of a
// grant placed by its aws:PrincipalOrgPaths to its place: placed exactly,
// it says who it admits, so neither its sentence nor its caption says who
// it admits is not known. The corpus is read as written, and each case of
// testdata/rings and testdata/fixes with what it declares, and each probe
// of orgPathsProbes; of their grants, those on AWS principals whose terms
// hold aws:PrincipalOrgPaths are held.
func TestNoGrantPlacedExactByOrganisationPathsIsNotKnown(t *testing.T) {
	docs := map[string][2][]byte{}
	for path, doc := range corpus(t) {
		docs[path] = [2][]byte{doc}
	}
	for _, pattern := range []string{"fixes/*/aws.json", "rings/*/aws.json"} {
		paths, err := filepath.Glob(filepath.Join(testdata, pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths {
			doc, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			owners, _ := os.ReadFile(filepath.Join(filepath.Dir(p), "owners.txt"))
			docs[p] = [2][]byte{doc, owners}
		}
	}
	for _, p := range orgPathsProbes {
		docs[p.name] = [2][]byte{orgPathsPolicy(p.condition), []byte(p.owners)}
	}
	onPaths := func(g Grant) bool {
		return g.Issuer == string(aws.AWSPrincipalIssuer) && (slices.ContainsFunc(g.Terms, func(term []Claim) bool {
			return slices.ContainsFunc(term, func(c Claim) bool { return c.Claim == string(aws.OrgPathsClaim) })
		}) || slices.ContainsFunc(g.Unread, func(u string) bool { return strings.Contains(strings.ToLower(u), " "+string(aws.OrgPathsClaim)+" ") }))
	}
	exact := 0
	for name, d := range docs {
		var a Answer
		if err := json.Unmarshal(AdmitsFor(d[0], d[1]), &a); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, g := range a.Grants {
			if g.PlacementState != "exact" || !onPaths(g) {
				continue
			}
			exact++
			for _, line := range []string{g.Sentence, g.Caption} {
				if strings.Contains(line, "is not known") {
					t.Errorf("%s: grant %d is placed %v exactly by aws:PrincipalOrgPaths and says %q", name, g.Number, g.Placement, line)
				}
			}
		}
	}
	probesExact := 0
	for _, p := range orgPathsProbes {
		if placedByPaths(p.owners) == "exact" {
			probesExact++
		}
	}
	if exact < probesExact {
		t.Fatalf("%d grants placed exactly by aws:PrincipalOrgPaths; the test examined too little", exact)
	}
	t.Logf("%d grants placed exactly by aws:PrincipalOrgPaths", exact)
}

// awsPrincipalGrant is the grant on AWS principals of the answer to doc,
// with owners declared.
func awsPrincipalGrant(t *testing.T, name string, doc []byte, owners string) Grant {
	t.Helper()
	var a Answer
	if err := json.Unmarshal(AdmitsFor(doc, []byte(owners)), &a); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	i := slices.IndexFunc(a.Grants, func(g Grant) bool { return g.Issuer == string(aws.AWSPrincipalIssuer) })
	if i < 0 {
		t.Fatalf("%s: no grant on AWS principals", name)
	}
	return a.Grants[i]
}

// orgPathsUnsettled are statements beside whose one condition requiring an
// organisation stands another condition on aws:PrincipalOrgPaths that
// requires none the reading names: one it does not read, as ForAllValues
// or an operator with no set prefix, or one whose values name no
// organisation. Each may narrow who is admitted, or name another
// organisation, or match nothing.
var orgPathsUnsettled = []struct{ name, condition string }{
	{"ForAllValues beside", `"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-aaaaaaaaaa/*"},"ForAllValues:StringLike":{"aws:PrincipalOrgPaths":"o-bbbbbbbbbb/*"}`},
	{"a path that names no organisation beside", `"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-aaaaaaaaaa/*"},"ForAnyValue:StringEquals":{"aws:PrincipalOrgPaths":"r-ab12/ou-x/"}`},
	{"no set prefix beside", `"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-aaaaaaaaaa/*"},"StringLike":{"aws:PrincipalOrgPaths":"o-bbbbbbbbbb/*"}`},
	{"a * in the organisation's place beside", `"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-aaaaaaaaaa/*"},"ForAnyValue:StringEquals":{"aws:PrincipalOrgPaths":"*/r-ab12/"}`},
}

// TestTheOrganisationPathSentenceIsSaidOfWhatWasReadWhole: the sentence
// that names the organisation aws:PrincipalOrgPaths requires, and its
// caption, are said only where every condition on that key is one the
// reading reads and requires an organisation, and of a grant placed
// exactly, or placed so and moved to anyone because the organisation is
// the reader's and who can act as its principals is not read;
// otherwise the grant's ordinary words, an upper bound, are. A statement
// whose effect could not be read is placed unknown.
func TestTheOrganisationPathSentenceIsSaidOfWhatWasReadWhole(t *testing.T) {
	type doc struct {
		name string
		body []byte
	}
	var docs []doc
	for _, p := range orgPathsUnsettled {
		docs = append(docs, doc{p.name, orgPathsPolicy(p.condition)})
	}
	docs = append(docs, doc{"an effect not read", []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole","Condition":{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-aaaaaaaaaa/*"}},"Effect":"Allow"}]}`)})
	for _, d := range docs {
		g := awsPrincipalGrant(t, d.name, d.body, "")
		if strings.Contains(g.Sentence, pathWords) || g.Caption == pathCaption {
			t.Errorf("%s: placed %v %s, says %q, captioned %q", d.name, g.Placement, g.PlacementState, g.Sentence, g.Caption)
		}
		if !strings.Contains(g.Caption, "upper bound") {
			t.Errorf("%s: captioned %q, want the upper bound", d.name, g.Caption)
		}
	}
	for _, p := range orgPathsProbes {
		if g := awsPrincipalGrant(t, p.name, orgPathsPolicy(p.condition), p.owners); !strings.Contains(g.Sentence, pathWords) || g.PlacementState != placedByPaths(p.owners) {
			t.Errorf("%s: placed %v %s, says %q", p.name, g.Placement, g.PlacementState, g.Sentence)
		}
	}
}

// TestTwoOrganisationsOnAPathDoNotExcludeEachOther: a principal's paths may
// run through more than one organisation as far as the engine reads, so a
// condition requiring one organisation does not show that a principal of
// another, which a second condition may name, is not admitted: declared,
// that one leaves the grant unknown, never a named outsider exactly.
// Declared nowhere, the organisation required is a named outsider, exact.
func TestTwoOrganisationsOnAPathDoNotExcludeEachOther(t *testing.T) {
	const either = `"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-aaaaaaaaaa/*"},"ForAnyValue:StringEquals":{"aws:PrincipalOrgPaths":["o-bbbbbbbbbb/r-1/","o-cccccccccc/*"]}`
	for _, c := range []struct{ name, condition, owners, state string }{
		{"a second condition naming the organisation declared", either, "aws:o-bbbbbbbbbb", "unknown"},
		{"a second condition, nothing declared", either, "", "exact"},
	} {
		g := awsPrincipalGrant(t, c.name, orgPathsPolicy(c.condition), c.owners)
		if !slices.Equal(g.Placement, []string{"outsider"}) || g.PlacementState != c.state {
			t.Errorf("%s: placed %v %s, want outsider %s", c.name, g.Placement, g.PlacementState, c.state)
		}
	}
}

// ownerIDProbe is a statement trusting GitHub's issuer whose audience is
// sts.amazonaws.com and whose repository is acme/infra, with the
// conditions given beside them.
func ownerIDProbe(conditions string) []byte {
	return []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:repository":"acme/infra"` + conditions + `}}}]}`)
}

// TestARepositoryIsYoursOnlyBesideTheDeclaredOwnersID: a repository pinned
// by its name, beside a condition on repository_owner_id, is the declared
// owner's only where that condition holds the declared id alone. One that
// holds no such id leaves it a named outsider, exact; one that may hold it
// and others, or that was not read, leaves it in doubt: unknown.
func TestARepositoryIsYoursOnlyBesideTheDeclaredOwnersID(t *testing.T) {
	for _, c := range []struct {
		name         string
		doc          []byte
		place, state string
	}{
		{"another owner's id", ownerIDProbe(`,"token.actions.githubusercontent.com:repository_owner_id":"999"`), "outsider", "exact"},
		{"ids beginning 9", ownerIDProbe(`,"token.actions.githubusercontent.com:repository_owner_id":"9*"`), "outsider", "exact"},
		{"the declared id and others", ownerIDProbe(`,"token.actions.githubusercontent.com:repository_owner_id":"12345?"`), "outsider", "unknown"},
		{"a set operator not read", ownerIDProbe(`},"ForAnyValue:StringEquals":{"token.actions.githubusercontent.com:repository_owner_id":"999"`), "outsider", "unknown"},
		{"ignoring case, not read", ownerIDProbe(`},"StringEqualsIgnoreCase":{"token.actions.githubusercontent.com:repository_owner_id":"999"`), "outsider", "unknown"},
		{"the declared id", ownerIDProbe(`,"token.actions.githubusercontent.com:repository_owner_id":"123456"`), "yours", "exact"},
	} {
		var a Answer
		if err := json.Unmarshal(AdmitsFor(c.doc, []byte("github:acme@123456")), &a); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(a.Grants) != 1 {
			t.Fatalf("%s: %d grants", c.name, len(a.Grants))
		}
		if g := a.Grants[0]; !slices.Equal(g.Placement, []string{c.place}) || g.PlacementState != c.state {
			t.Errorf("%s: placed %v %s, want %s %s", c.name, g.Placement, g.PlacementState, c.place, c.state)
		}
	}
}

// TestOwnersThatMayBeOneAreCountedAlikeRecognisedOrDeclared: beside two
// declarations that may name one GitHub owner, a name with its id and the
// id alone, the account a scan read is said the same recognised as
// declared, but for the words that say which it is. How many owners are
// behind the row is not known, so they are counted by what bounds them,
// the declarations and the account recognised, never by the declarations
// alone, which a recognised account is not one of. The account is let in
// through a user of it, whom no trust policy lets anyone become, so it
// stays in the ring of yours beside the two: through its root, who can act
// as its principals is not read, and it would be in the ring of anyone.
func TestOwnersThatMayBeOneAreCountedAlikeRecognisedOrDeclared(t *testing.T) {
	policy := policyOf(
		`{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:repository_owner":["acme","acme"],"token.actions.githubusercontent.com:sub":["repo:acme/${aws:username}","repo:acme/*","repo:acme/*"]},"StringLike":{"token.actions.githubusercontent.com:sub":["repo:acme/*","repo:acme@123456/*"]}}}`,
		`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:user/alice"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalAccount":["111122223333","111122223333"],"aws:SourceAccount":["111122223333","111122223333"]}}}`)
	yours := slices.Index(ringOrder, "yours")
	for _, owners := range []string{"github:acme@123456\ngithub:@123456", "github:acme\ngithub:@123456"} {
		t.Run(strings.ReplaceAll(owners, "\n", " "), func(t *testing.T) {
			if got, want := ringsOf(t, AdmitsFor(policy, []byte(owners+"\naws:111122223333"))).Rings[yours].Sentence, "Up to 3 owners declared as yours can assume this role."; got != want {
				t.Errorf("declared:\n got  %q\n want %q", got, want)
			}
			recognised := admitsWith(nil, policy, []byte(owners), "111122223333", Bundle{Account: "111122223333"}.recognised())
			if got, want := ringsOf(t, recognised).Rings[yours].Sentence, "Up to 3 owners declared or recognised as yours can assume this role."; got != want {
				t.Errorf("recognised:\n got  %q\n want %q", got, want)
			}
			holdRecognising(t, policy, "111122223333", owners)
		})
	}
}

// exactSaysSoShapes are the declarations each document of the corpus is
// read beside, besides its own and each issuer it names: none, an owner by
// name, by id, by both, and an account, so that a place a declaration makes
// exact is held as well as one it leaves so.
var exactSaysSoShapes = []string{"", "github:acme", "github:@123456", "github:acme@123456", "aws:111122223333"}

// TestNoGrantPlacedExactSaysWhoItAdmitsIsNotKnown holds the lines of every
// grant placed exactly to its place: the ring says who it admits, read
// from what the statement writes, so neither its sentence nor its caption
// says that is not known. The corpus is every AWS document under testdata,
// each case of testdata/answers, testdata/rings and testdata/fixes, and
// the escapes, each read beside its own declaration, each of
// exactSaysSoShapes and each issuer it names; every Google Cloud provider
// and Entra credential under testdata, and providers whose audience is not
// derived, read beside the same; and every answer the command's goldens
// and this package's hold, as written.
func TestNoGrantPlacedExactSaysWhoItAdmitsIsNotKnown(t *testing.T) {
	says := func(name string, g Grant) {
		if g.PlacementState != "exact" {
			return
		}
		for _, line := range []string{g.Sentence, g.Caption} {
			if strings.Contains(line, "is not known") {
				t.Errorf("%s: grant %d is placed %v exactly and says %q", name, g.Number, g.Placement, line)
			}
		}
	}
	docs := map[string][2][]byte{}
	for path, doc := range corpus(t) {
		docs[path] = [2][]byte{doc}
	}
	escaped, err := os.ReadFile(escapes)
	if err != nil {
		t.Fatal(err)
	}
	docs[escapes] = [2][]byte{escaped}
	for _, pattern := range []string{"fixes/*/aws.json", "rings/*/aws.json"} {
		paths, err := filepath.Glob(filepath.Join(testdata, pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths {
			doc, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			owners, _ := os.ReadFile(filepath.Join(filepath.Dir(p), "owners.txt"))
			docs[p] = [2][]byte{doc, owners}
		}
	}
	exact := 0
	for name, d := range docs {
		shapes := append([]string{string(d[1])}, exactSaysSoShapes...)
		var a Answer
		if err := json.Unmarshal(AdmitsFor(d[0], nil), &a); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, g := range a.Grants {
			if strings.HasPrefix(g.Issuer, "https://") {
				shapes = append(shapes, "issuer:"+g.Issuer)
			}
		}
		for _, owners := range shapes {
			var a Answer
			if err := json.Unmarshal(AdmitsFor(d[0], []byte(owners)), &a); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			for _, g := range a.Grants {
				if g.PlacementState == "exact" {
					exact++
				}
				says(name+" beside "+strconv.Quote(owners), g)
			}
		}
	}
	// the doors: every Google Cloud provider and every Entra credential
	// under testdata, and a provider of each place whose audience is not
	// derived, which is all it leaves unread, each beside the same shapes
	// and each issuer it names
	gcp := func(doc, owners []byte) []Grant { return GCPAnswerFor(doc, owners).Grants }
	azure := func(doc, owners []byte) []Grant { return AzureAnswerFor(doc, owners).Grants }
	type door struct {
		doc    []byte
		answer func(doc, owners []byte) []Grant
	}
	doors := map[string]door{}
	for pattern, answer := range map[string]func(doc, owners []byte) []Grant{"providers/*.json": gcp, "credentials/*.json": azure} {
		paths, err := filepath.Glob(filepath.Join(testdata, pattern))
		if err != nil {
			t.Fatal(err)
		}
		if len(paths) < 20 {
			t.Fatalf("%d documents match %s; the test would examine too little", len(paths), pattern)
		}
		for _, p := range paths {
			doc, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			doors[p] = door{doc, answer}
		}
	}
	provider := func(issuer, condition string) []byte {
		s := `{"attributeMapping":{"google.subject":"assertion.sub"},"oidc":{"issuerUri":"` + issuer + `","allowedAudiences":[]}`
		if condition != "" {
			s += `,"attributeCondition":"` + condition + `"`
		}
		return []byte(s + `}`)
	}
	for name, doc := range map[string][]byte{
		"a provider of GitHub's, its audience not derived":                    provider("https://token.actions.githubusercontent.com", ""),
		"a provider of an enterprise's, its audience not derived":             provider("https://token.actions.githubusercontent.com/acme-ent", ""),
		"a provider of an enterprise's, its audience and a function not read": provider("https://token.actions.githubusercontent.com/acme-ent", `assertion.sub.matches(\"x\")`),
		"a provider of GitHub's, its audience and a function not read":        provider("https://token.actions.githubusercontent.com", `assertion.sub.matches(\"x\")`),
	} {
		doors[name] = door{doc, gcp}
	}
	exactDoors := 0
	for name, d := range doors {
		shapes := slices.Clone(exactSaysSoShapes)
		for _, g := range d.answer(d.doc, nil) {
			if strings.HasPrefix(g.Issuer, "https://") {
				shapes = append(shapes, "issuer:"+g.Issuer)
			}
		}
		for _, owners := range shapes {
			for _, g := range d.answer(d.doc, []byte(owners)) {
				if g.PlacementState == "exact" {
					exactDoors++
				}
				says(name+" beside "+strconv.Quote(owners), g)
			}
		}
	}
	if exactDoors < 100 {
		t.Fatalf("%d grants of a door placed exactly read; the test examined too little", exactDoors)
	}
	goldens := 0
	for _, root := range []string{"testdata", filepath.Join("..", "..", "cmd", "cloudarq", "testdata")} {
		err := filepath.WalkDir(root, func(path string, e os.DirEntry, err error) error {
			if err != nil || e.IsDir() || filepath.Ext(path) != ".json" {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var answer any
			if json.Unmarshal(raw, &answer) != nil {
				return nil
			}
			goldens += exactGrantsIn(answer, func(g Grant) { says(path, g) })
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if exact < 500 || goldens < 200 {
		t.Fatalf("%d grants placed exactly read, %d in the goldens; the test examined too little", exact, goldens)
	}
	t.Logf("%d grants placed exactly read, %d in the goldens", exact, goldens)
}

// exactGrantsIn calls each with every grant placed exactly that a decoded
// answer holds, wherever it sits in it, and counts them.
func exactGrantsIn(v any, each func(Grant)) int {
	n := 0
	switch v := v.(type) {
	case map[string]any:
		if v["placementState"] == "exact" {
			raw, _ := json.Marshal(v)
			var g Grant
			if json.Unmarshal(raw, &g) == nil {
				each(g)
				n++
			}
		}
		for _, w := range v {
			n += exactGrantsIn(w, each)
		}
	case []any:
		for _, w := range v {
			n += exactGrantsIn(w, each)
		}
	}
	return n
}

// TestAKeyOfTheRequestIsNotSaidToBeAClaimOfTheToken holds the sentence of
// a grant placed exactly beside a condition not read on a key AWS fills of
// the request, as aws:SourceIp, to naming it as a fact of the request in
// which the token is presented, never as one of the token's claims.
func TestAKeyOfTheRequestIsNotSaidToBeAClaimOfTheToken(t *testing.T) {
	const (
		issuer = "token.actions.githubusercontent.com/acme-ent"
		admits = "This role admits any token from " + issuer + " whose aud was not evaluated, in a request whose aws:sourceip was not evaluated, so the set shown is an upper bound."
	)
	for _, c := range []struct{ name, condition, want string }{
		{"an address", `"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}`, admits},
		{"an operator not read", `"FooEquals":{"aws:SourceIp":"x"}`, admits},
		{"two keys of the request", `"IpAddress":{"aws:SourceIp":"10.0.0.0/8"},"Bool":{"aws:SecureTransport":"true"}`,
			"This role admits any token from " + issuer + " whose aud was not evaluated, in a request whose aws:securetransport was not evaluated and whose aws:sourceip was not evaluated, so the set shown is an upper bound."},
	} {
		doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/` + issuer + `"},` +
			`"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"` + issuer + `:aud":"sts.amazonaws.com"},` + c.condition + `}}]}`
		a := AnswerFor([]byte(doc), nil)
		if len(a.Grants) != 1 || a.Grants[0].PlacementState != "exact" || a.Grants[0].Sentence != c.want {
			t.Errorf("%s: the grants are\n%+v\nwant one placed exactly saying\n%s", c.name, a.Grants, c.want)
		}
	}
}

// TestOneStatementIsReadOnceForAllItsGrants holds the cost of answering one
// statement that names thousands of accounts, each its own grant, under
// one condition on aws:PrincipalOrgPaths. The statement's reading of the
// key is made once and serves every grant of it: the ring's place, the
// sentence and the caption. Read again for each grant, the answer costs as
// the grants times the statement's length, the square of the accounts
// named; read once, it costs as the same answer without the condition, and
// a little more for the condition each grant carries. The bytes the answer
// allocates are the measure, which no other work of the machine moves, and
// they are held to twice those of the same statement without the
// condition. Read again for each grant by the ring, the sentence and the
// caption, the answer took about three times them at this size; read once,
// about 1.3 times.
func TestOneStatementIsReadOnceForAllItsGrants(t *testing.T) {
	const accounts = 3200
	const condition = `"Condition":{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-a1b2c3d4e5/*"}}`
	owners := []byte("aws:o-a1b2c3d4e5")
	policy := func(condition string) []byte {
		var b strings.Builder
		b.WriteString(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":[`)
		for i := range accounts {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`"arn:aws:iam::` + strconv.Itoa(100000000000+i) + `:root"`)
		}
		b.WriteString(`]},"Action":"sts:AssumeRole"`)
		if condition != "" {
			b.WriteString("," + condition)
		}
		b.WriteString("}]}")
		return []byte(b.String())
	}
	answer := func(document []byte) (Answer, uint64) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		a := AnswerFor(document, owners)
		runtime.ReadMemStats(&after)
		return a, after.TotalAlloc - before.TotalAlloc
	}
	plain, without := answer(policy(""))
	read, with := answer(policy(condition))
	if len(plain.Grants) != accounts || len(read.Grants) != accounts {
		t.Fatalf("%d grants without the condition and %d with it, want %d each", len(plain.Grants), len(read.Grants), accounts)
	}
	for _, g := range read.Grants {
		if !strings.Contains(g.Sentence, "o-a1b2c3d4e5") || !strings.Contains(g.Sentence, "read from the statement") || g.Caption != pathCaption {
			t.Fatalf("grant %d: the sentence is %q and the caption %q", g.Number, g.Sentence, g.Caption)
		}
	}
	t.Logf("%d bytes without the condition, %d with it: %.2f times as many", without, with, float64(with)/float64(without))
	if with > 2*without {
		t.Errorf("one statement of %d accounts under a condition on aws:PrincipalOrgPaths took %.2f times the bytes it takes without it, more than twice", accounts, float64(with)/float64(without))
	}
}

// TestAClaimOfTheTokenIsNotSaidToBeAFactOfTheRequest holds a key written
// under the issuer's claim prefix to being a claim of the token, whatever
// its claim's name holds: ${aws:username} under
// token.actions.githubusercontent.com: names no key of the request, though
// the text before its colon has no dot.
func TestAClaimOfTheTokenIsNotSaidToBeAFactOfTheRequest(t *testing.T) {
	const want = "This role admits any token from token.actions.githubusercontent.com whose ${aws:username} was not evaluated and whose aud is sts.amazonaws.com, so the set shown is an upper bound."
	doc, err := os.ReadFile(filepath.Join(testdata, "policies", "20-policy-variable-in-a-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	a := AnswerFor(doc, nil)
	if len(a.Grants) == 0 || a.Grants[0].Sentence != want {
		t.Errorf("grant 1 says\n%+v\nwant\n%s", a.Grants, want)
	}
}

// TestASentenceSaysAKeyOfTheRequestAsItsNoteDoes holds the sentence of a
// grant to the parser's own reading of each key it leaves unread: a key
// the parser files as a fact of the request, which its note says, is said
// in the request, and a claim it files under the issuer's prefix is said
// as the token's, whatever the characters of either. The keys are the odd
// ones a key's characters alone cannot place, written at the top level and
// under the issuer's prefix, beside GitHub's, Google's and an account's
// principal.
func TestASentenceSaysAKeyOfTheRequestAsItsNoteDoes(t *testing.T) {
	const request = "is a fact about the request, not a claim of the token"
	principals := []struct{ principal, action, prefix string }{
		{`{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}`, "sts:AssumeRoleWithWebIdentity", "token.actions.githubusercontent.com:"},
		{`{"Federated":"accounts.google.com"}`, "sts:AssumeRoleWithWebIdentity", "accounts.google.com:"},
		{`{"AWS":"arn:aws:iam::111122223333:root"}`, "sts:AssumeRole", ""},
	}
	keys := []string{"${aws:username}", "ſts:ExternalId", "aws_x:y", "aws*:SourceIp", ":x", "*:sub", "Aẞs:x", "aws:SourceIp", "aws:PrincipalOrgPaths"}
	said := 0
	for _, p := range principals {
		var positions []string
		for _, key := range keys {
			positions = append(positions, key)
			if p.prefix != "" {
				positions = append(positions, p.prefix+key)
			}
		}
		for _, key := range positions {
			// a letter beyond U+00FF is written as an escape, which a
			// policy document may hold
			written := strconv.QuoteToASCII(key)
			condition := `"StringEquals":{` + written + `:"v"}`
			if p.prefix != "" {
				condition = `"StringEquals":{"` + p.prefix + `aud":"sts.amazonaws.com",` + written + `:"v"}`
			}
			doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":` + p.principal + `,"Action":"` + p.action + `","Condition":{` + condition + `}}]}`
			a := AnswerFor([]byte(doc), nil)
			if a.Error != "" {
				t.Fatalf("%s: %s", doc, a.Error)
			}
			for _, g := range a.Grants {
				for _, n := range g.Notes {
					if n.Kind != "caveat" || n.Claim == "" {
						continue
					}
					whose := "whose " + n.Claim + " "
					at := strings.Index(g.Sentence, whose)
					if at < 0 {
						continue
					}
					said++
					inRequest := strings.Contains(g.Sentence[:at], "in a request ")
					ofRequest := slices.ContainsFunc(g.Notes, func(m Note) bool { return m.Claim == n.Claim && strings.Contains(m.Message, request) })
					if inRequest != ofRequest {
						t.Errorf("%s beside %s: the note says of the request %v, and the sentence says it in a request %v:\n%s", key, p.principal, ofRequest, inRequest, g.Sentence)
					}
				}
			}
		}
	}
	if said < 20 {
		t.Fatalf("%d keys said in a sentence; the test examined too little", said)
	}
}

// TestAForAnyValueConditionIsWordedAsOneValueAmongSeveral: AWS gives
// ForAnyValue:StringEquals and ForAnyValue:StringLike as "At least one
// condition key value in the request must match one of the values in your
// policy", and a Cognito token that signed in carries authenticated beside
// its login provider in amr. In an Allow and in a Deny, the grant's
// sentence, its row and the way's condition say amr includes the value,
// never that amr is it; beside a plain operator on amr, which is not read,
// the claim still includes it. A ForAnyValue condition left unread keeps
// the words it had: any other base operator, a key not documented as
// multivalued, and two on one claim.
func TestAForAnyValueConditionIsWordedAsOneValueAmongSeveral(t *testing.T) {
	const pool = "us-east-1:12345678-abcd-abcd-abcd-123456789012"
	policy := func(effect, conditions string) []byte {
		return []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"` + effect + `","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"cognito-identity.amazonaws.com:aud":"` + pool + `"}` + conditions + `}}]}`)
	}
	for _, c := range []struct{ name, conditions, clause, words string }{
		{"a value", `,"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"authenticated"}`, "amr includes authenticated", "one of its values: exactly this value"},
		{"a pattern", `,"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"accounts.*"}`, "amr includes a value that matches accounts.*", "one of its values: any value beginning accounts."},
		{"two values", `,"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":["authenticated","graph.facebook.com"]}`, "amr includes one of authenticated, graph.facebook.com", "one of its values: any of these 2 alternatives"},
		{"beside a plain operator", `,"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"authenticated"},"StringLike":{"cognito-identity.amazonaws.com:amr":"graph.facebook.com"}`, "amr includes authenticated", "one of its values: exactly this value"},
	} {
		for _, effect := range []string{"Allow", "Deny"} {
			if c.name == "beside a plain operator" && effect == "Deny" {
				continue // not applied: the plain operator is not read
			}
			a := answerFor(t, policy(effect, c.conditions))
			if len(a.Grants) != 1 || len(a.Grants[0].Terms) != 1 {
				t.Fatalf("%s, %s: %+v", c.name, effect, a.Grants)
			}
			g := a.Grants[0]
			if !strings.Contains(g.Sentence, "whose "+c.clause+" and whose aud is "+pool) {
				t.Errorf("%s, %s: the sentence is %q; want amr worded as %q", c.name, effect, g.Sentence, c.clause)
			}
			for _, row := range g.Terms[0] {
				if row.Claim != "amr" {
					continue
				}
				if row.Words != c.words {
					t.Errorf("%s, %s: the amr row reads %q; want %q", c.name, effect, row.Words, c.words)
				}
				if words(row.Words) > rowBudget {
					t.Errorf("%s, %s: the amr row is %d words, over %d", c.name, effect, words(row.Words), rowBudget)
				}
			}
			if effect == "Deny" {
				continue
			}
			if len(g.Populations) != 1 || g.Populations[0].Way == nil {
				t.Fatalf("%s: populations %+v", c.name, g.Populations)
			}
			if how := g.Populations[0].Way.How.Sentence; !strings.Contains(how, "on condition that "+c.clause+" and aud is") {
				t.Errorf("%s: the way says %q; want amr worded as %q", c.name, how, c.clause)
			}
		}
	}
	for _, c := range []struct{ name, conditions, note string }{
		{"a negated operator", `,"ForAnyValue:StringNotEquals":{"cognito-identity.amazonaws.com:amr":"authenticated"}`, "ForAnyValue:StringNotEquals on amr compares a set of request values, which this parser does not model, so the claim is not constrained"},
		{"a key not documented as multivalued", `,"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:sub":"us-east-1:guest"}`, "ForAnyValue:StringEquals on sub compares a set of request values, which this parser does not model, so the claim is not constrained"},
		{"two on one claim", `,"ForAnyValue:StringEquals":{"cognito-identity.amazonaws.com:amr":"authenticated"},"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"graph.facebook.com"}`, `ForAnyValue:StringEquals on amr is one of several ForAnyValue conditions on the multivalued condition key "cognito-identity.amazonaws.com:amr", each of which a different value of the request may meet, which this parser does not model, so the claim is not constrained`},
	} {
		g := answerFor(t, policy("Allow", c.conditions)).Grants[0]
		if strings.Contains(g.Sentence, "includes") || !strings.Contains(g.Sentence, " was not evaluated") {
			t.Errorf("%s: the sentence is %q; want the claim not evaluated", c.name, g.Sentence)
		}
		if !slices.ContainsFunc(g.Notes, func(n Note) bool { return n.Message == c.note }) {
			t.Errorf("%s: no note says %q: %+v", c.name, c.note, g.Notes)
		}
		for _, row := range slices.Concat(g.Terms...) {
			if strings.HasPrefix(row.Words, "one of its values") {
				t.Errorf("%s: the %s row reads %q", c.name, row.Claim, row.Words)
			}
		}
	}
}

// TestAccountWorkloadWords: a role Lambda may assume is worded as acting
// for the account's own functions among other uses, since AWS documents
// Lambda assuming a capacity provider's operator role and its own
// service-linked role with the same trust, and rests on AWS's sentences,
// the one that keeps passing a role to the account and those on the other
// uses among them. A role EC2 may assume is worded as acting for the
// account's own instances, with no other use: no page read documents one.
// The fix of each row's service names what that row acts for, and other
// uses only where the row records them, and no fix names another row's
// resources.
func TestAccountWorkloadWords(t *testing.T) {
	const passRole = "You can only use the PassRole permission to pass an IAM role to a service that shares the same AWS account."
	for _, c := range []struct{ service, want string }{
		{"lambda.amazonaws.com", "lambda.amazonaws.com can assume this role for functions in this account, among other uses; who can make it act is not read."},
		{"ec2.amazonaws.com", "ec2.amazonaws.com can assume this role for instances in this account; which ones, and who can make them act, is not read."},
	} {
		g := grantAt(1, trust.IssuerRef(aws.ServiceIssuerPrefix+c.service), "", ring.Service, ring.StateUnknown, nil, ring.ServiceAccountWorkload)
		r := row{place: ring.Service, state: ring.StateUnknown, grants: []*placed{&g}}
		if got := plain(rowWords(r)); got != c.want {
			t.Errorf("%s is worded %q, want %q", c.service, got, c.want)
		}
		out := r.answer()
		if c.service == "lambda.amazonaws.com" && !slices.ContainsFunc(out.Citations, func(q Citation) bool { return strings.Contains(q.Quote, "AWSServiceRoleForLambda") }) {
			t.Errorf("%s rests on %v, without AWS's sentence on its service-linked role", c.service, out.Citations)
		}
		if !slices.ContainsFunc(out.Citations, func(q Citation) bool { return q.Quote == passRole }) {
			t.Errorf("%s rests on %v, without AWS's sentence on passing a role", c.service, out.Citations)
		}
	}
	// the fix of every row's service names what its row says it acts for,
	// and the other uses, and that neither is read, only where the row
	// records other uses
	for _, w := range aws.Workloads() {
		a, p := answerUnfixed(policyOf(`{"Effect":"Allow","Principal":{"Service":"`+w.Service+`"},"Action":"sts:AssumeRole"}`), nil, "", "", nil, "", ring.AccountsPath, false, nil)
		a.prove(p)
		if len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 || a.Grants[0].Populations[0].Way == nil || a.Grants[0].Populations[0].Way.Fix == nil {
			t.Fatalf("%s: no one way in with a fix: %+v", w.Service, a.Grants)
		}
		fix := a.Grants[0].Populations[0].Way.Fix.Sentence
		resources, _ := strings.CutSuffix(w.ActsFor, " in this account")
		if !strings.Contains(fix, " "+resources+" ") {
			t.Errorf("%s acts for %s, and its fix says %q", w.Service, w.ActsFor, fix)
		}
		if strings.Contains(fix, "other uses") != w.HasOtherUses() || strings.Contains(fix, "neither") != w.HasOtherUses() {
			t.Errorf("%s: its row records other uses: %t, and its fix says %q", w.Service, w.HasOtherUses(), fix)
		}
		for _, other := range aws.Workloads() {
			theirs, _ := strings.CutSuffix(other.ActsFor, " in this account")
			if other.Service != w.Service && strings.Contains(fix, " "+theirs+" ") {
				t.Errorf("%s: its fix says %q, naming %s's %s", w.Service, fix, other.Service, theirs)
			}
		}
	}
	// and so of every held row's service, held to the account read, or, API
	// Gateway, whose requests carry no key to hold it by, handed its role:
	// its fix says the other uses, and that neither is read, only where its
	// row records them, and names no other row's resources
	const own = "111122223333"
	read := ring.ReadDeclarations("aws:" + own).Owners
	held := slices.Concat(aws.HeldWorkloads(), aws.HandedWorkloads())
	all := slices.Concat(aws.Workloads(), held)
	for _, w := range held {
		held := `,"Condition":{"StringEquals":{"aws:SourceAccount":"` + own + `"}}`
		if w.Service == "apigateway.amazonaws.com" {
			held = ""
		}
		a, _ := answerPlaced(policyOf(`{"Sid":"A","Effect":"Allow","Principal":{"Service":"`+w.Service+`"},"Action":"sts:AssumeRole"`+held+`}`), nil, own, "", read, "")
		if len(a.Grants) != 1 || len(a.Grants[0].Populations) != 1 || a.Grants[0].Populations[0].Basis != "service-account-workload" || a.Grants[0].Populations[0].Way == nil || a.Grants[0].Populations[0].Way.Fix == nil {
			t.Fatalf("%s: not one way in held to the account read, with a fix: %+v", w.Service, a.Grants)
		}
		fix := a.Grants[0].Populations[0].Way.Fix.Sentence
		resources, _ := strings.CutSuffix(w.ActsFor, " in this account")
		if !strings.Contains(fix, " "+resources+" ") {
			t.Errorf("%s acts for %s, and its fix says %q", w.Service, w.ActsFor, fix)
		}
		if strings.Contains(fix, "other uses") != w.HasOtherUses() || strings.Contains(fix, "neither") != w.HasOtherUses() {
			t.Errorf("%s: its row records other uses: %t, and its fix says %q", w.Service, w.HasOtherUses(), fix)
		}
		for _, other := range all {
			theirs, _ := strings.CutSuffix(other.ActsFor, " in this account")
			if other.Service != w.Service && theirs != resources && strings.Contains(fix, " "+theirs+" ") {
				t.Errorf("%s: its fix says %q, naming %s's %s", w.Service, fix, other.Service, theirs)
			}
		}
	}
}

// TestARoleAWSMadeIsSaidFromTheRowNotItsQuotes: the fix says a role AWS
// made is among a service's other uses where its row says one is, as
// Lambda's does of its service-linked role, and nowhere else: ECS's other
// use, the task execution role, is a role the account makes. A sentence
// that names a service-linked role among the other uses does not make one
// of them AWS's.
func TestARoleAWSMadeIsSaidFromTheRowNotItsQuotes(t *testing.T) {
	const made = ", a role AWS made among them"
	for _, c := range []struct {
		service string
		made    bool
	}{{"lambda.amazonaws.com", true}, {"ecs-tasks.amazonaws.com", false}} {
		w, ok := aws.WorkloadOf(c.service)
		if !ok {
			w, ok = ring.Facts{}.Held(c.service)
		}
		if !ok {
			t.Fatalf("%s is in neither table", c.service)
		}
		if got := otherUses(w); strings.Contains(got, made) != c.made {
			t.Errorf("%s: its other uses are said as %q", c.service, got)
		}
	}
	mentioned := aws.Workload{Service: "example.amazonaws.com", OtherUses: []aws.Citation{{Quote: "This role is not a service-linked role; you create it yourself."}}}
	if got := otherUses(mentioned); got != ", and for the other uses AWS documents" {
		t.Errorf("a row whose sentence names a service-linked role, and whose other use is the account's own, says %q", got)
	}
}
