//go:build !tinygo

package report

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/gcp"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A resource of a Google Cloud project as a door: who can hold a role on it
// through workload identity federation, with no service account between.
// Google recommends it, and names impersonation the alternative, on its
// page on Workload Identity Federation
// (https://docs.cloud.google.com/iam/docs/workload-identity-federation,
// read 2026-10-09): "We recommend that you use Workload Identity Federation
// to provide access directly to a Google Cloud resource … As an
// alternative, you can use service account impersonation." So a resource
// whose allow policy binds a workload identity pool's principal, or a
// member that names anyone, is a door, with any role: what the role lets a
// member do there is the role's, and each grant names it. The project, each
// folder and the organisation above it are such resources, read by
// getIamPolicy, and so is each resource Cloud Asset's search found a
// policy on; a resource with no such member on its own policy is no door.
//
// A role granted on a container holds on everything in it: "granting a
// principal a role on a container resource gives the principal access to
// both the container resource and the resources in that container"
// (https://docs.cloud.google.com/iam/docs/overview, read 2026-10-09). So a
// container's door says that the role holds on everything in it, and every
// door takes the bindings of the containers above it beside its own, as a
// service account's does. Its parts are met with the providers of their
// pools as a service account's are (gcpdoor.go), and its answer is read
// whole only where every policy it rests on and every pool a member names
// were.
//
// Cloud Asset's search is never the whole of a resource's policy: Google
// says of its results that "The returned IAM policies will only contain
// the bindings that match your query"
// (https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies,
// read 2026-10-09). So a resource the search alone found is never read
// whole. A result for a resource getIamPolicy read, the project, a folder,
// the organisation or a service account, is not a door of its own: its
// members are taken beside that policy's, a union that only widens, and
// what the door rests on is read whole by the policy getIamPolicy read.

// resourceNoun is what a door's words call a resource Cloud Asset's search
// found, which is no container the bundle reads.
const resourceNoun = "resource"

// doorResource is the kind of door the findings write a resource's as,
// under "door".
const doorResource = "resource"

// resourceWords are the words of a resource's door, named noun, and for a
// container, one whose role holds on everything in it, what it contains.
// Its parts are the members of its bindings, every role opening it, and
// getting in is holding a role on it through workload identity federation;
// its bounds are a service account's, said of the resource.
func resourceWords(noun, container string) doorWords {
	held := "hold a role on this " + noun
	narrows := "who holds a role on this " + noun
	among := "this " + noun + " among them"
	if container != "" {
		held += ", and on everything in it,"
		narrows += " or on anything in it"
		among = "this " + noun + " and everything in it among them"
	}
	enter := held + " through workload identity federation"
	return doorWords{
		noun:       noun,
		verb:       held,
		through:    "workload identity federation",
		part:       "member",
		parts:      "members",
		admitter:   "Through this provider, this member",
		upperBound: "The set shown is an upper bound, not the set: a credential not excluded here may still be refused by Google.",
		unread:     "a member names anyone, or a workload identity pool or a provider whose issuer was not read.",
		// The grants of a resource's door are filed under the resource's
		// own kind and name (GCPResource.read), which no one word names.
		kind:    "",
		accepts: "the providers read accept",
		narrows: narrows,
		bounds: []doorBound{denyPoliciesNarrow, {
			id:       accessBoundaryBound,
			sentence: "Principal Access Boundary policies can name a workload identity pool's principals and keep them from resources, " + among + ", and were not read.",
			name:     "Principal Access Boundary policies",
		}},
		line: func(names []string) string {
			return "Each of these can narrow who can " + enter + ", and the answer reads none of them as narrowing it: " + prose(names) + "."
		},
	}
}

// poolStateBoundOf is the bound a pool's state is in a door's answer, said
// of the door.
func poolStateBoundOf(d door) doorBound {
	if d == serviceAccount {
		return poolStateNarrows
	}
	return doorBound{
		id:       poolStateBound,
		sentence: "Whether a workload identity pool a member names is disabled or deleted can narrow, through that pool, " + d.words().narrows + ": Google says a pool in either state exchanges no token, and lets no token it exchanged reach a resource. A pool here is not active, or its state was not read, and the engine reads no narrowing from a pool's state, a setting its owner can change rather than a proof that nobody gets in.",
		name:     poolStateNarrows.name,
	}
}

// resourceRole reads a binding's role for a resource's door, which every
// role opens: as one that does, unless its name hides its condition
// (gcp.HidesCondition), which Google writes for a binding whose condition a
// version 1 read leaves out, so the binding is read as holding
// unconditionally, and the door as not read whole.
func resourceRole(name string) roleReading {
	if gcp.HidesCondition(name) {
		return roleNotRead
	}
	return roleOpens
}

// GCPResource is one resource of a project's bundle whose allow policy
// binds a workload identity pool's principal or anyone, as the findings
// write it among "doors", with its answer.
type GCPResource struct {
	// Kind is the resource's kind as Google names it: project, folder or
	// organization for a container getIamPolicy read, and the assetType
	// Cloud Asset's search gave for any other resource, "" where it gave
	// none: "kind", which the findings leave out where it is "", since an
	// empty kind is no kind Google gave.
	Kind string
	// Name is the resource's full resource name, as Google writes one,
	// //cloudresourcemanager.googleapis.com/projects/<project> for the
	// project and the same host with the folder's or the organisation's
	// name for those: "name".
	Name string
	// of is which door it is; own its own policy, as the bundle holds it;
	// above the policies of the containers it is in, in the order its
	// answer numbers them, but for a folder, whose parents sets reads; for the
	// project, each folder's and the organisation's, by name, as a service
	// account's are; and for a resource Cloud Asset's search found, the
	// project's before those; and ancestor, for a folder or the
	// organisation, its name.
	of       door
	own      policySet
	above    []policySet
	ancestor string
	project  *gcpProject
}

// sets are the policies the door rests on, its own first, then those of
// the containers it is in, nearest first for a folder, whose chain is read
// each time rather than kept for each folder of a long one.
func (d GCPResource) sets() []policySet {
	out := append([]policySet{d.own}, d.above...)
	if d.ancestor != "" {
		chain, _ := d.project.chainAbove(d.ancestor)
		for _, k := range chain {
			out = append(out, d.project.ancestorSet(k))
		}
	}
	return out
}

// read reads the door: every policy that applies to it, its own first,
// then those of the containers it is in, each binding by binding and
// member by member, every role opening it.
func (d GCPResource) read() (bindingsRead, error) {
	r := bindingsRead{of: d.of, project: d.project, target: trust.TargetRef{Kind: trust.TargetKind(d.Kind), ID: d.Name}}
	r.own, r.ownFederated = d.own.direct, federatedOf(d.own)
	reads, roles, named, err := r.collect(d.sets(), resourceRole)
	if err != nil {
		return bindingsRead{}, err
	}
	if err := r.bind(named); err != nil {
		return bindingsRead{}, err
	}
	r.outside = outsideOfSets(reads)
	r.listed = d.unread(roles.unread, named)
	r.accountsNotFollowed()
	r.membersNotRead()
	return r, nil
}

// Answer is the resource's answer with the owners declared, one a line:
// who can hold a role on it through workload identity federation, from
// its own bindings and those of the containers it is in, each member met
// with its pool's providers; and, for a door not read whole, what was not
// and why. A policy the parser does not read, or a member the two readings
// place apart, is a sentence in Error.
func (d GCPResource) Answer(owners []byte) GCPAnswer {
	r, err := d.read()
	return bindingsAnswer(d.of, r, err, owners)
}

// unread is what the resource's door rests on and was not read whole, each
// with why, in the order its answer names them: for a resource Cloud
// Asset's search alone found, its own policy, which the search holds only
// in part, and what the project's door rests on; for the project, what
// stands above it and the policy of each; for a folder or the
// organisation, its own policy and what stands above it; then the roles
// whose names hide a condition, the project's list of pools, and the
// providers of each pool a member names.
func (d GCPResource) unread(roles, pools []string) bindingsListed {
	p := d.project
	var l bindingsListed
	switch d.of {
	case resourceDoor:
		l.add(spans(Span{Text: "the allow policy of "}, Span{Text: d.Name, Mark: "code"}, Span{Text: " was read only through Cloud Asset's search, whose results hold only the bindings that matched the collector's query"}))
		p.aboveProjectUnread(&l)
		p.policiesUnread(&l, p.containerPolicies())
	case projectDoor:
		p.aboveProjectUnread(&l)
		p.policiesUnread(&l, p.containerPolicies())
	default:
		p.aboveAncestorUnread(&l, d.ancestor)
		p.policiesUnread(&l, d.directPolicies())
	}
	p.rolesUnread(&l, roles, d.of)
	p.poolsUnread(&l, pools)
	return l
}

// directPolicies are the policies getIamPolicy read that the door rests
// on, its own and those above it, in the order its answer numbers them.
func (d GCPResource) directPolicies() []*policyRead {
	var out []*policyRead
	for _, set := range d.sets() {
		if set.direct != nil {
			out = append(out, set.direct)
		}
	}
	return out
}

// aboveAncestorUnread says, where it was not read whole, what stands above
// a folder or the organisation: nothing stands above the organisation, and
// above a folder stands each parent the bundle names, up to the
// organisation, which is read whole only where the list of what stands
// above the project was, and the parents named lead there.
func (p *gcpProject) aboveAncestorUnread(l *bindingsListed, name string) {
	if strings.HasPrefix(name, "organizations/") {
		return
	}
	_, whole := p.chainAbove(name)
	if whole && p.ancestry == listRead && len(p.limitsOf(callFolder)) == 0 {
		return
	}
	var refused []GCPRefusal
	for _, a := range p.above {
		refused = append(refused, p.refusedOf(a.resource, callFolder)...)
	}
	l.add(gcpWhy("not everything above "+name+" was read", refused, p.limitsOf(callFolder)))
	p.chainPastBound(l, name, name)
}

// maxChainFolders bounds the folders the engine follows from a project or
// a folder up, deeper than any the collector should meet. A chain past it
// is not read whole.
const maxChainFolders = 64

// chainPastBound says, where the chain of parents from at runs past the
// folders the engine follows, that it does: the last one followed names a
// parent the bundle holds.
func (p *gcpProject) chainPastBound(l *bindingsListed, at, below string) {
	above, _ := p.chainAbove(at)
	if len(above) < maxChainFolders {
		return
	}
	last := above[len(above)-1]
	if _, held := p.placeAbove(p.parents[last]); !held || strings.HasPrefix(p.above[last].resource, "organizations/") {
		return
	}
	l.add(spans(Span{Text: "the chain of parents above " + below + " runs past " + strconv.Itoa(maxChainFolders) + " folders, the most the engine follows"}))
}

// chainAbove are the places in above of the folders and the organisation
// above the ancestor named, nearest first, by the parents the bundle
// names, and no more than maxChainFolders of them; and whether the chain
// ends where nothing stands above it, at an organisation. A chain that
// ends at a folder the bundle names no parent of is one Google refused to
// show the parent of; at a parent the bundle does not hold, or past the
// bound, as a loop a bundle written by hand can hold runs, it is not whole
// either.
func (p *gcpProject) chainAbove(name string) (above []int, whole bool) {
	for at := name; ; {
		here, held := p.placeAbove(at)
		if !held {
			return above, false
		}
		if strings.HasPrefix(at, "organizations/") {
			return above, true
		}
		next, held := p.placeAbove(p.parents[here])
		if !held || len(above) == maxChainFolders {
			return above, false
		}
		above, at = append(above, next), p.parents[here]
	}
}

// placeAbove is the place in above, which is in the order of its names, of
// the folder or the organisation named, and whether the bundle holds it.
func (p *gcpProject) placeAbove(name string) (int, bool) {
	return slices.BinarySearchFunc(p.above, name, func(a policyRead, name string) int { return strings.Compare(a.resource, name) })
}

// Policies are the allow policies the door's answer rests on, its own and
// those of the containers it is in, each by the resource it is set on,
// with its status, as the findings write them under "policies": a
// resource Cloud Asset's search alone found is partial.
func (d GCPResource) Policies() []GCPPolicyStatus {
	var out []GCPPolicyStatus
	if d.own.direct == nil {
		out = append(out, GCPPolicyStatus{Resource: d.Name, Status: listPartial})
	}
	for _, policy := range d.directPolicies() {
		out = append(out, GCPPolicyStatus{Resource: policy.resource, Status: policy.status})
	}
	return out
}

// ExplainWays is what --explain prints of the door's answer, as
// Answer.ExplainWays prints a role's, under a heading that names the door.
func (d GCPResource) ExplainWays(a GCPAnswer) []string {
	lines := a.ExplainWays("")
	if len(lines) > 0 {
		lines[0] = "cloudarq admits, who and how, for the " + d.of.noun() + " " + strconv.QuoteToASCII(d.Name) + ":"
	}
	return lines
}

// KindWords is the resource's kind as the text names its door by it,
// quoted, or, for a result of Cloud Asset's search that gave no assetType,
// a sentence saying so, since an empty kind printed as "" would read as a
// kind of that name.
func (d GCPResource) KindWords() string {
	if d.Kind == "" {
		return "a resource whose type Cloud Asset did not give"
	}
	return strconv.QuoteToASCII(d.Kind)
}

// Noun is what the door's words call the resource: resource, or project,
// folder or organization for a container.
func (d GCPResource) Noun() string { return d.of.noun() }

// ---- the doors of a bundle ----

// resourceManager opens the full resource name of a project, a folder and
// the organisation.
const resourceManager = "//cloudresourcemanager.googleapis.com/"

// placeResults takes each of Cloud Asset's results for a resource
// getIamPolicy read, the project, a folder, the organisation or a service
// account of doors, beside that resource's policy, naming the resource as
// that policy does, and gives every other result, each a resource of its
// own.
func (p *gcpProject) placeResults(doors []GCPDoor) []*searchResult {
	// An account is named by its email or its unique ID, and a name two
	// doors answer to is the first's.
	accounts := map[string]int{}
	for i, d := range doors {
		for _, name := range []string{d.Email, d.UniqueID} {
			if _, taken := accounts[name]; !taken {
				accounts[name] = i
			}
		}
	}
	var alone []*searchResult
	for i := range p.results {
		res := &p.results[i]
		container, _ := strings.CutPrefix(res.resource, resourceManager)
		ancestor, isAncestor := p.placeAbove(container)
		account, isAccount := accounts[accountNamed(res.resource)]
		switch {
		case p.namesProject(res.resource):
			res.policy.resource = p.policy.resource
			p.onProject = append(p.onProject, &res.policy)
		case isAncestor:
			res.policy.resource = p.above[ancestor].resource
			p.onAncestor[ancestor] = append(p.onAncestor[ancestor], &res.policy)
		case isAccount:
			res.policy.resource = doors[account].Name
			doors[account].searched = append(doors[account].searched, &res.policy)
		default:
			alone = append(alone, res)
		}
	}
	return alone
}

// namesProject is whether a full resource name is the project's, by its ID
// or its number, whichever the bundle knows.
func (p *gcpProject) namesProject(resource string) bool {
	spelt, ok := strings.CutPrefix(resource, resourceManager+"projects/")
	return ok && spelt != "" && (spelt == p.project.ID || spelt == p.project.Number)
}

// accountNamed is the account a full resource name names,
// //iam.googleapis.com/projects/<project>/serviceAccounts/<account>, by its
// email or its unique ID, either of which names one service account
// whatever the project is spelt as; "" for a name of any other form, which
// no service account is named by.
func accountNamed(resource string) string {
	rest, ok := strings.CutPrefix(resource, "//iam.googleapis.com/projects/")
	if !ok {
		return ""
	}
	project, account, named := strings.Cut(rest, "/serviceAccounts/")
	if !named || !segmentOf(project) {
		return ""
	}
	return account
}

// containerSets are the project's policy and those of each folder and the
// organisation above it, as the bundle holds them, in the order a door's
// answer numbers them: the policies of the containers every door of the
// project is in.
func (p *gcpProject) containerSets() []policySet {
	out := []policySet{p.projectSet()}
	for i := range p.above {
		out = append(out, p.ancestorSet(i))
	}
	return out
}

// projectSet is the project's own policy as the bundle holds it.
func (p *gcpProject) projectSet() policySet {
	return policySet{direct: &p.policy, searched: p.onProject, container: containerProject}
}

// ancestorSet is the policy of the folder or organisation at i in above,
// as the bundle holds it.
func (p *gcpProject) ancestorSet(i int) policySet {
	container := containerFolder
	if strings.HasPrefix(p.above[i].resource, "organizations/") {
		container = containerOrganization
	}
	return policySet{direct: &p.above[i], searched: p.onAncestor[i], container: container}
}

// resources are the bundle's resource doors, in the order of their names:
// the project, each folder and the organisation, and each resource Cloud
// Asset's search alone found, alone holding its results, whose own policy
// binds a workload identity pool's principal or anyone, or holds what the
// parser did not read, whose answer then says so.
func (p *gcpProject) resources(alone []*searchResult) []GCPResource {
	var out []GCPResource
	add := func(r GCPResource) {
		if p.bindsFederation(r.own) {
			r.project = p
			out = append(out, r)
		}
	}
	add(GCPResource{Kind: containerProject, Name: resourceManager + p.policy.resource, of: projectDoor, own: p.projectSet(), above: p.containerSets()[1:]})
	for i, a := range p.above {
		r := GCPResource{Kind: containerFolder, Name: resourceManager + a.resource, of: folderDoor, own: p.ancestorSet(i), ancestor: a.resource}
		if strings.HasPrefix(a.resource, "organizations/") {
			r.Kind, r.of = containerOrganization, organizationDoor
		}
		add(r)
	}
	var names []string
	results := map[string][]*searchResult{}
	for _, res := range alone {
		if results[res.resource] == nil {
			names = append(names, res.resource)
		}
		results[res.resource] = append(results[res.resource], res)
	}
	containers := p.containerSets()
	for _, name := range names {
		r := GCPResource{Name: name, of: resourceDoor, above: containers}
		for _, res := range results[name] {
			r.Kind = cmp.Or(r.Kind, res.assetType)
			r.own.searched = append(r.own.searched, &res.policy)
		}
		add(r)
	}
	slices.SortStableFunc(out, func(x, y GCPResource) int { return strings.Compare(x.Name, y.Name) })
	return out
}

// bindsFederation is whether a resource's own policy, as the bundle holds
// it, binds a workload identity pool's principal or a member that names
// anyone; or a member of a kind not read, or is one getIamPolicy did not
// read, or the parser did not, of which that is not known, so that the door it may be is answered as not
// read rather than passed over. A policy Google refused holds no member in
// the bundle, and no member is not none: it may bind anyone to any role on
// the container and everything in it.
func (p *gcpProject) bindsFederation(set policySet) bool {
	if set.direct != nil {
		if ons, calls := p.readOf(set.direct); !p.readFully(set.direct.status, ons, calls...) {
			return true
		}
	}
	members, err := membersOfSet(set)
	if err != nil {
		return true
	}
	return slices.ContainsFunc(members, federates)
}

// federates is whether a member of a resource's own policy makes it a
// door: a workload identity pool's principal, a member that names anyone,
// or one of a kind not read.
func federates(m setMember) bool {
	return m.Pool != "" || slices.Contains(anyoneMembers, m.Text) || standingOf(m.Text) == standsUnread
}

// federatedOf is how many members of a resource's own policy make it a
// door, none where the policy was not read.
func federatedOf(set policySet) int {
	members, err := membersOfSet(set)
	if err != nil {
		return 0
	}
	n := 0
	for _, m := range members {
		if federates(m) {
			n++
		}
	}
	return n
}

// countTouching counts, for each member of a binding, how many doors of
// the bundle take it as a part: a change to that binding touches each.
// Each policy a door rests on is read on its own, so that one the parser
// did not read, which leaves the door with no answer, takes no member of
// another from the count: the project's binding holds on a service account
// whatever the account's own policy holds, and its removal touches that
// door as any other. A container's policy is the same of every door that
// rests on it, so it is read once for the service accounts and once for the
// resources, and its parts counted for as many doors as rest on it.
func (p *gcpProject) countTouching(doors []GCPDoor, resources []GCPResource) {
	p.touching = map[string]int{}
	count := func(of door, set policySet, role func(string) roleReading, doors int) {
		// A policy the parser did not read gives no part.
		for _, part := range p.readSet(set, of, role).parts {
			p.touching[part.member.path] += doors
		}
	}
	for _, d := range doors {
		count(serviceAccount, d.set(), p.role, 1)
	}
	// A resource the search alone found rests on every container, and a
	// container on its own policy and those above it.
	found, resting := 0, map[*policyRead]int{}
	for _, d := range resources {
		if d.of == resourceDoor {
			count(d.of, d.own, resourceRole, 1)
			found++
			continue
		}
		for _, set := range d.sets() {
			resting[set.direct]++
		}
	}
	for _, set := range p.containerSets() {
		if len(doors) > 0 {
			count(serviceAccount, set, p.role, len(doors))
		}
		if n := found + resting[set.direct]; n > 0 {
			count(projectDoor, set, resourceRole, n)
		}
	}
}

// SearchedWords is what the text and the findings of a bundle say once of
// Cloud Asset's search, where a resource it alone found is a door: that
// its results hold only the bindings that matched the collector's query,
// so that no such door is read whole; "" where no door is such a resource.
func (b GCPBundle) SearchedWords() string {
	if !slices.ContainsFunc(b.Resources, func(r GCPResource) bool { return r.of == resourceDoor }) {
		return ""
	}
	return `Cloud Asset's search holds only the bindings that matched the collector's query: Google says "The returned IAM policies will only contain the bindings that match your query". So no resource it alone found is read whole, and each may hold a binding this bundle does not show, to a workload identity pool's principal or to anyone.`
}
