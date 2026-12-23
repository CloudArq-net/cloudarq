//go:build !tinygo

package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/gcp"
)

// A Google Cloud project's bundle in, findings out: every service account
// the bundle holds, answered with the owners the reader declared, from the
// allow policies that bind it, its own, its project's and those of every
// folder and the organisation above, and from the providers of each pool
// a member of those policies names (gcpdoor.go); and every resource whose
// own allow policy binds a pool's principal or anyone, the project, a
// folder, the organisation or a resource Cloud Asset's search found,
// answered the same way, every role opening it (gcpresource.go). A door
// whose policies, roles or pools were not all read whole is answered as
// not known, in words that name what the bundle says was refused or
// capped, and is never a door nobody gets in through.
//
// The bundle is the one cloudarq-collect gcp writes
// (internal/collect/gcp, bundle.go), a module the engine's does not
// import, so it is read here member by member against that file's
// contract, as azurebundle.go reads an Entra tenant's. It is read more
// strictly than an Entra tenant's: every object of it holds the members
// the contract names and no other, each once and of its type, since a
// member written twice, or one the engine does not know, may hold what the
// door's answer would otherwise read as absent.

// gcpProvider is the provider a Google Cloud project's bundle names.
const gcpProvider = "gcp"

// The statuses the collector gives a document it read, a project or a
// policy: read, or refused. A list may be partial besides (listRead,
// listRefused, listPartial).
var (
	documentStatuses = []string{listRead, listRefused}
	listStatuses     = []string{listRead, listRefused, listPartial}
)

// GCPBundle is a Google Cloud project's bundle as the engine reads it: the
// project, what the collector says of each list it read, every service
// account, and what Google refused, the collector capped and the people the
// collector took out of the policies it kept. Each field is written in the
// findings under the member its comment names.
type GCPBundle struct {
	// Project is the project the bundle was collected from: "project".
	Project GCPProject
	// CollectedAt and Collector are the bundle's "collected_at" and
	// "collector", as the bundle writes them.
	CollectedAt, Collector string
	// Ancestors are the folders and the organisation above the project:
	// "ancestors".
	Ancestors GCPAncestors
	// Pools are the project's workload identity pools: "pools".
	Pools GCPPools
	// ServiceAccounts, Roles and Assets are the statuses of the list of the
	// project's service accounts, of the roles whose permissions were read,
	// and of Cloud Asset's search: "serviceAccounts", "roles" and "assets",
	// each its "status". Values: read, refused, partial.
	ServiceAccounts, Roles, Assets string
	// Doors is every service account the bundle holds, in the order of its
	// unique ID, and Resources every resource whose allow policy binds a
	// workload identity pool's principal or anyone, in the order of its
	// name: "doors", the service accounts first.
	Doors     []GCPDoor
	Resources []GCPResource
	// Refused is every call the bundle says was refused, in its order:
	// "refused".
	Refused []GCPRefusal
	// Limits is every line the bundle says the collector capped or did not
	// keep something with, in its order: "limits".
	Limits []string
	// People is how many members of each policy the collector wrote
	// (removed), as the bundle counts them: "people".
	People []GCPPeople
	digest [sha256.Size]byte
}

// GCPProject is the project a bundle was collected from, as the findings
// write it under "project".
type GCPProject struct {
	// Status is whether Resource Manager's projects.get answered: "status".
	// Values: read, refused.
	Status string
	// ID and Number are the project's ID and number: "id" and "number".
	// When projects.get was refused, one is the one the collection was
	// given and the other is empty.
	ID, Number string
	// Parent is the folder or organisation it is in, "" for none or not
	// read. It is not written in the findings, whose ancestors name it.
	Parent string
}

// GCPAncestors are the folders and the organisation above the project, as
// the findings write them under "ancestors".
type GCPAncestors struct {
	// Status is what the collector says of the list: "status". Values:
	// read, refused, partial.
	Status string
	// Items are the folders and the organisation, in the order of their
	// names: "items".
	Items []GCPAncestor
}

// GCPAncestor is one folder or the organisation above the project.
type GCPAncestor struct {
	// Name is folders/<number> or organizations/<number>: "name".
	Name string
	// Parent is what folders.get answered for a folder, "" for the
	// organisation and for a folder whose folders.get was refused:
	// "parent".
	Parent string
}

// GCPPools are the project's workload identity pools, as the findings
// write them under "pools".
type GCPPools struct {
	// Status is what the collector says of the list: "status". Values:
	// read, refused, partial.
	Status string
	// Items are the pools, in the order of their names: "items".
	Items []GCPPoolListed
}

// GCPPoolListed is one workload identity pool, as the findings write it
// among "pools"."items".
type GCPPoolListed struct {
	// Name is the pool's resource name, as Google wrote it: "name".
	Name string
	// State and Disabled are the pool's state and disabled, as Google wrote
	// them, nil when Google wrote none: "state" and "disabled", null then.
	State    *string
	Disabled *bool
	// Providers is what the collector says of the pool's providers, and
	// Count how many the bundle holds: "providers"."status" and
	// "providers"."count". Values of the status: read, refused, partial.
	Providers string
	Count     int
}

// GCPRefusal is one call the bundle says was refused, in Google's status,
// reason, domain, service and permission, or in the collector's own words
// where Google gave none; Google's message is never in a bundle. It is
// written among "refused" under the bundle's own member names.
type GCPRefusal struct {
	Call, On                                         string
	Code                                             int
	Status, Reason, Domain, Service, Permission, Why string
}

// GCPPeople counts the members of one allow policy the collector wrote
// (removed): Policy names the policy in the collector's words, and Removed
// is how many. It is written among "people" as "policy" and "removed".
type GCPPeople struct {
	Policy  string
	Removed int
}

// GCPDoor is one service account of the bundle, as the findings write it
// among "doors", with its answer.
type GCPDoor struct {
	// Name is the service account's resource name,
	// projects/<project>/serviceAccounts/<email>, which names it as a
	// resource whose allow policy is read; the findings write its email.
	Name string
	// Email, UniqueID and DisplayName are the service account's, as Google
	// wrote them: "email", "uniqueId" and "displayName".
	Email, UniqueID, DisplayName string
	// Disabled is whether Google says the service account is disabled:
	// "disabled". A disabled account is answered as any other: it is a
	// setting its owner can change, and narrows nothing.
	Disabled bool
	// own is its own allow policy, searched each of Cloud Asset's results
	// that names the account, and project what its project's bundle holds
	// that its answer rests on; Policies says the statuses of the policies
	// getIamPolicy read.
	own      policyRead
	searched []*policyRead
	project  *gcpProject
}

// gcpProject is what a project's bundle holds that the doors are answered
// from: the bundle as given, its digest, its lines and where each begins,
// the project, where the bundle writes its number, and its own policy, the
// policies above it with the parent of each, the
// results of Cloud Asset's search, those for the project and for each
// policy above it, the pools with their providers, the roles' permissions
// by name, what was refused and capped, and how many doors take each
// member of a binding as a part (countTouching).
type gcpProject struct {
	raw        []byte
	sha256     string
	lines      int
	lay        layout
	project    GCPProject
	numberAt   int
	policy     policyRead
	above      []policyRead
	parents    []string
	ancestry   string
	results    []searchResult
	onProject  []*policyRead
	onAncestor [][]*policyRead
	pools      []poolRead
	poolList   string
	roles      map[string][]string
	roleList   string
	refused    []GCPRefusal
	limits     []string
	touching   map[string]int
	// rolesRead are the roles read so far, by name (roleOf).
	rolesRead map[string]roleRead
	// poolsBy, poolsRead, wholeRead, placesRead and setsRead are read once
	// each, the first time a door needs them: the pools by the segments of
	// their names, the pools a name a member writes may be, whether a pool's
	// providers were read whole, the grants a member that names a pool
	// places, and what each container's policy gives a door.
	poolsBy    [8]map[poolKey][]int
	poolsRead  map[string][]*poolRead
	wholeRead  map[*poolRead]bool
	placesRead map[string]int
	setsRead   map[setKey]*setRead
	// refusedAt, limitsAt and limitsSorted are taken once each too: where
	// the refusals of a call about a thing are in refused, where the limits
	// of one are in limits, and the places of the limits in the order of
	// their words, by which those that open on a lead stand together.
	refusedAt, limitsAt map[refusalKey][]int
	limitsSorted        []foldedLimit
	// assetList is the status of Cloud Asset's search; digests and
	// roleDigests are the digests of the policies, the pools and the roles
	// taken so far for the doors' digests (gcpdigest.go), the first by the
	// value of the bundle each is, the last by name.
	assetList   string
	digests     map[*node]string
	roleDigests map[string]string
}

// policyRead is one allow policy as the bundle keeps it: the resource it is
// set on, its path in the bundle, its status, and its members, each where
// the bundle writes it, or why the parser did not read it. A policy of
// Cloud Asset's search is searched: it holds only the bindings that
// matched the collector's query (SearchedWords), so it is never the whole
// policy, and its status is partial.
type policyRead struct {
	// node is the policy as the bundle holds it, its status and its
	// policy, or the whole of Cloud Asset's result.
	node                   *node
	resource, path, status string
	members                []memberRead
	unread                 error
	searched               bool
}

// memberRead is one member of a binding of a policy: the parser's reading
// of it, and the string the bundle writes it as, with its path, the
// binding it is in and its place among the binding's members, from which
// a proof binds it again (gcpfix.go).
type memberRead struct {
	gcp.Member
	at      *node
	path    string
	binding *node
	index   int
}

// said is the member as the answer says it: written through the strip the
// collector writes every member through (gcpmembers.go), so that a bundle
// written by hand, which never went through it, cannot make the engine
// print a person. A member the strip keeps whole, a workload identity
// pool's principal, one that names anyone, a service account, a domain, is
// written as it is.
func (m memberRead) said() string { return withoutGooglePeople(m.Text) }

// policySet is the allow policy of one resource as the bundle holds it:
// what getIamPolicy read, nil where the collector asks none for the
// resource, and each of Cloud Asset's results for the resource. container
// is the resource's kind when its policy applies to everything in it, ""
// otherwise. The results and the policy read are one policy read twice, so
// a member a result writes in the same binding as the policy read is the
// policy's member and is not taken twice (membersOfSet).
type policySet struct {
	direct    *policyRead
	searched  []*policyRead
	container string
}

// The kinds of container a policy is set on, as a door names them.
const (
	containerProject      = "project"
	containerFolder       = "folder"
	containerOrganization = "organization"
)

// searchResult is one result of Cloud Asset's search: the resource its
// policy is set on, by its full resource name, the resource's assetType,
// and the policy, whose bindings are those that matched the collector's
// query.
type searchResult struct {
	resource, assetType string
	policy              policyRead
}

// poolRead is one pool as the bundle holds it: its name, its path, its
// state and disabled as written, what the collector says of its
// providers, and the providers, each read by the parser, or why one was
// not.
type poolRead struct {
	// node is the pool as the bundle writes it, providers and all.
	node       *node
	name, path string
	state      *string
	disabled   *bool
	status     string
	providers  []providerRead
	unread     error
}

// providerRead is one provider of a pool: the parser's reading of it, its
// path in the bundle, and where it writes what it admits by.
type providerRead struct {
	provider gcp.Provider
	path     string
	lay      providerLayout
}

// envelope reads what every bundle says before anything of its provider:
// that it is JSON, its format, and its provider, refusing each in the
// words the Entra tenant's reader refuses them in. It gives the provider.
func envelope(raw []byte) (string, error) {
	if len(raw) > MaxBundleBytes {
		return "", fmt.Errorf("this file is larger than %d MB, the most the engine reads of a bundle", MaxBundleBytes>>20)
	}
	if err := nesting(raw, MaxBundleNesting, "bundle"); err != nil {
		return "", err
	}
	var named struct {
		Format   *string `json:"format"`
		Provider *string `json:"provider"`
	}
	if err := json.Unmarshal(raw, &named); err != nil {
		// A value of another kind is said of the file, not of the type of
		// this program it was read into.
		var kind *json.UnmarshalTypeError
		switch {
		case errors.As(err, &kind) && kind.Field == "":
			return "", errors.New("this file is not a CloudArq bundle: it holds no JSON object; give the engine the file cloudarq-collect writes")
		case errors.As(err, &kind):
			return "", fmt.Errorf("this file is not a CloudArq bundle: its %s is not a string; give the engine the file cloudarq-collect writes", kind.Field)
		}
		return "", fmt.Errorf("this file is not a CloudArq bundle (%v); give the engine the file cloudarq-collect writes", err)
	}
	switch {
	case named.Format == nil:
		return "", errors.New("this file is not a CloudArq bundle: it names no format; give the engine the file cloudarq-collect writes")
	case *named.Format != BundleFormat:
		return "", fmt.Errorf("this bundle's format is %+q, and this engine reads %s; if a newer cloudarq-collect wrote it, read it with a newer engine", *named.Format, BundleFormat)
	case named.Provider == nil:
		return "", otherProvider("")
	}
	return *named.Provider, nil
}

// otherProvider is the refusal of a bundle of a provider the reader does
// not read, "" for one that names none: the three the engine reads bundles
// of are named, so that a bundle of a fourth is never taken for one of
// them.
func otherProvider(provider string) error {
	if provider == "" {
		return errors.New("this bundle names no provider, and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects")
	}
	return fmt.Errorf("this bundle is of %+q, and this engine reads bundles of AWS accounts, Entra tenants and Google Cloud projects", provider)
}

// UnreadBundle is why the engine reads no bundle of the provider raw
// names, for a bundle whose provider is none of aws, azure and gcp: its
// size, that it is no JSON, its format, or its provider, in the words each
// reader refuses them in.
func UnreadBundle(raw []byte) error {
	provider, err := envelope(raw)
	if err != nil {
		return err
	}
	if n := providersWritten(raw); n > 1 {
		return fmt.Errorf("this bundle writes the member \"provider\" %d times, in any letter case, and which reader it is for is not known", n)
	}
	return otherProvider(provider)
}

// UnreadFindings is the findings of a bundle the engine reads none of, as
// the readers write theirs for a bundle they refuse: the format and the
// reason alone.
func UnreadFindings(raw []byte) []byte {
	e := &encoder{}
	saved := e.begin()
	e.str("format", FindingsFormat)
	e.str("error", UnreadBundle(raw).Error())
	e.end(saved)
	return e.b
}

// notAsWritten ends every refusal of a bundle whose shape is not the one
// cloudarq-collect gcp writes.
const notAsWritten = ", so this bundle is not as cloudarq-collect wrote it"

// ReadGCPBundle reads a Google Cloud project's bundle, refusing in words a
// person can act on anything that is not one project's bundle in the
// format this reads. Every policy it keeps, a result of Cloud Asset's
// search among them, is read by internal/parse/gcp's ParseMembers and
// every provider by its ParseProvider, as the doors' answers read them; a
// policy or a provider the parser does not read is said in the answer of
// each door that rests on it, and the bundle is read all the same. The
// doors are the service accounts and the resources whose own policy binds
// a pool's principal or anyone, a search result for the project, a folder,
// the organisation or a service account taken beside that resource's
// policy. The digest is of the file as given.
func ReadGCPBundle(raw []byte) (GCPBundle, error) {
	provider, err := envelope(raw)
	if err != nil {
		return GCPBundle{}, err
	}
	if provider != gcpProvider {
		return GCPBundle{}, otherProvider(provider)
	}
	root, err := read(raw)
	if err != nil {
		return GCPBundle{}, fmt.Errorf("this file is not a CloudArq bundle (%v); give the engine the file cloudarq-collect writes", err)
	}
	r := &bundleReader{raw: raw}
	b, p := r.bundle(root)
	if r.err != nil {
		return GCPBundle{}, r.err
	}
	b.digest = sha256.Sum256(raw)
	p.sha256, p.lines = hex.EncodeToString(b.digest[:]), lines(raw)
	for i := range b.Doors {
		b.Doors[i].project = p
	}
	b.Resources = p.resources(p.placeResults(b.Doors))
	p.countTouching(b.Doors, b.Resources)
	return b, nil
}

// bundleReader reads a bundle member by member, keeping the first refusal:
// once one is met, every read after it gives zero values and is never
// looked at.
type bundleReader struct {
	raw []byte
	err error
}

// fail keeps the first refusal, said of the member at path.
func (r *bundleReader) fail(path, format string, args ...any) {
	if r.err == nil {
		r.err = fmt.Errorf("the bundle's %s "+format+notAsWritten, append([]any{path}, args...)...)
	}
}

// object reads the members of an object: each it names once, every one of
// required present, and none but those and optional. It gives nil once a
// refusal is kept.
func (r *bundleReader) object(n *node, path string, required []string, optional ...string) map[string]*node {
	if r.err != nil {
		return nil
	}
	if n.kind != kindObject {
		r.fail(path, "is not an object")
		return nil
	}
	got := map[string]*node{}
	for _, m := range n.members {
		switch {
		case !slices.Contains(required, m.name) && !slices.Contains(optional, m.name):
			r.fail(path, "holds the member %s, which cloudarq-collect gcp does not write", strconv.QuoteToASCII(m.name))
			return nil
		case got[m.name] != nil:
			r.fail(path, "writes the member %s twice, and which of the two is meant is not known", strconv.QuoteToASCII(m.name))
			return nil
		}
		got[m.name] = m.value
	}
	for _, name := range required {
		if got[name] == nil {
			r.fail(path, "has no member %s", strconv.QuoteToASCII(name))
			return nil
		}
	}
	return got
}

// text reads a string.
func (r *bundleReader) text(n *node, path string) string {
	if r.err != nil {
		return ""
	}
	if n.kind != kindString {
		r.fail(path, "is not a string")
		return ""
	}
	return n.text
}

// flag reads true or false.
func (r *bundleReader) flag(n *node, path string) bool {
	if r.err != nil {
		return false
	}
	switch n.kind {
	case kindScalar:
		switch string(r.raw[n.start:n.end]) {
		case "true":
			return true
		case "false":
			return false
		}
	}
	r.fail(path, "is not true or false")
	return false
}

// whole reads a whole number of at least least, written in decimal digits
// with no fraction or exponent.
func (r *bundleReader) whole(n *node, path string, least int) int {
	if r.err != nil {
		return 0
	}
	if n.kind != kindScalar {
		r.fail(path, "is not a number")
		return 0
	}
	// A scalar is a number, true, false or null as JSON writes it, all in
	// ASCII, so it is said as written.
	written := string(r.raw[n.start:n.end])
	v, err := strconv.Atoi(written)
	if err != nil || strings.ContainsAny(written, "+.eE") || v < least {
		r.fail(path, "is %s, which is not a whole number of at least %d", written, least)
		return 0
	}
	return v
}

// list reads the items of a list.
func (r *bundleReader) list(n *node, path string) []*node {
	if r.err != nil {
		return nil
	}
	if n.kind != kindArray {
		r.fail(path, "is not a list")
		return nil
	}
	return n.items
}

// status reads a status, one of statuses.
func (r *bundleReader) status(n *node, path string, statuses []string) string {
	s := r.text(n, path)
	if r.err == nil && !slices.Contains(statuses, s) {
		r.fail(path, "says %+q, which is none of %s", s, prose(statuses))
	}
	return s
}

// listed reads a list as the bundle writes one, {status, items}: its
// status and its items, refusing items under a list refused before
// anything was answered.
func (r *bundleReader) listed(n *node, path string) (string, []*node) {
	m := r.object(n, path, []string{"status", "items"})
	if m == nil {
		return "", nil
	}
	status := r.status(m["status"], path+".status", listStatuses)
	items := r.list(m["items"], path+".items")
	if r.err == nil && status == listRefused && len(items) > 0 {
		r.fail(path, "says refused and holds %s", counted(len(items), "item"))
	}
	return status, items
}

// strings reads a list of strings.
func (r *bundleReader) strings(n *node, path string) []string {
	out := []string{}
	for i, item := range r.list(n, path) {
		out = append(out, r.text(item, path+"["+strconv.Itoa(i)+"]"))
	}
	return out
}

// bundle reads the whole bundle: the members its contract names, in the
// order the doors need them, and the doors.
func (r *bundleReader) bundle(root *node) (GCPBundle, *gcpProject) {
	m := r.object(root, "top level", []string{"format", "provider", "project", "collected_at", "collector", "ancestors", "policy", "pools", "serviceAccounts", "roles", "assets", "refused", "limits", "people"})
	if m == nil {
		return GCPBundle{}, nil
	}
	b := GCPBundle{Doors: []GCPDoor{}, Refused: []GCPRefusal{}, Limits: []string{}, People: []GCPPeople{}}
	p := &gcpProject{raw: r.raw, lay: layout{newlines: newlinesIn(r.raw)}, roles: map[string][]string{}}
	r.text(m["format"], "format")
	r.text(m["provider"], "provider")
	b.CollectedAt = r.text(m["collected_at"], "collected_at")
	b.Collector = r.text(m["collector"], "collector")
	b.Project, p.numberAt = r.project(m["project"])
	p.project = b.Project
	p.policy = r.policy(m["policy"], "policy", "projects/"+cmp.Or(b.Project.ID, b.Project.Number))
	b.Ancestors, p.above = r.ancestors(m["ancestors"])
	p.ancestry = b.Ancestors.Status
	for _, a := range b.Ancestors.Items {
		p.parents = append(p.parents, a.Parent)
	}
	p.onAncestor = make([][]*policyRead, len(p.above))
	b.Pools, p.pools = r.pools(m["pools"], b.Project)
	p.poolList = b.Pools.Status
	b.ServiceAccounts, b.Doors = r.serviceAccounts(m["serviceAccounts"])
	b.Roles = r.roles(m["roles"], p.roles)
	p.roleList = b.Roles
	b.Assets, p.results = r.searched(m["assets"])
	p.assetList = b.Assets
	b.Refused = r.refusals(m["refused"])
	b.Limits = r.strings(m["limits"], "limits")
	b.People = r.people(m["people"])
	p.refused, p.limits = b.Refused, b.Limits
	return b, p
}

// project reads the project: read, with its ID, a number and a parent that
// is a folder, the organisation or none; or refused, with the ID or the
// number it was given. It gives where the bundle writes the number too.
func (r *bundleReader) project(n *node) (GCPProject, int) {
	m := r.object(n, "project", []string{"status", "id", "number", "parent"})
	if m == nil {
		return GCPProject{}, 0
	}
	p := GCPProject{
		Status: r.status(m["status"], "project.status", documentStatuses),
		ID:     r.text(m["id"], "project.id"),
		Number: r.text(m["number"], "project.number"),
		Parent: r.text(m["parent"], "project.parent"),
	}
	switch {
	case r.err != nil:
	case p.Number != "" && !digits(p.Number):
		r.fail("project.number", "is %+q, which is not a project's number", p.Number)
	case p.ID != "" && !segmentOf(p.ID):
		r.fail("project.id", "is %+q, which is not a project's ID", p.ID)
	case p.Status == listRead && (p.ID == "" || p.Number == ""):
		r.fail("project", "says read and names no ID or no number")
	case p.Status == listRefused && p.ID == "" && p.Number == "":
		r.fail("project", "names neither an ID nor a number")
	case p.Parent != "" && !ancestorName(p.Parent):
		r.fail("project.parent", "is %+q, which is neither folders/<number> nor organizations/<number>", p.Parent)
	}
	return p, m["number"].start
}

// policy reads one policy as the bundle keeps it, {status, policy}: read,
// with the policy, or refused, with null; and the members of a policy read,
// each located in the bundle.
func (r *bundleReader) policy(n *node, path, resource string) policyRead {
	m := r.object(n, path, []string{"status", "policy"})
	if m == nil {
		return policyRead{}
	}
	p := policyRead{node: n, resource: resource, path: path, status: r.status(m["status"], path+".status", documentStatuses)}
	kept := m["policy"]
	switch {
	case r.err != nil:
		return p
	case p.status == listRefused && !isNull(kept, r.raw):
		r.fail(path, "says refused and holds a policy")
	case p.status == listRead && kept.kind != kindObject:
		r.fail(path+".policy", "is not an object, and a policy read is one")
	case p.status == listRead:
		p.members, p.unread = membersOf(kept, r.raw, path+".policy")
	}
	return p
}

// ancestors reads the folders and the organisation above the project, each
// with its policy, in the order of their names.
func (r *bundleReader) ancestors(n *node) (GCPAncestors, []policyRead) {
	status, items := r.listed(n, "ancestors")
	out := GCPAncestors{Status: status, Items: []GCPAncestor{}}
	var policies []policyRead
	named := map[string]bool{}
	for i, item := range items {
		path := "ancestors.items[" + strconv.Itoa(i) + "]"
		m := r.object(item, path, []string{"name", "parent", "policy"})
		if m == nil {
			break
		}
		a := GCPAncestor{Name: r.text(m["name"], path+".name"), Parent: r.text(m["parent"], path+".parent")}
		switch {
		case r.err != nil:
		case !ancestorName(a.Name):
			r.fail(path+".name", "is %+q, which is neither folders/<number> nor organizations/<number>", a.Name)
		case a.Parent != "" && !ancestorName(a.Parent):
			r.fail(path+".parent", "is %+q, which is neither folders/<number> nor organizations/<number>", a.Parent)
		case named[a.Name]:
			r.fail("ancestors", "names %+q twice", a.Name)
		}
		named[a.Name] = true
		out.Items = append(out.Items, a)
		policies = append(policies, r.policy(m["policy"], path+".policy", a.Name))
	}
	if r.err != nil {
		return GCPAncestors{}, nil
	}
	order := func(x, y GCPAncestor) int { return strings.Compare(x.Name, y.Name) }
	slices.SortStableFunc(out.Items, order)
	slices.SortStableFunc(policies, func(x, y policyRead) int { return strings.Compare(x.resource, y.resource) })
	return out, policies
}

// pools reads the project's pools, each with its providers, in the order of
// their names. A pool is the project's, by its ID or its number, unless
// projects.get was refused, when the one not given is not known.
func (r *bundleReader) pools(n *node, project GCPProject) (GCPPools, []poolRead) {
	status, items := r.listed(n, "pools")
	out := GCPPools{Status: status, Items: []GCPPoolListed{}}
	var pools []poolRead
	named := map[string]bool{}
	for i, item := range items {
		path := "pools.items[" + strconv.Itoa(i) + "]"
		m := r.object(item, path, []string{"name", "providers"}, "state", "disabled", "mode", "expireTime")
		if m == nil {
			break
		}
		p := poolRead{node: item, name: r.text(m["name"], path+".name"), path: path}
		if m["state"] != nil {
			state := r.text(m["state"], path+".state")
			p.state = &state
		}
		if m["disabled"] != nil {
			disabled := r.flag(m["disabled"], path+".disabled")
			p.disabled = &disabled
		}
		for _, label := range []string{"mode", "expireTime"} {
			if m[label] != nil {
				r.text(m[label], path+"."+label)
			}
		}
		pool, ok := poolNameOf(p.name)
		switch {
		case r.err != nil:
		case !ok:
			r.fail(path+".name", "is %+q, which is not projects/<project>/locations/<location>/workloadIdentityPools/<pool>", p.name)
		case pool.project != project.ID && pool.project != project.Number && project.Status == listRead:
			r.fail(path+".name", "names the pool %+q, which is not one of project %+q's", p.name, project.ID)
		case named[p.name]:
			r.fail("pools", "names the pool %+q twice", p.name)
		}
		named[p.name] = true
		var held int
		p.status, p.providers, held, p.unread = r.providers(m["providers"], path+".providers", p.name, project)
		pools = append(pools, p)
		out.Items = append(out.Items, GCPPoolListed{Name: p.name, State: p.state, Disabled: p.disabled, Providers: p.status, Count: held})
	}
	if r.err != nil {
		return GCPPools{}, nil
	}
	slices.SortStableFunc(out.Items, func(x, y GCPPoolListed) int { return strings.Compare(x.Name, y.Name) })
	slices.SortStableFunc(pools, func(x, y poolRead) int { return strings.Compare(x.name, y.name) })
	return out, pools
}

// providers reads a pool's providers: each an object whose name is one of
// the pool's providers, named once, and read by the parser as Google's
// one provider of the project (readProvider); a provider the parser does
// not read is why the pool's providers were not read, and the others are
// still read. held is how many the bundle holds, read or not.
func (r *bundleReader) providers(n *node, path, pool string, project GCPProject) (status string, read []providerRead, held int, unread error) {
	status, items := r.listed(n, path)
	names := map[string]bool{}
	for i, item := range items {
		at := path + ".items[" + strconv.Itoa(i) + "]"
		if item.kind != kindObject {
			r.fail(at, "is not an object, and a provider is one")
			return "", nil, 0, nil
		}
		var name string
		named := 0
		for _, m := range item.members {
			if m.name == "name" {
				named++
				name = r.text(m.value, at+".name")
			}
		}
		id, ok := strings.CutPrefix(name, pool+"/providers/")
		switch {
		case r.err != nil:
			return "", nil, 0, nil
		case named != 1:
			r.fail(at, "writes the member \"name\" %d times, and a provider names itself once", named)
			return "", nil, 0, nil
		case !ok || id == "" || strings.Contains(id, "/"):
			r.fail(at+".name", "is %+q, which is not one of the pool %+q's providers", name, pool)
			return "", nil, 0, nil
		case names[name]:
			r.fail(path, "names the provider %+q twice", name)
			return "", nil, 0, nil
		}
		names[name] = true
		provider, err := readProvider(r.raw[item.start:item.end], project)
		if err != nil {
			if unread == nil {
				unread = fmt.Errorf("the provider %+q was not read: %v", name, err)
			}
			continue
		}
		read = append(read, providerRead{provider: provider, path: at, lay: providerLayoutOf(item, r.raw)})
	}
	return status, read, len(items), unread
}

// readProvider reads one provider of the bundle's project. Where Resource
// Manager answered for the project, and the number it gave is an int64, as
// Google defines a project's number, its ID and that number are the
// parser's to place a provider by (gcp.ParseProviderOfProject), which uses
// them only for a name that spells the project by that ID, and a number of
// at least one: such a name is read as Google names it, by number, so that
// its default audience and the pool a member names by number are known.
// Everywhere else the provider is read as ParseProvider reads it alone, and
// no number is guessed: a project projects.get did not answer for names
// one of its two spellings, given to the collector, and nothing vouches for
// the other.
func readProvider(raw []byte, project GCPProject) (gcp.Provider, error) {
	number, err := strconv.ParseInt(project.Number, 10, 64)
	if project.Status != listRead || err != nil {
		return gcp.ParseProvider(raw)
	}
	return gcp.ParseProviderOfProject(raw, gcp.Project{ID: project.ID, Number: number})
}

// serviceAccounts reads the project's service accounts, each with its
// policy, as doors in the order of their unique IDs.
func (r *bundleReader) serviceAccounts(n *node) (string, []GCPDoor) {
	status, items := r.listed(n, "serviceAccounts")
	doors := []GCPDoor{}
	ids, emails := map[string]bool{}, map[string]bool{}
	for i, item := range items {
		path := "serviceAccounts.items[" + strconv.Itoa(i) + "]"
		m := r.object(item, path, []string{"name", "email", "uniqueId", "disabled", "displayName", "policy"})
		if m == nil {
			break
		}
		d := GCPDoor{
			Name:        r.text(m["name"], path+".name"),
			Email:       r.text(m["email"], path+".email"),
			UniqueID:    r.text(m["uniqueId"], path+".uniqueId"),
			Disabled:    r.flag(m["disabled"], path+".disabled"),
			DisplayName: r.text(m["displayName"], path+".displayName"),
		}
		project, email, named := serviceAccountName(d.Name)
		switch {
		case r.err != nil:
		case !named || email != d.Email || !segmentOf(project):
			r.fail(path+".name", "is %+q, which is not projects/<project>/serviceAccounts/<its email>", d.Name)
		case d.Email == "" || strings.ContainsAny(d.Email, "/ "):
			r.fail(path+".email", "is %+q, which is not a service account's email", d.Email)
		case !digits(d.UniqueID):
			r.fail(path+".uniqueId", "is %+q, which is not a number", d.UniqueID)
		case ids[d.UniqueID]:
			r.fail("serviceAccounts", "names the service account %+q twice", d.UniqueID)
		case emails[d.Email]:
			r.fail("serviceAccounts", "names two service accounts by one email")
		}
		ids[d.UniqueID], emails[d.Email] = true, true
		d.own = r.policy(m["policy"], path+".policy", d.Name)
		doors = append(doors, d)
	}
	if r.err != nil {
		return "", nil
	}
	slices.SortStableFunc(doors, func(x, y GCPDoor) int {
		return cmp.Or(cmp.Compare(len(x.UniqueID), len(y.UniqueID)), strings.Compare(x.UniqueID, y.UniqueID))
	})
	return status, doors
}

// roles reads the roles whose permissions were read into permissions, by
// name, each named once.
func (r *bundleReader) roles(n *node, permissions map[string][]string) string {
	status, items := r.listed(n, "roles")
	for i, item := range items {
		path := "roles.items[" + strconv.Itoa(i) + "]"
		m := r.object(item, path, []string{"name", "includedPermissions"})
		if m == nil {
			break
		}
		name := r.text(m["name"], path+".name")
		included := r.strings(m["includedPermissions"], path+".includedPermissions")
		switch {
		case r.err != nil:
		case name == "":
			r.fail(path+".name", "is empty, and a role has a name")
		case permissions[name] != nil:
			r.fail("roles", "names the role %+q twice", name)
		}
		permissions[name] = included
	}
	return status
}

// searched reads Cloud Asset's search: the list's status and each result,
// the full resource name of the resource its policy is set on, its
// assetType, and its policy, whose members are read and located as every
// policy's are. A result names its resource, since a policy is set on one,
// and every member it writes is of the type Google gives it; what it says
// of the resource's project, folders and organization is read and not
// kept, since the bindings above a resource are those of the containers
// the bundle read. A result that is not an object, or names what a result
// does not, is no result.
func (r *bundleReader) searched(n *node) (string, []searchResult) {
	status, items := r.listed(n, "assets")
	var out []searchResult
	for i, item := range items {
		path := "assets.items[" + strconv.Itoa(i) + "]"
		m := r.object(item, path, []string{"resource"}, "assetType", "project", "folders", "organization", "policy")
		if m == nil {
			break
		}
		res := searchResult{resource: r.text(m["resource"], path+".resource")}
		if m["assetType"] != nil {
			res.assetType = r.text(m["assetType"], path+".assetType")
		}
		for _, label := range []string{"project", "organization"} {
			if m[label] != nil {
				r.text(m[label], path+"."+label)
			}
		}
		if m["folders"] != nil {
			r.strings(m["folders"], path+".folders")
		}
		rest, full := strings.CutPrefix(res.resource, "//")
		switch {
		case r.err != nil:
		case !full || rest == "" || strings.HasPrefix(rest, "/"):
			r.fail(path+".resource", "is %+q, which is not a full resource name, //<service>/<resource>", res.resource)
		case m["policy"] == nil:
		case m["policy"].kind != kindObject:
			r.fail(path+".policy", "is not an object, and a policy is one")
		default:
			res.policy = policyRead{node: item, resource: res.resource, path: path, status: listPartial, searched: true}
			res.policy.members, res.policy.unread = membersOf(m["policy"], r.raw, path+".policy")
		}
		out = append(out, res)
	}
	return status, out
}

// refusals reads what the bundle says was refused, in its order.
func (r *bundleReader) refusals(n *node) []GCPRefusal {
	out := []GCPRefusal{}
	for i, item := range r.list(n, "refused") {
		path := "refused[" + strconv.Itoa(i) + "]"
		m := r.object(item, path, []string{"call", "on", "code", "status", "reason", "domain", "service", "permission", "why"})
		if m == nil {
			break
		}
		out = append(out, GCPRefusal{
			Call:       r.text(m["call"], path+".call"),
			On:         r.text(m["on"], path+".on"),
			Code:       r.whole(m["code"], path+".code", 0),
			Status:     r.text(m["status"], path+".status"),
			Reason:     r.text(m["reason"], path+".reason"),
			Domain:     r.text(m["domain"], path+".domain"),
			Service:    r.text(m["service"], path+".service"),
			Permission: r.text(m["permission"], path+".permission"),
			Why:        r.text(m["why"], path+".why"),
		})
	}
	return out
}

// people reads how many members of each policy the collector wrote
// (removed), in the bundle's order: at least one for each policy it names,
// since a policy with none has no entry.
func (r *bundleReader) people(n *node) []GCPPeople {
	out := []GCPPeople{}
	for i, item := range r.list(n, "people") {
		path := "people[" + strconv.Itoa(i) + "]"
		m := r.object(item, path, []string{"policy", "removed"})
		if m == nil {
			break
		}
		out = append(out, GCPPeople{Policy: r.text(m["policy"], path+".policy"), Removed: r.whole(m["removed"], path+".removed", 1)})
	}
	return out
}

// membersOf reads the members of one policy the bundle keeps, at path: the
// parser's reading of each, and the string the bundle writes it as, found
// in the order the parser reads them, binding by binding and member by
// member. A policy the parser does not read is the error, said of the
// resource by whoever reads the door; a member the two readings do not
// place alike is an error too, never a wrong quotation.
func membersOf(policy *node, raw []byte, path string) ([]memberRead, error) {
	members, err := gcp.ParseMembers(raw[policy.start:policy.end])
	if err != nil {
		return nil, err
	}
	var located []memberRead
	for _, m := range policy.members {
		if m.name != "bindings" || m.value.kind != kindArray {
			continue
		}
		for i, binding := range m.value.items {
			for _, inner := range binding.members {
				if inner.name != "members" || inner.value.kind != kindArray {
					continue
				}
				for j, item := range inner.value.items {
					located = append(located, memberRead{at: item, path: fmt.Sprintf("%s.bindings[%d].members[%d]", path, i, j), binding: binding, index: j})
				}
			}
		}
	}
	if len(located) != len(members) {
		return nil, fmt.Errorf("locate its members: the policy writes %d and the parser read %d", len(located), len(members))
	}
	for k := range located {
		if located[k].at.kind != kindString || located[k].at.text != members[k].Text {
			return nil, fmt.Errorf("locate its members: member %d as located differs from the member the parser read", k+1)
		}
		located[k].Member = members[k]
	}
	return located, nil
}

// poolSegments are a pool's name taken apart: its project, location and
// pool ID.
type poolSegments struct{ project, location, pool string }

// poolNameOf takes a pool's name apart, projects/<project>/locations/<location>/workloadIdentityPools/<pool>,
// each value present, as internal/parse/gcp writes a Member's Pool.
func poolNameOf(name string) (poolSegments, bool) {
	parts := strings.Split(name, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "workloadIdentityPools" {
		return poolSegments{}, false
	}
	if parts[1] == "" || parts[3] == "" || parts[5] == "" {
		return poolSegments{}, false
	}
	return poolSegments{project: parts[1], location: parts[3], pool: parts[5]}, true
}

// serviceAccountName takes a service account's name apart,
// projects/<project>/serviceAccounts/<email>.
func serviceAccountName(name string) (project, email string, ok bool) {
	parts := strings.Split(name, "/")
	if len(parts) != 4 || parts[0] != "projects" || parts[2] != "serviceAccounts" {
		return "", "", false
	}
	return parts[1], parts[3], true
}

// ancestorName is whether name is folders/<number> or
// organizations/<number>.
func ancestorName(name string) bool {
	kind, number, ok := strings.Cut(name, "/")
	return ok && (kind == "folders" || kind == "organizations") && digits(number)
}

// digits is whether s is one or more ASCII digits.
func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// segmentOf is whether s is one segment of a resource name: present, and
// holding no "/".
func segmentOf(s string) bool { return s != "" && !strings.Contains(s, "/") }

// maxAnswersBytes bounds the bytes of the answers one bundle's findings
// write, as JSON, all doors together. Every service account takes the
// members bound on its project, folders and organisation, each met with
// every provider of its pool, and counts the members outside federation
// bound there, so the answers grow as accounts by members by providers,
// while the bundle is bounded only by its bytes: a bundle of 30,425 bytes,
// 40 accounts by 40 members by 10 providers, gave 140 MB of findings.
// Answering doors of 400 grants each as JSON, the command took 1.9 s and
// a peak of 172 MB of memory for findings of 21 MB, 3.6 s and 280 MB for
// 39 MB, 6.9 s and 328 MB for 74 MB, and 13.5 s and 551 MB for 145 MB;
// under this bound, each of the last three took 3.4 s and at most 251 MB.
// It holds the answers to half the most the engine reads of a bundle
// (MaxBundleBytes).
const maxAnswersBytes = 32 << 20

// GCPAnswering answers the doors of one bundle, with the owners declared,
// in the order its findings write them, every service account and then
// every resource, and holds their answers to maxAnswersBytes in all: the
// door whose answer would take them past it is not answered, nor is any
// door after it, each a sentence in Error saying so and why, never Nobody
// and never a door read whole. Door and Resource are called in that order,
// as the findings and the command's text call them, so that the same
// bundle and owners give the same answers to both.
type GCPAnswering struct {
	owners  []byte
	written int
	past    bool
}

// Answering answers the bundle's doors with the owners declared, one a
// line, under the bound on what its findings write.
func (b GCPBundle) Answering(owners []byte) *GCPAnswering {
	return &GCPAnswering{owners: owners}
}

// Door is the service account's answer, or why it is not answered.
func (s *GCPAnswering) Door(d GCPDoor) GCPAnswer {
	return s.answer(serviceAccount, func() GCPAnswer { return d.Answer(s.owners) })
}

// Resource is the resource's answer, or why it is not answered.
func (s *GCPAnswering) Resource(r GCPResource) GCPAnswer {
	return s.answer(r.of, func() GCPAnswer { return r.Answer(s.owners) })
}

// answer is the door's answer, answered by answer, and counted against the
// bound; past it, the sentence that says why, the door not answered at all
// once a door before it was not.
func (s *GCPAnswering) answer(of door, answer func() GCPAnswer) GCPAnswer {
	if s.past {
		return answersBeyond(of, "answering a door before it would have taken")
	}
	a := answer()
	written := len(a.JSON())
	if s.written+written > maxAnswersBytes {
		s.past = true
		return answersBeyond(of, "answering it would take")
	}
	s.written += written
	return a
}

// answersBeyond is the answer of a door of the kind of, which the bound on
// a bundle's answers leaves unanswered, as lead says it was reached.
func answersBeyond(of door, lead string) GCPAnswer {
	why := fmt.Sprintf("%s the answers of this bundle's doors, in the order its findings write them, past %d MB, the most the engine writes of one bundle's answers, so who can %s is not answered", lead, maxAnswersBytes>>20, of.enter())
	return GCPAnswer{Answer: Answer{V: gcpVersion, Error: why, Grants: []Grant{}, beyondABound: true}, Dialect: gcpDialect, of: of}
}

// GCPFindings reads a Google Cloud project's bundle and renders its
// findings as JSON: every door, each service account and each resource,
// answered with the owners declared, one a line, as a door's Answer takes
// them, beside what the bundle says of the project and of each list it
// read; and engine, this engine's name and version. A bundle this does not
// read renders as the format and the reason alone.
func GCPFindings(bundle, owners []byte, engine string) []byte {
	return AppendGCPFindings(nil, bundle, owners, engine)
}

// AppendGCPFindings appends to dst what GCPFindings renders and returns the
// extended buffer. The findings are written as the AWS and Entra findings
// are, member by member and byte for byte the same for the same bundle and
// owners: format; provider, which is gcp; project, its ID, number and
// status; ancestors, the list's status and each folder's or the
// organisation's name and parent; pools, the list's status and each pool's
// name, state and disabled, null where Google wrote none, and its
// providers' status and how many the bundle holds; serviceAccounts, roles
// and assets, each list's status, and for assets, where a resource Cloud
// Asset's search alone found is a door, the sentence that says once what
// its results hold; collected_at, collector, engine and bundle_sha256;
// doors, each service account with its kind, service-account, its unique
// ID, email, display name and disabled, then each resource with its kind,
// resource, the resource's kind, left out where Cloud Asset's search gave
// none, and its full name, each with the allow policies its answer rests
// on and their statuses, and its answer, under the bound on what a
// bundle's answers hold (GCPAnswering); then refused, each call as the
// bundle writes it; limits; and people, each policy with how many of its
// members the collector wrote (removed).
func AppendGCPFindings(dst, bundle, owners []byte, engine string) []byte {
	e := &encoder{b: dst}
	saved := e.begin()
	e.str("format", FindingsFormat)
	b, err := ReadGCPBundle(bundle)
	if err != nil {
		e.str("error", err.Error())
		e.end(saved)
		return e.b
	}
	e.str("provider", gcpProvider)
	e.key("project")
	inner := e.begin()
	e.str("id", b.Project.ID)
	e.str("number", b.Project.Number)
	e.str("status", b.Project.Status)
	e.end(inner)
	e.key("ancestors")
	inner = e.begin()
	e.str("status", b.Ancestors.Status)
	e.key("items")
	e.b = append(e.b, '[')
	for i, a := range b.Ancestors.Items {
		e.comma(i)
		item := e.begin()
		e.str("name", a.Name)
		e.str("parent", a.Parent)
		e.end(item)
	}
	e.b = append(e.b, ']')
	e.end(inner)
	e.key("pools")
	inner = e.begin()
	e.str("status", b.Pools.Status)
	e.key("items")
	e.b = append(e.b, '[')
	for i, p := range b.Pools.Items {
		e.comma(i)
		item := e.begin()
		e.str("name", p.Name)
		e.optional("state", p.State)
		e.key("disabled")
		if p.Disabled == nil {
			e.null()
		} else {
			e.b = strconv.AppendBool(e.b, *p.Disabled)
		}
		e.key("providers")
		providers := e.begin()
		e.str("status", p.Providers)
		e.num("count", p.Count)
		e.end(providers)
		e.end(item)
	}
	e.b = append(e.b, ']')
	e.end(inner)
	e.status("serviceAccounts", b.ServiceAccounts)
	e.status("roles", b.Roles)
	e.key("assets")
	inner = e.begin()
	e.str("status", b.Assets)
	e.strOmit("sentence", b.SearchedWords())
	e.end(inner)
	e.str("collected_at", b.CollectedAt)
	e.str("collector", b.Collector)
	e.str("engine", engine)
	e.str("bundle_sha256", hex.EncodeToString(b.digest[:]))
	e.key("doors")
	e.b = append(e.b, '[')
	answers := b.Answering(owners)
	for i, d := range b.Doors {
		e.comma(i)
		door := e.begin()
		e.str("door", doorServiceAccount)
		e.str("uniqueId", d.UniqueID)
		e.str("email", d.Email)
		e.str("displayName", d.DisplayName)
		e.boolean("disabled", d.Disabled)
		e.policies(d.Policies())
		e.key("answer")
		e.gcpAnswer(answers.Door(d))
		e.str("door_sha256", d.Digest())
		e.end(door)
	}
	for i, d := range b.Resources {
		e.comma(len(b.Doors) + i)
		door := e.begin()
		e.str("door", doorResource)
		e.strOmit("kind", d.Kind)
		e.str("name", d.Name)
		e.policies(d.Policies())
		e.key("answer")
		e.gcpAnswer(answers.Resource(d))
		e.str("door_sha256", d.Digest())
		e.end(door)
	}
	e.b = append(e.b, ']')
	e.key("refused")
	e.b = append(e.b, '[')
	for i, r := range b.Refused {
		e.comma(i)
		refusal := e.begin()
		e.str("call", r.Call)
		e.str("on", r.On)
		e.num("code", r.Code)
		e.str("status", r.Status)
		e.str("reason", r.Reason)
		e.str("domain", r.Domain)
		e.str("service", r.Service)
		e.str("permission", r.Permission)
		e.str("why", r.Why)
		e.end(refusal)
	}
	e.b = append(e.b, ']')
	e.strings("limits", b.Limits)
	e.key("people")
	e.b = append(e.b, '[')
	for i, p := range b.People {
		e.comma(i)
		people := e.begin()
		e.str("policy", p.Policy)
		e.num("removed", p.Removed)
		e.end(people)
	}
	e.b = append(e.b, ']')
	e.end(saved)
	return e.b
}

// policies writes the allow policies a door's answer rests on, each by its
// resource and its status, under "policies".
func (e *encoder) policies(policies []GCPPolicyStatus) {
	e.key("policies")
	e.b = append(e.b, '[')
	for k, p := range policies {
		e.comma(k)
		policy := e.begin()
		e.str("resource", p.Resource)
		e.str("status", p.Status)
		e.end(policy)
	}
	e.b = append(e.b, ']')
}

// doorServiceAccount is the kind of door the findings write a service
// account's as, under "door".
const doorServiceAccount = "service-account"

// NoDoorWords is what the text of a bundle that holds no service account
// says in place of the service accounts' answers, before those of any
// resource, so that a list read empty, refused or partial is never
// silence: whether the list was read, and that no service account is a
// door here.
func (b GCPBundle) NoDoorWords() string {
	switch b.ServiceAccounts {
	case listRead:
		return "The project's list of service accounts was read whole and holds none, so no service account of it is a door here."
	case listRefused:
		return "The project's list of service accounts was refused, so which service accounts it holds, and who can act as them, is not known."
	}
	return "The project's list of service accounts was read in part and holds none of those read, so which service accounts it holds, and who can act as them, is not known."
}

// DoorsNotWhole reports whether the project's list of service accounts,
// or Cloud Asset's search of the policies set on its resources, was
// refused or read in part, so that a service account or a resource, either
// of which could admit anyone, may be missing from the bundle. A project
// without Cloud Asset read is one such, until that read is granted.
func (b GCPBundle) DoorsNotWhole() bool {
	return b.ServiceAccounts != "read" || b.Assets != "read"
}

// Verdict is the project's verdict, with the owners declared, as a gate
// reads the whole bundle: every service account's and every resource's
// answer's verdict, answered in the order and under the bound its
// findings answer them, held together, and the bundle's own
// (ofBundle).
func (b GCPBundle) Verdict(owners []byte) Verdict {
	var v Verdict
	answers := b.Answering(owners)
	for _, door := range b.Doors {
		v = v.join(answers.Door(door).bundled())
	}
	for _, resource := range b.Resources {
		v = v.join(answers.Resource(resource).bundled())
	}
	return v.ofBundle(len(b.Refused) > 0 || len(b.Limits) > 0, b.DoorsNotWhole())
}
