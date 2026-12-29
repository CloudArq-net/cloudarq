package report

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/errorf"
	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/evidence/sha256"
	"github.com/CloudArq-net/cloudarq/internal/jsonread"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A collector's bundle in, findings out: every role of one AWS account
// answered with the owners the reader declared, in the shape a scan's
// findings are kept in. Each answer is the one AdmitsFor renders for the
// role's trust policy, with owners more placed as the reader's, each
// recognised, which the answer keeps apart from what was declared: the
// account the bundle was read from, and a SAML provider that account's IAM
// Identity Center roles trust. Beside it, a role AWS
// made for one of its services says so (managed.go), which reads the trust
// of a role on AWS's path and nothing else, and never touches the answer;
// and the owners the bundle's AWS Organization names, which only the
// reader can say are theirs, are asked about, with what a yes would move.

// BundleFormat is the one bundle this reads, as cloudarq-collect writes it;
// FindingsFormat is what it writes.
const (
	BundleFormat   = "cloudarq.collect/v1"
	FindingsFormat = "cloudarq.findings/v1"
)

// MaxBundleBytes bounds the bundle read. IAM holds at most 10,000 roles in an
// account (MaxBundleRoles), and a trust policy at most 2,048 characters at the
// default quota, which is about 20 MB of policies, before what JSON's escapes
// and each role's other fields add. An account at IAM's largest quotas, or
// one whose roles each list many services, can be past the bound, and is
// refused rather than read in part.
const MaxBundleBytes = 64 << 20

// MaxBundleRoles is IAM's ceiling on the roles in one account: "Roles per
// account", default quota 1000, maximum quota 10000
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html,
// read on 2026-12-22).
const MaxBundleRoles = 10000

// Bundle is a collector's bundle as the engine reads it: whose roles they
// are, the AWS Organization that account is in, the roles, and what the
// collector could not read.
type Bundle struct {
	Account      string
	Partition    string
	Alias        *string
	Organization Organization
	CollectedAt  *string
	Collector    *string
	Roles        []BundleRole
	// SAMLProviders are the account's SAML sign-in providers, nil where the
	// bundle does not say which it has.
	SAMLProviders *[]SAMLProvider
	Refused       []BundleRefusal
	Limits        []string
	digest        [sha256.Size]byte
	// identityCenter is the providers recognised as the ones the account's
	// IAM Identity Center roles trust, read once with the roles, since every
	// role's answer recognises them.
	identityCenter []ring.Declaration
	// members are the memberships the bundle holds (heldMembers), which
	// every role's answer is placed with.
	members []ring.Declaration
	// rolesNotWhole records that the list of the account's roles was
	// refused or capped, or that its pages do not hold it whole
	// (RolesNotWhole); rolesUnrecorded, the second alone, which no
	// refusal or limit says (RolesUnrecorded).
	rolesNotWhole, rolesUnrecorded bool
	// followed is the bundle's roles followed for the owners followedFor
	// (Following), nil until they are.
	followed    *callers
	followedFor string
}

// BundleRole is one role: its ARN, its name, its path, its trust policy's
// text, and, when AWS made it for one of its services, what it is. Path is
// nil when the bundle lists the role with no path: cloudarq-collect has
// written every role's path since its first release, and a bundle written
// without one was read before the engine read paths, under the same
// format, so it is read still, the path not known.
type BundleRole struct {
	Arn      string
	Name     string
	Path     *string
	Document []byte
	Managed  *Managed
	// Use is when AWS last recorded the role used, as GetRole's
	// RoleLastUsed beside it in the bundle says (use.go); nil where the
	// bundle carries none, which is not read.
	Use *Use
	// Services is which services AWS recorded the role used with, as the
	// last-accessed job's answer beside it says (services.go); nil where
	// the bundle carries none, which is not read.
	Services *Services
	// UseNotRead and ServicesNotRead are why the collector did not read each,
	// in its words and without the people AWS's name, and "" where the bundle
	// does not say (notRead).
	UseNotRead, ServicesNotRead string
}

// Organization is what a bundle says of the AWS Organization its account is
// in: the organization's ID, the account that manages it and its feature
// set, for a member. A bundle written before cloudarq-collect read
// Organizations carries nothing about it, which is not read, never an
// account in none.
type Organization struct {
	// Status is what the bundle says. Values: member, not-a-member,
	// refused, not-read.
	Status            string
	ID                string
	ManagementAccount string
	FeatureSet        string
}

// The statuses of an Organization, as the bundle and the findings write them.
const (
	orgMember  = "member"
	orgNone    = "not-a-member"
	orgRefused = "refused"
	orgNotRead = "not-read"
)

// describeCall is the call a bundle lists as refused when the collector
// could not read the Organization.
const describeCall = "organizations:DescribeOrganization"

// BundleRefusal is one call the cloud refused while the bundle was
// collected, in the cloud's own code and words, but for the people an ARN
// in them names, each read as (removed).
type BundleRefusal struct {
	Call, Code, Message string
}

// collected is the bundle's JSON, the members this reads and no other.
type collected struct {
	Format       *string `json:"format"`
	Provider     string  `json:"provider"`
	Account      string  `json:"account"`
	Partition    string  `json:"partition"`
	Alias        *string `json:"alias"`
	Organization *struct {
		Status               string `json:"status"`
		ID                   string `json:"id"`
		Arn                  string `json:"arn"`
		ManagementAccount    string `json:"management_account"`
		ManagementAccountArn string `json:"management_account_arn"`
		FeatureSet           string `json:"feature_set"`
	} `json:"organization"`
	CollectedAt *string `json:"collected_at"`
	Collector   *string `json:"collector"`
	// A page's Roles and IsTruncated are read as pointers, so that a page
	// that holds no list of roles, or a last page that does not say whether
	// more follow, which the collector never writes, is told from one that
	// says so (rolesNotWhole).
	Pages []*struct {
		Roles *[]struct {
			Path                     *string `json:"Path"`
			RoleName                 string  `json:"RoleName"`
			RoleID                   string  `json:"RoleId"`
			Arn                      string  `json:"Arn"`
			CreateDate               *string `json:"CreateDate"`
			AssumeRolePolicyDocument *string `json:"AssumeRolePolicyDocument"`
			// RoleLastUsed is GetRole's, which the collector keeps beside
			// the role ListRoles listed, when it asked GetRole of it.
			RoleLastUsed *recordedUse `json:"RoleLastUsed"`
			// ServiceLastAccessedDetails is the last-accessed job's
			// answer, which the collector keeps beside the role when it
			// ran the job for it.
			ServiceLastAccessedDetails *recordedServices `json:"ServiceLastAccessedDetails"`
			// LastUseNotRead and ServicesNotRead are the collector's own: why
			// it did not read the one, or the other.
			LastUseNotRead  *string `json:"last_use_not_read"`
			ServicesNotRead *string `json:"services_not_read"`
		} `json:"Roles"`
		IsTruncated *bool `json:"IsTruncated"`
	} `json:"pages"`
	// Regions is account:ListRegions's answer, which the collector keeps
	// when it read the account's Regions (regions.go).
	Regions *[]recordedRegion `json:"regions"`
	// SAMLProviders is what the collector read of the account's SAML sign-in
	// providers (samlproviders.go).
	SAMLProviders *[]recordedProvider `json:"saml_providers"`
	Refused       []struct {
		Call    string `json:"call"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"refused"`
	Limits []string `json:"limits"`
}

// ReadBundle reads a bundle, refusing in words a person can act on
// anything that is not one AWS account's bundle in the format this reads.
func ReadBundle(raw []byte) (Bundle, error) {
	if len(raw) > MaxBundleBytes {
		return Bundle{}, errorf.Errorf("this file is larger than %d MB, the most the engine reads of a bundle", MaxBundleBytes>>20)
	}
	if err := nesting(raw, MaxBundleNesting, "bundle"); err != nil {
		return Bundle{}, err
	}
	var c collected
	if err := jsonread.Unmarshal(raw, &c); err != nil {
		return Bundle{}, errorf.Errorf("this file is not a CloudArq bundle (%v); give the engine the file cloudarq-collect aws writes", err)
	}
	// A member that differs from one read here only by case is refused
	// before anything read is weighed, since what is read may be its.
	if err := folded(raw); err != nil {
		return Bundle{}, err
	}
	switch {
	case c.Format == nil:
		return Bundle{}, errorf.Errorf("this file is not a CloudArq bundle: it names no format; give the engine the file cloudarq-collect aws writes")
	case *c.Format != BundleFormat:
		return Bundle{}, errorf.Errorf("this bundle's format is %+q, and this engine reads %s; if a newer cloudarq-collect wrote it, read it with a newer engine", *c.Format, BundleFormat)
	case c.Provider != "aws":
		return Bundle{}, errorf.Errorf("this bundle is of %+q, and this engine reads bundles of AWS accounts", c.Provider)
	case !awsAccount(c.Account):
		return Bundle{}, errorf.Errorf("this bundle's account %+q is not an AWS account ID, which is twelve digits", c.Account)
	case c.Partition == "" || strings.ContainsAny(c.Partition, ":/"):
		return Bundle{}, errorf.Errorf("this bundle's partition %+q is not an AWS partition such as aws", c.Partition)
	}
	b := Bundle{
		Account: c.Account, Partition: c.Partition, Alias: c.Alias, CollectedAt: c.CollectedAt, Collector: c.Collector,
		Roles: []BundleRole{}, Refused: []BundleRefusal{}, Limits: []string{}, digest: sha256.Sum256(raw),
	}
	// A refusal's code and message are read through the strip, as are a limit
	// and why a role's last use or services were not read (notRead), and no other text of
	// the bundle: a bundle written before the collector took the person out of
	// what AWS refused still names them, and the engine reads every bundle.
	// The digest above is of the file as given, names and all.
	for _, r := range c.Refused {
		b.Refused = append(b.Refused, BundleRefusal{Call: r.Call, Code: withoutPeople(r.Code), Message: withoutPeople(r.Message)})
	}
	// the Regions the account may use, which every role's use is said
	// against
	regions, err := regionsOf(c.Regions, c.Partition, b.Refused)
	if err != nil {
		return Bundle{}, err
	}
	theirs := "arn:" + c.Partition + ":iam::" + c.Account + ":saml-provider/"
	if b.SAMLProviders, err = samlProvidersOf(c.SAMLProviders, theirs, b.Refused); err != nil {
		return Bundle{}, err
	}
	prefix := "arn:" + c.Partition + ":iam::" + c.Account + ":role/"
	seen := map[string]bool{}
	var used []roleFacts
	for _, page := range c.Pages {
		if page == nil || page.Roles == nil {
			continue
		}
		for _, role := range *page.Roles {
			if !strings.HasPrefix(role.Arn, prefix) {
				return Bundle{}, errorf.Errorf("the role %+q is not a role of account %s, so this bundle is not one account's", role.Arn, c.Account)
			}
			if seen[role.Arn] {
				return Bundle{}, errorf.Errorf("the role %+q appears twice in this bundle", role.Arn)
			}
			seen[role.Arn] = true
			if name := role.Arn[strings.LastIndexByte(role.Arn, '/')+1:]; role.RoleName != name {
				return Bundle{}, errorf.Errorf("the role %+q is listed with the name %+q, and its ARN ends in %+q, so this bundle is not as cloudarq-collect wrote it", role.Arn, role.RoleName, name)
			}
			if role.Path != nil {
				if err := listedPath(*role.Path, role.Arn, prefix); err != nil {
					return Bundle{}, err
				}
			}
			var document []byte
			if role.AssumeRolePolicyDocument != nil {
				document = []byte(*role.AssumeRolePolicyDocument)
			}
			services, err := servicesUsedOf(role.Arn, role.ServiceLastAccessedDetails)
			if err != nil {
				return Bundle{}, err
			}
			use, err := useOf(role.Arn, role.RoleLastUsed)
			if err != nil {
				return Bundle{}, err
			}
			created := instant(role.CreateDate)
			if created != nil && *created == noDate {
				// how the collector writes a role IAM listed with no date
				created = nil
			}
			useNotRead, servicesNotRead := notRead(role.LastUseNotRead), notRead(role.ServicesNotRead)
			used = append(used, roleFacts{name: role.RoleName, id: role.RoleID, created: created, use: use, services: services, useNotRead: useNotRead, servicesNotRead: servicesNotRead})
			b.Roles = append(b.Roles, BundleRole{Arn: role.Arn, Name: role.RoleName, Path: role.Path, Document: document, Use: use, Services: services, UseNotRead: useNotRead, ServicesNotRead: servicesNotRead})
		}
	}
	if len(b.Roles) > MaxBundleRoles {
		return Bundle{}, errorf.Errorf("this bundle holds %d roles, more than the %d IAM holds in one account", len(b.Roles), MaxBundleRoles)
	}
	sayUse(used, instant(c.CollectedAt), regions, b.Refused)
	b.identityCenter = identityCenterProviders(b.Roles, b.Partition, theirs)
	for _, limit := range c.Limits {
		b.Limits = append(b.Limits, withoutPeople(limit))
	}
	b.rolesNotWhole = c.rolesNotWhole()
	b.rolesUnrecorded = c.rolesUnrecorded() && !c.rolesSaidNotWhole()
	org, err := c.organization(b.Refused)
	if err != nil {
		return Bundle{}, err
	}
	b.Organization = org
	b.members = heldMembers(b, raw)
	// what the findings say of a role AWS made names the Organization the
	// account is in where its service acts for it, so it is said once the
	// memberships are read, and the account's being in none where AWS
	// answered so
	in := ring.Facts{Organisation: ring.HeldIn(b.Account, b.members), InNoOrganisation: b.inNoOrganisation(), Partition: b.Partition}
	for i, role := range b.Roles {
		b.Roles[i].Managed = managedBy(role.Path, role.Document, in, b.Organization.Status == orgRefused)
	}
	return b, nil
}

// rolesNotWhole reports whether the bundle's list of roles may lack a
// role: IAM refused iam:ListRoles, the collector stopped paging it at its
// cap, which it says in a limit naming the call, the last page it kept
// says more roles follow, or it holds no page at all, "pages" absent, null
// or empty, a page that holds no list of roles, or a last page that does
// not say whether more follow: the collector writes neither, and each
// records less than the account's roles.
func (c collected) rolesNotWhole() bool {
	return c.rolesSaidNotWhole() || c.rolesUnrecorded()
}

// rolesSaidNotWhole reports whether the collector says the list of roles
// is not whole: IAM refused iam:ListRoles, or the collector capped it.
func (c collected) rolesSaidNotWhole() bool {
	for _, r := range c.Refused {
		if r.Call == listRolesCall {
			return true
		}
	}
	for _, limit := range c.Limits {
		if strings.HasPrefix(limit, listRolesCall+" ") {
			return true
		}
	}
	return false
}

// rolesUnrecorded reports whether the bundle's pages, of themselves, do
// not hold the list of roles whole: no page, a page with no list of roles,
// or a last page that says more follow or does not say.
func (c collected) rolesUnrecorded() bool {
	if len(c.Pages) == 0 {
		return true
	}
	for _, page := range c.Pages {
		if page == nil || page.Roles == nil {
			return true
		}
	}
	last := c.Pages[len(c.Pages)-1]
	return last.IsTruncated == nil || *last.IsTruncated
}

// listRolesCall is the call cloudarq-collect lists an account's roles
// with, as its refusals and limits name it.
const listRolesCall = "iam:ListRoles"

// RolesNotWhole reports whether the bundle's list of the account's roles
// was refused or capped, the bundle holds no page of it, or its pages do
// not hold it whole, so that a role of the account, which could admit
// anyone, may be missing from it.
func (b Bundle) RolesNotWhole() bool { return b.rolesNotWhole }

// RolesUnrecorded reports whether the bundle's pages do not of themselves
// hold the account's list of roles whole, which no refusal or limit of the
// collector says, so a reader says it in its own words.
func (b Bundle) RolesUnrecorded() bool { return b.rolesUnrecorded }

// heldMembers are the memberships a bundle holds: the account it was read
// from and the account that manages its Organization are each in that
// Organization, which the answer DescribeOrganization gave says, its id
// and both accounts read whole, as ReadBundle holds them together. A bundle
// that read no Organization, was refused it, or reads its account in none
// holds none; and so does one that writes its account, its Organization or
// a member of it twice, since which of the two the collector meant is not
// known. Each is held only as a fact: an account in an Organization is the
// reader's where they declare the Organization (ring.HeldMember).
func heldMembers(b Bundle, raw []byte) []ring.Declaration {
	o := b.Organization
	if o.Status != orgMember || !organizationWrittenOnce(raw) {
		return nil
	}
	var out []ring.Declaration
	for _, account := range []string{b.Account, o.ManagementAccount} {
		if m, ok := ring.HeldMember(account, o.ID); ok && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// organizationWrittenOnce reports whether a bundle writes its account, its
// Organization, and each member of the Organization once: JSON reads a
// name the bundle writes twice, in any letter case, as the last of them.
// Two names are taken as one wherever some case folding may make them one
// (casefold.Wide), which can only withhold a membership.
func organizationWrittenOnce(raw []byte) bool {
	d := jsonread.NewDecoder(raw)
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	var seen []string
	for d.More() {
		t, err := d.Token()
		name, _ := t.(string)
		wide := casefold.Wide(name)
		read := wide == "account" || wide == "organization"
		switch {
		case err != nil || read && slices.Contains(seen, wide):
			return false
		case read:
			seen = append(seen, wide)
		}
		if wide == "organization" {
			if !organizationMembersOnce(d) {
				return false
			}
			continue
		}
		var skipped json.RawMessage
		if d.Decode(&skipped) != nil {
			return false
		}
	}
	return true
}

// organizationMembersOnce reads an Organization's object from d, reporting
// whether it writes each member once, names compared as
// organizationWrittenOnce compares them. The members are as many as the
// bundle writes, read or not, so each is looked up among those before it
// rather than compared with every one.
func organizationMembersOnce(d *jsonread.Decoder) bool {
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		name, _ := t.(string)
		wide := casefold.Wide(name)
		var skipped json.RawMessage
		if err != nil || seen[wide] || d.Decode(&skipped) != nil {
			return false
		}
		seen[wide] = true
	}
	t, err := d.Token()
	return err == nil && t == json.Delim('}')
}

// organization reads what the bundle says of its account's Organization
// and holds it together: a member's ID as AWS writes one, its management
// account an account ID, and both ARNs the ones AWS writes for that
// organization and that account in the bundle's partition; a status that
// names no organization naming none; and a refusal that says so listed
// where the bundle lists what was refused. The management account and the
// organization are owners the findings ask the reader about, so one that
// does not hold together refuses the whole bundle, as a stranger's role
// does. Whatever else the member carries, an email address among it, is
// not read.
func (c collected) organization(refused []BundleRefusal) (Organization, error) {
	o := c.Organization
	if o == nil {
		return Organization{Status: orgNotRead}, nil
	}
	const org = "this bundle's organization "
	listed := slices.ContainsFunc(refused, func(r BundleRefusal) bool { return r.Call == describeCall })
	names := o.ID != "" || o.Arn != "" || o.ManagementAccount != "" || o.ManagementAccountArn != "" || o.FeatureSet != ""
	switch {
	case o.Status != orgMember && o.Status != orgNone && o.Status != orgRefused:
		return Organization{}, errorf.Errorf(org+"says %+q, which is none of member, not-a-member and refused, so this bundle is not as cloudarq-collect wrote it", o.Status)
	case o.Status == orgRefused && !listed:
		return Organization{}, errorf.Errorf(org+"says refused, and the bundle lists no refusal of %s, so this bundle is not as cloudarq-collect wrote it", describeCall)
	case o.Status != orgRefused && listed:
		return Organization{}, errorf.Errorf(org+"says %s, and the bundle lists %s as refused, so this bundle is not as cloudarq-collect wrote it", o.Status, describeCall)
	case o.Status != orgMember && names:
		return Organization{}, errorf.Errorf(org+"says %s and names an organization, so this bundle is not as cloudarq-collect wrote it", o.Status)
	case o.Status != orgMember:
		return Organization{Status: o.Status}, nil
	case !organizationID(o.ID):
		return Organization{}, errorf.Errorf(org+"ID %+q is not one AWS writes, o- followed by 10 to 32 lower-case letters or digits", o.ID)
	case !awsAccount(o.ManagementAccount):
		return Organization{}, errorf.Errorf(org+"names the management account %+q, which is not an AWS account ID, twelve digits", o.ManagementAccount)
	}
	arn := "arn:" + c.Partition + ":organizations::" + o.ManagementAccount + ":"
	switch {
	case o.Arn != arn+"organization/"+o.ID:
		return Organization{}, errorf.Errorf(org+"ARN %+q is not the ARN of %s, managed by %s in %s, which AWS writes %+q", o.Arn, o.ID, o.ManagementAccount, c.Partition, arn+"organization/"+o.ID)
	case o.ManagementAccountArn != arn+"account/"+o.ID+"/"+o.ManagementAccount:
		return Organization{}, errorf.Errorf(org+"management account's ARN %+q is not the ARN of %s in %s, which AWS writes %+q", o.ManagementAccountArn, o.ManagementAccount, o.ID, arn+"account/"+o.ID+"/"+o.ManagementAccount)
	case !featureSet(o.FeatureSet):
		return Organization{}, errorf.Errorf(org+"feature set %+q is not one AWS writes, a word of capitals and underscores such as ALL", o.FeatureSet)
	}
	return Organization{Status: orgMember, ID: o.ID, ManagementAccount: o.ManagementAccount, FeatureSet: o.FeatureSet}, nil
}

// organizationID is the pattern AWS gives an organization's ID,
// ^o-[a-z0-9]{10,32}$.
func organizationID(s string) bool {
	if len(s) < 12 || len(s) > 34 || s[:2] != "o-" {
		return false
	}
	return !strings.ContainsFunc(s[2:], func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
}

// featureSet is a feature set as AWS writes one, ALL or
// CONSOLIDATED_BILLING today: a word of capitals and underscores. A set AWS
// adds later reads, since nothing is decided by it; any other text does not.
func featureSet(s string) bool {
	return s != "" && len(s) <= 64 && !strings.ContainsFunc(s, func(r rune) bool { return (r < 'A' || r > 'Z') && r != '_' })
}

// maxPathLength is the longest path CreateRole accepts, in characters,
// which for a path of printable ASCII are its bytes.
const maxPathLength = 512

// listedPath checks the path a role is listed at against the two things
// that fix it: CreateRole's own pattern, "/" alone or printable ASCII
// between a leading and a trailing "/", and the role's ARN, which IAM
// writes as the path without its leading "/", then the name. The path is
// what tells a role AWS made for one of its services from one anybody
// made, so a path IAM would not write, or one its own ARN contradicts,
// refuses the whole bundle, as a stranger's role does.
func listedPath(path, arn, prefix string) error {
	if !iamPath(path) {
		return errorf.Errorf(`the role %+q is listed with the path %+q, which IAM does not write: a path is "/" alone, or printable ASCII between a leading and a trailing "/"`, arn, path)
	}
	if len(path) > maxPathLength {
		return errorf.Errorf("the role %+q is listed with a path of %d characters, longer than the %d IAM allows", arn, len(path), maxPathLength)
	}
	resource := strings.TrimPrefix(arn, prefix)
	named := "/" + resource[:strings.LastIndexByte(resource, '/')+1]
	if path != named {
		return errorf.Errorf("the role %+q is listed with the path %+q, and its ARN names the path %+q, so this bundle is not as cloudarq-collect wrote it", arn, path, named)
	}
	return nil
}

// iamPath is CreateRole's pattern for a path,
// (/)|(/[!-~]+/).
func iamPath(path string) bool {
	if path == "/" {
		return true
	}
	if len(path) < 3 || path[0] != '/' || path[len(path)-1] != '/' {
		return false
	}
	for i := 1; i < len(path)-1; i++ {
		if path[i] < '!' || path[i] > '~' {
			return false
		}
	}
	return true
}

func awsAccount(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Findings reads a bundle and renders its findings as JSON: every role
// answered with the owners declared, one a line as AdmitsFor takes them,
// and the account the bundle was read from, and any provider its IAM
// Identity Center roles trust, recognised; the bundle's AWS
// Organization, the owners it names that the findings ask about, and for
// each role what a yes would move; and engine, this engine's name and
// version, recorded beside them. A bundle this does not read renders as the
// format and the reason alone.
func Findings(bundle, owners []byte, engine string) []byte {
	return AppendFindings(nil, bundle, owners, engine)
}

// AppendFindings appends to dst what Findings renders and returns the
// extended buffer, as AppendAdmits does for one policy.
func AppendFindings(dst, bundle, owners []byte, engine string) []byte {
	e := &encoder{b: dst}
	saved := e.begin()
	e.str("format", FindingsFormat)
	b, err := ReadBundle(bundle)
	if err != nil {
		e.str("error", err.Error())
		e.end(saved)
		return e.b
	}
	recognised := b.recognised()
	b = b.Following(owners)
	e.str("provider", "aws")
	e.str("account", b.Account)
	e.optional("alias", b.Alias)
	e.organization(b.Organization)
	e.key("recognised")
	e.recognitions(recognitionsOf(recognised))
	asked := b.Suggested(owners)
	e.suggested(asked)
	e.optional("collected_at", b.CollectedAt)
	e.optional("collector", b.Collector)
	e.str("engine", engine)
	e.str("bundle_sha256", hex.EncodeToString(b.digest[:]))
	e.samlProviders(b.SAMLProviders)
	e.key("roles")
	e.b = append(e.b, '[')
	for i, role := range b.Roles {
		e.comma(i)
		inner := e.begin()
		e.str("arn", role.Arn)
		e.str("name", role.Name)
		e.optional("path", role.Path)
		e.managed(role.Managed)
		digest := sha256.Sum256(role.Document)
		document := hex.EncodeToString(digest[:])
		e.str("document_sha256", document)
		e.key("answer")
		answer, placing := b.answered(role, owners)
		e.answer(answer)
		e.moves(placing.moves(asked))
		offered := removal(role, answer, placing, document)
		e.use(role.Use, offered)
		e.strOmit("last_use_not_read", role.UseNotRead)
		e.services(role.Services)
		e.strOmit("services_not_read", role.ServicesNotRead)
		e.removal(offered)
		e.end(inner)
	}
	e.b = append(e.b, ']')
	e.key("refused")
	e.b = append(e.b, '[')
	for i, r := range b.Refused {
		e.comma(i)
		inner := e.begin()
		e.str("call", r.Call)
		e.str("code", r.Code)
		e.str("message", r.Message)
		e.end(inner)
	}
	e.b = append(e.b, ']')
	e.key("limits")
	e.b = append(e.b, '[')
	for i, limit := range b.Limits {
		e.comma(i)
		e.quote(limit)
	}
	e.b = append(e.b, ']')
	e.end(saved)
	return e.b
}

// organization writes what the bundle says of its account's Organization:
// the status, and for a member its ID, management account and feature set.
func (e *encoder) organization(o Organization) {
	e.key("organization")
	saved := e.begin()
	e.str("status", o.Status)
	e.strOmit("id", o.ID)
	e.strOmit("management_account", o.ManagementAccount)
	e.strOmit("feature_set", o.FeatureSet)
	e.end(saved)
}

// AnswerFor is the answer the findings give one of the bundle's roles,
// with the owners declared one a line: its trust policy's, with the
// account the bundle was read from recognised as the reader's.
func (b Bundle) AnswerFor(role BundleRole, owners []byte) Answer {
	a, _ := b.answered(role, owners)
	return a
}

// answered is AnswerFor's answer and the placing it was built from, nil
// when the policy or the owners were not read: each finding of it with
// where the role is, which the bundle says, and its keys, which the role's
// ARN is part of. A grant to a role of the bundle is followed through the
// bundle's roles, followed again where the bundle was not followed for
// these owners (Following).
func (b Bundle) answered(role BundleRole, owners []byte) (Answer, *placing) {
	a, p := b.unfixed(role, owners, b.callers(owners))
	a.prove(p)
	a.locate(b.management())
	a.markUsed(role.Use.used())
	a.identify(role.Arn)
	return a, p
}

// unfixed is whom one of the bundle's roles lets in, with no fix proven
// (answerUnfixed), and with none of its findings told where the role is,
// whether it was used or its keys, which answered tells them; its grants to
// roles of the bundle are followed through c. All that is said of the
// bundle's roles is built on it, so what the bundle knows of a role is given
// to the engine here alone.
func (b Bundle) unfixed(role BundleRole, owners []byte, c *callers) (Answer, *placing) {
	return answerUnfixed(role.Document, owners, b.Account, b.Partition, b.recognised(), b.rcpsDoNotApply(role), whosePath(role.Arn), b.inNoOrganisation(), c)
}

// WhyUnread is why the findings give one of the bundle's roles no answer,
// with the owners declared one a line, or "" where they give one: the
// answer's Error, without the answer.
func (b Bundle) WhyUnread(role BundleRole, owners []byte) string {
	a, _ := b.unfixed(role, owners, b.callers(owners))
	return a.Error
}

// callers is what a grant to a role of the bundle is followed through with
// the owners declared: what Following found, or found again for others.
func (b Bundle) callers(owners []byte) *callers {
	if b.followed == nil || b.followedFor != string(owners) {
		return b.following(owners)
	}
	return b.followed
}

// Following is the bundle with its roles followed for the owners declared,
// one a line (following): every answer to one of its roles with those
// owners follows a grant to another of them through what this found, and
// one with other owners follows them again. Answering every role of a
// bundle with the same owners, follow them once.
func (b Bundle) Following(owners []byte) Bundle {
	b.followed, b.followedFor = b.following(owners), string(owners)
	return b
}

// management is whether the bundle's account is the management account of
// its AWS Organization, which the bundle says exactly of an account in
// one; of any other, and of a bundle that did not read it, it is not
// known.
func (b Bundle) management() string {
	switch {
	case b.Organization.Status != orgMember:
		return inputNotKnown
	case b.Organization.ManagementAccount == b.Account:
		return inputYes
	}
	return inputNo
}

// inNoOrganisation reports whether AWS answered the scan that the
// bundle's account is in no AWS Organization (not-a-member): an
// Organization refused or not read is no such answer.
func (b Bundle) inNoOrganisation() bool { return b.Organization.Status == orgNone }

// What Answer.RCPsDoNotApply says beside orgNone, an account in no
// Organization, which it writes as the bundle writes it.
const (
	rcpsServiceLinked = "service-linked-role"
	rcpsManagement    = "management-account"
)

// rcpsDoNotApply is why the organisation's resource control policies
// cannot narrow who assumes the role, as the bundle records it (boundsOf
// says where AWS says so): AWS made the role for one of its services, the
// account is its Organization's management account, or it is in no
// Organization; and empty where the bundle records none of these, or does
// not say, as of an Organization it did not read or was refused. A role on
// AWS's path whose trust admits anyone beside the service, and one whose
// path is not known, is not one AWS made as far as the bundle shows
// (managedBy).
func (b Bundle) rcpsDoNotApply(role BundleRole) string {
	switch {
	case role.Managed != nil:
		return rcpsServiceLinked
	case b.management() == inputYes:
		return rcpsManagement
	case b.Organization.Status == orgNone:
		return orgNone
	}
	return ""
}

// locate writes where the role is, as management, into every finding of
// an answer to one of a bundle's roles, each of which is in the bundle's
// account.
func (a *Answer) locate(management string) {
	for i := range a.Grants {
		for _, p := range a.Grants[i].Populations {
			if p.Finding != nil {
				p.Finding.Inputs.Management = management
			}
		}
	}
}

// recognised are the owners the findings recognise as the reader's
// without a declaration: the account the scan read, which the collector
// read with the reader's own credentials, and the SAML providers that
// account's IAM Identity Center roles trust (identityCenterProviders), and
// nothing else. The management
// account of its Organization and the Organization itself are not: a
// reseller or a managed service provider may run the one, and the other
// may hold other companies' accounts, so either, counted as the reader's
// unasked, would hide exactly the outsider the findings exist to show. The
// findings ask about those instead. Beside the owners recognised are the
// memberships the bundle holds (heldMembers), which recognise nobody and
// are given to the classifier with them: once the reader declares the
// Organization, the accounts the bundle holds in it are theirs through it.
func (b Bundle) recognised() []ring.Declaration {
	return slices.Concat(ring.ReadDeclarations("aws:"+b.Account).Owners, b.identityCenter, b.members)
}

// identityCenterPath begins the path of every role IAM Identity Center
// makes in an account for a permission set assigned to it, which its guide
// writes as role/aws-reserved/sso.amazonaws.com/[<aws-region>/]AWSReservedSSO_…
// in the role's ARN
// (https://docs.aws.amazon.com/singlesignon/latest/userguide/referencingpermissionsets.html).
// IAM keeps the path for AWS: CreateRole at /aws-reserved/, at
// /aws-reserved/sso.amazonaws.com/ and at a Region below it is refused with
// "The path '…' is reserved for AWS use" (IAM's answer to a test account,
// 2 November 2026).
const identityCenterPath = "/aws-reserved/sso.amazonaws.com/"

// identityCenterProviders are the SAML providers the account's IAM
// Identity Center roles trust, each recognised as the reader's, in a
// declaration's form and its order: every provider of the account that the
// trust of a role on Identity Center's path admits through, when that trust
// admits nobody but providers of the account. Nobody but AWS makes a role
// there, so the role is Identity Center's, and a provider is the same one
// whichever role names it: a role on any other path naming it lands with
// it.
//
// The limits, plainly. A bundle is a file, and a path in one is a claim,
// so the claim is held to the trust the role carries, as managedBy holds a
// service's: a role on that path whose trust admits anyone but a provider
// of the account recognises nothing, and neither does one whose path is
// not known. The scan reads nothing of a SAML provider but the ARN a trust
// names, so what is recognised is that ARN, and that those roles trust it,
// and no more: who signs in through the provider is not read, and an admin
// of the account can put another sign-in service behind that ARN, which
// the trust would still name. Nor does a provider's name say whose it is:
// IAM makes a provider named as Identity Center names its own, over any
// identity provider's metadata, for anyone who may make one (IAM's answer
// to a test account, 2 November 2026). A trust policy carries no path, so
// an answer to a pasted policy never recognises a provider.
func identityCenterProviders(roles []BundleRole, partition, prefix string) []ring.Declaration {
	var out []ring.Declaration
	for _, role := range roles {
		if !onIdentityCenterPath(role.Path) {
			continue
		}
		for _, provider := range admittingProviders(role.Document, partition, prefix) {
			// Recognised as a declaration of it reads, and only by a name
			// IAM could have given it, so a provider no declaration could
			// name, or no provider IAM made, is not recognised.
			d := ring.ReadDeclarations("saml:" + provider)
			if isSAMLProviderName(strings.TrimPrefix(provider, prefix)) && len(d.Owners) == 1 && len(d.Refused) == 0 && d.Owners[0].Value == provider {
				out = append(out, d.Owners[0])
			}
		}
	}
	eval.Sort(out, func(a, b ring.Declaration) int { return strings.Compare(a.Value, b.Value) })
	return slices.CompactFunc(out, func(a, b ring.Declaration) bool { return a.Value == b.Value })
}

// isSAMLProviderName reports whether IAM could give a SAML provider the
// name: 1 to 128 characters, each matching [\w._-], the length and pattern
// of SAMLProviderNameType in botocore's model of IAM
// (botocore/data/iam/2010-05-08/service-2.json), which CreateSAMLProvider
// takes its name as. \w is read as ASCII letters, digits and "_", the
// narrower of its readings, so a name only a wider one admits is not
// recognised.
func isSAMLProviderName(name string) bool {
	if len(name) < 1 || len(name) > 128 {
		return false
	}
	for _, c := range []byte(name) {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '_', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}

// onIdentityCenterPath reports whether a role's path is Identity Center's,
// exactly, or that and one Region.
func onIdentityCenterPath(path *string) bool {
	if path == nil {
		return false
	}
	region, ok := strings.CutPrefix(*path, identityCenterPath)
	if !ok {
		return false
	}
	if region == "" {
		return true
	}
	region, ok = strings.CutSuffix(region, "/")
	return ok && region != "" && !strings.Contains(region, "/")
}

// admittingProviders is the providers of the account, by the ARN prefix
// they share, that the trust policy of a role in partition admits through,
// when every grant of it that may admit is one's: none otherwise. A grant
// that admits nobody, as one on an action that is no sign-in of its
// principal does, is neither one that admits nor one that keeps the others
// from counting, and nor is a Deny; an effect the parser could not read may
// be an Allow, so its grant must be a provider's too. A policy the engine
// does not read admits through none.
func admittingProviders(document []byte, partition, prefix string) []string {
	r, err := readPolicyIn(document, partition, nil)
	if err != nil {
		return nil
	}
	var out []string
	for _, g := range r.grants {
		if g.Admits.IsEmpty() {
			continue
		}
		switch {
		case g.Effect == trust.Deny:
		case !aws.IsSAMLIssuer(g.Issuer) || !strings.HasPrefix(string(g.Issuer), prefix):
			return nil
		case g.Effect == trust.Allow:
			out = append(out, string(g.Issuer))
		}
	}
	return out
}

// Suggestion is an owner the findings ask the reader about, because the
// bundle names it and only the reader can say whether it is theirs: the
// declaration that answers yes, the question in words, and whether the
// owners declared answer it already, yes (Declared) or no (NotYours).
type Suggestion struct {
	Declaration string
	Question    string
	Declared    bool
	NotYours    bool
	owner       ring.Declaration
}

// Suggested are the owners the findings ask the reader about, with the
// owners declared one a line: for an account in an AWS Organization, the
// account that manages it, unless that is the account the scan read, which
// is recognised, and the Organization. Neither is the reader's until they
// declare it.
func (b Bundle) Suggested(owners []byte) []Suggestion {
	out := []Suggestion{}
	o := b.Organization
	if o.Status != orgMember {
		return out
	}
	declared := ring.ReadDeclarations(string(owners), b.recognised()...)
	ask := func(owner ring.Declaration, question string) {
		notYours := slices.ContainsFunc(declared.NotYours, func(d ring.Declaration) bool { return d.Yes() == owner })
		out = append(out, Suggestion{Declaration: owner.String(), Question: question, Declared: slices.Contains(declared.Owners, owner), NotYours: notYours, owner: owner})
	}
	if o.ManagementAccount != b.Account {
		ask(ring.Declaration{Namespace: ring.NamespaceAWS, Scope: ring.ScopeAccount, Value: o.ManagementAccount}, managementQuestionWords)
	}
	ask(ring.Declaration{Namespace: ring.NamespaceAWS, Scope: ring.ScopeOrganisation, Value: o.ID}, organizationQuestionWords)
	return out
}

// Move is what one owner the findings ask about would change of a role,
// were the reader to declare it: the question, and the headline the role's
// answer would then open on.
type Move struct {
	Declaration string
	Question    string
	Sentence    string
	Spans       []Span
}

// Finding is what the findings say of one of the bundle's roles, with the
// owners declared one a line, from one reading of its trust policy: the
// answer AnswerFor gives, and one Move for each owner the findings ask
// about and the reader has not declared whose declaring would move where a
// population of the role's grants lands.
func (b Bundle) Finding(role BundleRole, owners []byte) (Answer, []Move) {
	answer, placing := b.answered(role, owners)
	return answer, placing.moves(b.Suggested(owners))
}

// placing is a policy's grants as an answer placed them: the policy as
// read, the owners declared, the account read and the owners recognised,
// and where each grant landed.
type placing struct {
	read       *reading
	declared   ring.Declarations
	account    string
	recognised []ring.Declaration
	placed     []placed
}

// moves places the grants again with each owner asked about and not
// declared added to the owners declared; where a population lands
// elsewhere, the role says what its answer would then open on. A policy
// the engine did not read, or owners past their bounds, placed nothing and
// have nothing to move.
//
// Only an owner a population is pinned to can move one: the classifier
// asks of the owners declared nothing but whether one names an owner it
// pinned a population to (classifier.covered, in internal/ring). So the
// grants are placed again for such an owner alone, and a role pinned to
// neither owner asked about costs the questions nothing.
func (p *placing) moves(asked []Suggestion) []Move {
	out := []Move{}
	if p == nil {
		return out
	}
	for _, s := range asked {
		if s.Declared || s.NotYours || !p.pinnedTo(s.owner) || !readBeside(p.declared, s.owner, p.recognised) {
			continue
		}
		yes := ring.Declarations{Owners: append(slices.Clone(p.declared.Owners), s.owner), NotYours: p.declared.NotYours}
		placed := p.read.place(yes, p.account, p.recognised...)
		if !landsElsewhere(p.placed, placed) {
			continue
		}
		var a Answer
		a.rings(placed, p.read.grants, yes)
		spans := stripped(wouldReadWords(s.Declaration, a.Headline.Spans))
		out = append(out, Move{Declaration: s.Declaration, Question: s.Question, Sentence: plain(spans), Spans: spans})
	}
	return out
}

// readBeside reports whether owner, declared beside the owners declared
// and answered, is read, as ReadDeclarations reads it beside what is
// recognised: a yes the owners answer the other way, about the owner or
// through a membership recognised, is refused with the line it disagrees
// with, and moves nothing.
func readBeside(d ring.Declarations, owner ring.Declaration, recognised []ring.Declaration) bool {
	var lines []string
	for _, o := range slices.Concat(d.Owners, d.NotYours, []ring.Declaration{owner}) {
		lines = append(lines, o.String())
	}
	return slices.Contains(ring.ReadDeclarations(strings.Join(lines, "\n"), recognised...).Owners, owner)
}

// pinnedTo reports whether owner names an owner a population of the
// grants is pinned to, by the rule the classifier names one by.
func (p *placing) pinnedTo(owner ring.Declaration) bool {
	for i := range p.placed {
		g := &p.placed[i]
		for _, pop := range g.placement.Populations {
			if slices.ContainsFunc(pop.Owners, func(o ring.Owner) bool { return owner.Names(o, g.facts) }) {
				return true
			}
		}
	}
	return false
}

// landsElsewhere reports whether a population of the same grants, placed
// twice, lands in one place the first time and another the second.
func landsElsewhere(before, after []placed) bool {
	for i := range before {
		for j, pop := range before[i].placement.Populations {
			if pop.Place != after[i].placement.Populations[j].Place {
				return true
			}
		}
	}
	return false
}

// suggested writes the owners the findings ask about.
func (e *encoder) suggested(asked []Suggestion) {
	e.key("suggested")
	e.b = append(e.b, '[')
	for i, s := range asked {
		e.comma(i)
		saved := e.begin()
		e.str("declaration", s.Declaration)
		e.str("question", s.Question)
		e.boolean("declared", s.Declared)
		if s.NotYours {
			e.boolean("notYours", true)
		}
		e.end(saved)
	}
	e.b = append(e.b, ']')
}

// moves writes what each owner asked about would change of a role.
func (e *encoder) moves(moves []Move) {
	e.key("would_move")
	e.b = append(e.b, '[')
	for i, m := range moves {
		e.comma(i)
		saved := e.begin()
		e.str("declaration", m.Declaration)
		e.str("question", m.Question)
		e.str("sentence", m.Sentence)
		e.spans("spans", m.Spans)
		e.end(saved)
	}
	e.b = append(e.b, ']')
}

// recognitionsOf is the owners recognised, as the findings write them.
func recognitionsOf(recognised []ring.Declaration) []Recognition {
	out := []Recognition{}
	for _, d := range recognised {
		if d.IsHeldMember() {
			// a membership the bundle holds recognises no owner by itself
			continue
		}
		out = append(out, Recognition{Declaration: d.String(), Sentence: recognisedBy(d.Scope)})
	}
	return out
}

// optional writes a member whose value may be absent as null.
func (e *encoder) optional(name string, v *string) {
	e.key(name)
	if v == nil {
		e.null()
		return
	}
	e.quote(*v)
}
