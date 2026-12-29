package aws

import (
	"bytes"
	"encoding/json"
	"io"
	"time"
)

// Format names the bundle's shape. A reader refuses any other, so a bundle
// from a newer collector is never read as if it were this one.
const Format = "cloudarq.collect/v1"

// Bundle is what one collection of one AWS account wrote: who the account
// is, the AWS Organization it is in, the roles exactly as ListRoles paged
// them, and everything AWS refused or the collector capped. A refusal or a
// cap is a line here, never a gap a reader could take for an account with
// nothing in it.
//
// Organization is new under the same Format: a reader of the format reads
// the members it knows and no other, so a bundle written before it was is
// still read, and a reader must take its absence for an Organization not
// read, never for an account in none.
type Bundle struct {
	Format       string       `json:"format"`
	Provider     string       `json:"provider"`
	Account      string       `json:"account"`
	Partition    string       `json:"partition"`
	Alias        *string      `json:"alias"`
	Organization Organization `json:"organization"`
	// Regions is every Region account:ListRegions answered for the
	// account, with its opt status, kept when the collector read them
	// (Reader.Regions): a reader says a role unused only where AWS tracks
	// every Region the account may use it in. None at all is the Regions
	// not read, never an account with none; a refusal of the call says
	// why, where there is one.
	Regions *[]Region `json:"regions,omitempty"`
	// CollectedAt is AWS's hour, from the answer that named the account, and
	// the computer's clock only where that answer gave none.
	CollectedAt time.Time `json:"collected_at"`
	Collector   string    `json:"collector"`
	Pages       []Page    `json:"pages"`
	// SAMLProviders are the account's SAML sign-in providers, in the order IAM
	// lists them. None at all is a list not read, as of a bundle written before
	// the collector read them, or refused, as a line in Refused says; an empty
	// list is an account with none.
	SAMLProviders *[]SAMLProvider `json:"saml_providers,omitempty"`
	Refused       []Refused       `json:"refused"`
	Limits        []string        `json:"limits"`
}

// Organization is what DescribeOrganization answered of the organization
// the account is in: its ID and ARN, its management account and that
// account's ARN, and its feature set, as AWS names them. The management
// account's email address, which the answer also carries, is a person's
// and is never written, and neither are the policy types AWS deprecated.
type Organization struct {
	// Status is what the answer was. Values: member, not-a-member (AWS
	// answered that the account is in no organization), refused (a line in
	// Refused says why).
	Status               string `json:"status"`
	ID                   string `json:"id,omitempty"`
	Arn                  string `json:"arn,omitempty"`
	ManagementAccount    string `json:"management_account,omitempty"`
	ManagementAccountArn string `json:"management_account_arn,omitempty"`
	FeatureSet           string `json:"feature_set,omitempty"`
}

// Region is one Region account:ListRegions answers, its members named as
// AWS names them: its name, and its opt status, ENABLED_BY_DEFAULT,
// ENABLED, ENABLING, DISABLING or DISABLED.
type Region struct {
	RegionName      string `json:"RegionName"`
	RegionOptStatus string `json:"RegionOptStatus"`
}

// Page is one ListRoles answer, its fields named as IAM names them.
type Page struct {
	Roles       []Role  `json:"Roles"`
	IsTruncated bool    `json:"IsTruncated"`
	Marker      *string `json:"Marker,omitempty"`
}

// Role is one role as ListRoles returned it. The trust policy is the JSON
// text the account holds: IAM sends it percent-encoded, and it is decoded
// once, which loses nothing, so a reader hashes and parses what the
// customer wrote.
type Role struct {
	Path                     string    `json:"Path"`
	RoleName                 string    `json:"RoleName"`
	RoleId                   string    `json:"RoleId"`
	Arn                      string    `json:"Arn"`
	CreateDate               time.Time `json:"CreateDate"`
	AssumeRolePolicyDocument *string   `json:"AssumeRolePolicyDocument,omitempty"`
	Description              *string   `json:"Description,omitempty"`
	MaxSessionDuration       *int32    `json:"MaxSessionDuration,omitempty"`
	// RoleLastUsed is GetRole's, kept when the collector asked GetRole of
	// the role (Reader.LastUse) and it answered: an empty one is a role AWS
	// recorded no use of in the period it tracks, and none at all is a role
	// whose use was not read, or not kept, as LastUseNotRead says.
	RoleLastUsed *RoleLastUsed `json:"RoleLastUsed,omitempty"`
	// PermissionsBoundary is GetRole's too, kept from the same answer
	// whatever became of the last use in it. So a role without one has none
	// where GetRole answered it as listed: where it carries a RoleLastUsed, or
	// where LastUseNotRead says that a job recorded it used, or that GetRole
	// answered no RoleLastUsed or a last use that is not one. Any other reason,
	// or none, is of a role whose boundary was not read.
	PermissionsBoundary *PermissionsBoundary `json:"PermissionsBoundary,omitempty"`
	// ServiceLastAccessedDetails is the answer of IAM's service
	// last-accessed job for the role, kept when the collector ran it
	// (Reader.LastUse), it completed, its answer did not contradict itself
	// and GetRole then answered the role listed; none at all is a role
	// whose services were not read.
	ServiceLastAccessedDetails *ServiceLastAccessedDetails `json:"ServiceLastAccessedDetails,omitempty"`
	// LastUseNotRead and ServicesNotRead are the collector's own, named as the
	// bundle's members are and as none of IAM's is: why, in words, the role
	// carries no RoleLastUsed and no ServiceLastAccessedDetails, each absent
	// beside the answer it would explain. A collector asked for both
	// (Reader.LastUse) gives every role one of each pair, so nothing of a
	// role's last use is a limit; one not asked writes none of the four, nor
	// does a bundle WithoutLastUse.
	LastUseNotRead  string `json:"last_use_not_read,omitempty"`
	ServicesNotRead string `json:"services_not_read,omitempty"`
}

// RoleLastUsed is when AWS last recorded a role used, by anyone, and the
// Region it was used in, as GetRole answers it, for the trailing 400 days
// AWS tracks; both absent where it recorded none in that period.
type RoleLastUsed struct {
	LastUsedDate *time.Time `json:"LastUsedDate,omitempty"`
	Region       *string    `json:"Region,omitempty"`
}

// PermissionsBoundary is the policy that bounds what the role's own
// policies may allow, as GetRole answers it.
type PermissionsBoundary struct {
	PermissionsBoundaryType string `json:"PermissionsBoundaryType"`
	PermissionsBoundaryArn  string `json:"PermissionsBoundaryArn"`
}

// ServiceLastAccessedDetails is a completed service last-accessed job for
// one role, as GetServiceLastAccessedDetails answers it: every service the
// role's policies allow, each with when AWS last recorded the role used
// with it and in which Region, in the period AWS tracks: "at least 400 days,
// or less if your Region began tracking this feature within the last 400
// days"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed.html,
// read on 2026-12-22). An empty list is a role whose policies allow no
// service, and a service with no date one AWS recorded no use of in that
// period.
type ServiceLastAccessedDetails struct {
	JobCompletionDate    *time.Time            `json:"JobCompletionDate,omitempty"`
	ServicesLastAccessed []ServiceLastAccessed `json:"ServicesLastAccessed"`
}

// ServiceLastAccessed is one service a job lists, its fields named as IAM
// names them.
type ServiceLastAccessed struct {
	ServiceNamespace        string     `json:"ServiceNamespace"`
	ServiceName             string     `json:"ServiceName"`
	LastAuthenticated       *time.Time `json:"LastAuthenticated,omitempty"`
	LastAuthenticatedRegion *string    `json:"LastAuthenticatedRegion,omitempty"`
}

// SAMLProvider is one SAML sign-in provider and what the metadata uploaded for
// it says it is: either its keys, all of them, with its entity ID and its
// address, or why none was read. Its Arn is named as IAM names it, and the
// rest, which is the collector's reading of a document it does not keep, as
// the bundle's own members are.
type SAMLProvider struct {
	Arn string `json:"Arn"`
	// EntityID and SignInHost are the document's own words for whose it is and
	// for where it sends people to sign in, which prove nothing: whoever
	// writes a document may write any. SignInHost is the one host of its
	// addresses, absent where they are of several, or of none that is plainly
	// a host.
	EntityID   string `json:"entity_id,omitempty"`
	SignInHost string `json:"sign_in_host,omitempty"`
	// Keys are the keys the document names for signing people in, each as
	// "sha256:" and the SHA-256 of its SubjectPublicKeyInfo in hexadecimal,
	// sorted: a key's fingerprint, which stays the same when its certificate is
	// renewed, and from which nothing can be signed.
	Keys []string `json:"keys,omitempty"`
	// OtherKeys are the rest of the keys the document holds, sorted, each a
	// fingerprint behind the place it stands in: encryption, for one named for
	// it in the same half of the document; descriptor, for one of the entity's
	// other halves; signature, for one the document itself is signed with.
	OtherKeys []string `json:"other_keys,omitempty"`
	// KeysNotRead is why, in words, the provider carries no key.
	KeysNotRead string `json:"keys_not_read,omitempty"`
}

// Refused is one call AWS answered with an error, in AWS's own code and
// words, but for the person who made the call and anyone else an ARN in
// them names, whose name reads (removed).
type Refused struct {
	Call    string `json:"call"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Partial reports whether anything was refused or capped. A role whose last
// use was not read, for a reason that is no refusal, makes no bundle partial:
// it says nothing of who can get in.
func (b Bundle) Partial() bool {
	return len(b.Refused) > 0 || len(b.Limits) > 0
}

// Roles counts the roles across every page.
func (b Bundle) Roles() int {
	n := 0
	for _, page := range b.Pages {
		n += len(page.Roles)
	}
	return n
}

// NotRead counts the roles that say why their last use was not read, and those
// that say why which services they were used with was not.
func (b Bundle) NotRead() (lastUse, services int) {
	for _, page := range b.Pages {
		for _, role := range page.Roles {
			if role.LastUseNotRead != "" {
				lastUse++
			}
			if role.ServicesNotRead != "" {
				services++
			}
		}
	}
	return lastUse, services
}

// ProvidersNotRead counts the SAML sign-in providers that say why their keys
// were not read, of how many listed.
func (b Bundle) ProvidersNotRead() (notRead, of int) {
	if b.SAMLProviders == nil {
		return 0, 0
	}
	for _, provider := range *b.SAMLProviders {
		if provider.KeysNotRead != "" {
			notRead++
		}
	}
	return notRead, len(*b.SAMLProviders)
}

// Encode writes the bundle as indented JSON with a final newline. Field
// order is the structs', so the same answers give the same bytes, and
// nothing is HTML-escaped: a policy's "<" or "&" is written as the account
// holds it.
func (b Bundle) Encode(w io.Writer) error {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(b); err != nil {
		return err
	}
	_, err := w.Write(out.Bytes())
	return err
}
