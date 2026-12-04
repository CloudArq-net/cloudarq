package gcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// Format names the bundle's shape. It is the AWS collector's envelope, told
// apart by Provider, so that an engine which reads only other providers'
// bundles refuses this one by its provider, in words, rather than
// misreading it.
const Format = "cloudarq.collect/v1"

// Provider is what a Google Cloud bundle says it is.
const Provider = "gcp"

// The statuses of what the collector read, a list or one document. A list
// Google answered in full is read; one it refused before answering anything
// is refused; one it answered in part, and then refused or the collector
// capped, is partial. A document, a policy or a project, is read or
// refused. Anything refused or partial has a line in Refused or Limits
// naming it, so that a reader never takes a list it lacks for a list that
// is empty, or a policy it lacks for one with no bindings.
const (
	StatusRead    = "read"
	StatusRefused = "refused"
	StatusPartial = "partial"
)

// Bundle is what one collection of one Google Cloud project wrote: the
// project and the folders and organisation above it, with the allow policy
// of each; the project's workload identity pools with their providers; its
// service accounts with the allow policy of each; the permissions of every
// role those policies bind to a member that can be a workload identity
// pool's, to anyone or to a Kubernetes service account; what Cloud
// Asset's search found on the project's resources;
// everything Google refused; a line for everything else the bundle lacks,
// each of which makes the read partial; and how many members of each
// policy are written (removed).
//
// Data Google wrote keeps Google's names (uniqueId, includedPermissions,
// expireTime); what the collector says about its own reading is in its
// own words (status, items). Lists are never null: a list not read is an
// empty one with a status that says so. A policy not read is null, never
// {}, which is a policy with no bindings.
//
// Every policy is written as Google answered it, at version 3, but for
// what can name people and the engine never reads: each member that is
// not a workload identity pool's under any reading, a service account, a
// domain, or one of the sets that name no one, has its value written
// (removed), in its place, and People counts them, policy by policy, in
// an entry of its own and never in Limits, sorted by the policy's label:
// an empty list, never null, when no member was written so; auditConfigs,
// whose exemptedMembers are people, etag, and a condition's title,
// description and location are left out. A condition's expression and
// every other byte the engine reads are as Google wrote them.
type Bundle struct {
	Format          string          `json:"format"`
	Provider        string          `json:"provider"`
	Project         Project         `json:"project"`
	CollectedAt     time.Time       `json:"collected_at"`
	Collector       string          `json:"collector"`
	Ancestors       Ancestors       `json:"ancestors"`
	Policy          Policy          `json:"policy"`
	Pools           Pools           `json:"pools"`
	ServiceAccounts ServiceAccounts `json:"serviceAccounts"`
	Roles           Roles           `json:"roles"`
	Assets          Assets          `json:"assets"`
	Refused         []Refused       `json:"refused"`
	Limits          []string        `json:"limits"`
	People          []Replaced      `json:"people"`
}

// Project is the project the collection read, as Resource Manager's
// projects.get answered: its ID, its number, which the members of a
// binding and a provider's default audience spell it by, and its parent,
// a folder or an organisation, or empty for a project in neither. Status
// is whether projects.get answered; when it did not, ID or Number is the
// one the collection was given and the other is empty, Parent is empty,
// and Ancestors are refused.
type Project struct {
	Status string `json:"status"`
	ID     string `json:"id"`
	Number string `json:"number"`
	Parent string `json:"parent"`
}

// Ancestors are the folders and the organisation above the project, each
// with its allow policy, whose bindings apply to the project and to every
// service account in it. They are read whole when Resource Manager named
// every parent up to an organisation, or to a folder with none, and are
// partial when a folders.get was refused, or the chain did not end within
// the collector's bound: what stands above the last one named is not read.
type Ancestors struct {
	Status string     `json:"status"`
	Items  []Ancestor `json:"items"`
}

// Ancestor is one folder, folders/<number>, or the organisation,
// organizations/<number>. Parent is what folders.get answered for a folder,
// and empty for the organisation and for a folder whose folders.get was
// refused.
type Ancestor struct {
	Name   string `json:"name"`
	Parent string `json:"parent"`
	Policy Policy `json:"policy"`
}

// Policy is one allow policy, asked for at version 3, so that a binding
// with a condition is written with it and not under a role renamed
// _withcond_. Policy is the policy as the bundle keeps it, null when it was
// not read.
type Policy struct {
	Status string          `json:"status"`
	Policy json.RawMessage `json:"policy"`
}

// Pools are the project's workload identity pools, soft-deleted ones
// included, each with its providers.
type Pools struct {
	Status string `json:"status"`
	Items  []Pool `json:"items"`
}

// Pool is one workload identity pool: its name, state, disabled, mode and
// expireTime, each as Google wrote it and absent when Google wrote none,
// and its providers. A pool's display name and description are free text
// and are not kept. A disabled or deleted pool stops even tokens already
// issued, which a disabled provider does not, so the pool is the engine's
// to read too.
type Pool struct {
	Name       json.RawMessage `json:"name"`
	State      json.RawMessage `json:"state,omitempty"`
	Disabled   json.RawMessage `json:"disabled,omitempty"`
	Mode       json.RawMessage `json:"mode,omitempty"`
	ExpireTime json.RawMessage `json:"expireTime,omitempty"`
	Providers  Providers       `json:"providers"`
}

// Providers are one pool's providers, soft-deleted ones included, each
// object as Google wrote it, byte for byte but for whitespace, so that the
// engine reads what IAM holds, duplicate members included; but for its
// display name and description, free text, and a SAML provider's metadata,
// which the engine never reads, whose value is written (removed) and keeps
// its member's place (keptProvider).
type Providers struct {
	Status string            `json:"status"`
	Items  []json.RawMessage `json:"items"`
}

// ServiceAccounts are the project's service accounts, each with its allow
// policy.
type ServiceAccounts struct {
	Status string           `json:"status"`
	Items  []ServiceAccount `json:"items"`
}

// ServiceAccount is one service account: its resource name, email and
// unique ID, whether it is disabled, its display name, which names the
// door to whoever reads the answer, and its allow policy. Its description
// is free text and is not kept. A refusal or a limit about it names it by
// its unique ID.
type ServiceAccount struct {
	Name        string `json:"name"`
	Email       string `json:"email"`
	UniqueID    string `json:"uniqueId"`
	Disabled    bool   `json:"disabled"`
	DisplayName string `json:"displayName"`
	Policy      Policy `json:"policy"`
}

// Roles are the roles the policies read bind to a member that can be a
// workload identity pool's, under any reading, to anyone, or to a
// Kubernetes service account in GKE's spelling (doorMember), each with the
// permissions it includes. A role named by such a binding and missing here
// was not read, and Status is not read.
type Roles struct {
	Status string `json:"status"`
	Items  []Role `json:"items"`
}

// Role is one role: its name, roles/<id>, projects/<project>/roles/<id> or
// organizations/<number>/roles/<id>, as the binding named it, and its
// includedPermissions as roles.get listed them.
type Role struct {
	Name                string          `json:"name"`
	IncludedPermissions json.RawMessage `json:"includedPermissions"`
}

// Assets are the results of Cloud Asset's searchAllIamPolicies on the
// project for policies that name a workload identity pool: the policies set
// on the project's resources themselves, which no getIamPolicy above reads.
// Each result keeps resource, assetType, project, folders and organization
// as Google wrote them and its policy as every policy is kept; its
// explanation is not kept.
type Assets struct {
	Status string            `json:"status"`
	Items  []json.RawMessage `json:"items"`
}

// Refused is one call that did not give what it asked for. Call is the
// request's method, host and path template, as
// "POST iam.googleapis.com/v1/projects/{project}/serviceAccounts/{account}:getIamPolicy";
// On is what it was about: a folder's or an organisation's name, a pool's
// name, a service account's unique ID or a role's name, and empty for the
// project's own reads.
//
// When Google answered with its error JSON, Code is the HTTP status it
// carries, Status is Google's status name, and Reason, Domain, Service and
// Permission are what its ErrorInfo says, each kept only when it is
// letters, digits, ".", "_" and "-". Google's message is never kept: what
// it says of people is not documented, and it can name projects that are
// not the one read. When Google did not, Why is the collector's own
// sentence saying what came instead, and Code is the HTTP status of what
// came, or 0 when nothing did. Of a refusal Google answered, Why is empty
// but for one: the 404 of a deleted pool's providers, which it says is the
// answer Google gives every deleted pool (deletedPoolProviders).
type Refused struct {
	Call       string `json:"call"`
	On         string `json:"on"`
	Code       int    `json:"code"`
	Status     string `json:"status"`
	Reason     string `json:"reason"`
	Domain     string `json:"domain"`
	Service    string `json:"service"`
	Permission string `json:"permission"`
	Why        string `json:"why"`
}

// Replaced counts the members of one allow policy written (removed):
// Policy names the policy as the bundle's lines name it, "the allow policy
// of projects/<id>", "of folders/<number>", "of organizations/<number>",
// "of service account <unique ID>" or "in assets.items[<i>]", and Removed
// is how many of its members, at least one, are written so. A policy with
// none written so has no entry.
type Replaced struct {
	Policy  string `json:"policy"`
	Removed int    `json:"removed"`
}

// Line says the count in a sentence, as the collector reports it.
func (r Replaced) Line() string {
	if r.Removed == 1 {
		return "1 member of " + r.Policy + " could name a person and is written (removed)"
	}
	return fmt.Sprintf("%d members of %s could name people and are written (removed)", r.Removed, r.Policy)
}

// Partial reports whether the read is less than whole: anything Google
// refused, any line in Limits, and any status that is not read. The
// members written (removed) are counted in People, not in Limits, and
// leave the read whole, since every member is still where Google wrote it.
func (b Bundle) Partial() bool {
	if len(b.Refused) > 0 || len(b.Limits) > 0 {
		return true
	}
	statuses := []string{b.Project.Status, b.Ancestors.Status, b.Policy.Status, b.Pools.Status, b.ServiceAccounts.Status, b.Roles.Status, b.Assets.Status}
	for _, a := range b.Ancestors.Items {
		statuses = append(statuses, a.Policy.Status)
	}
	for _, p := range b.Pools.Items {
		statuses = append(statuses, p.Providers.Status)
	}
	for _, s := range b.ServiceAccounts.Items {
		statuses = append(statuses, s.Policy.Status)
	}
	for _, status := range statuses {
		if status != StatusRead {
			return true
		}
	}
	return false
}

// Encode writes the bundle as indented JSON with a final newline. Field
// order is the structs', the collector sorts every list by its ID before
// this, so the same answers give the same bytes, and nothing is
// HTML-escaped: a condition's "<" or "&" is written as Google holds it.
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
