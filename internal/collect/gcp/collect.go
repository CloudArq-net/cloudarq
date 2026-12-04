// Package gcp reads one Google Cloud project for the engine: the project
// and the folders and organisation above it, the project's workload
// identity pools and their providers, its service accounts, the allow
// policy of each of those that has one, the permissions of the roles those
// policies give a workload identity pool's principals, anyone or a
// Kubernetes service account, and what Cloud Asset's search finds bound to
// a pool on the project's own resources, kept as Google answered them but
// for the people a policy names.
//
// It only reads. Its calls are GETs, and getIamPolicy, which Google
// defines as a POST, "The request body must be empty" for a service
// account's and a body of options for Resource Manager's, and which reads
// a policy and changes nothing. Every call is named on the explain writer
// before it is made, and every call Google refuses is written into the
// bundle with Google's status and the reason, service and permission its
// error names, never its message. Nothing is evaluated here: the engine
// reads the bundle, offline.
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// The endpoints of Google's public APIs, which gcloud's tokens are for.
const (
	ResourceManagerBase = "https://cloudresourcemanager.googleapis.com"
	IAMBase             = "https://iam.googleapis.com"
	CloudAssetBase      = "https://cloudasset.googleapis.com"
)

// The hosts the bundle names its calls by, whatever base a Reader was
// given, so that a bundle names Google's call and not a test's address.
const (
	resourceManagerHost = "cloudresourcemanager.googleapis.com"
	iamHost             = "iam.googleapis.com"
	cloudAssetHost      = "cloudasset.googleapis.com"
)

// The calls, as the bundle names them: method, host and path template.
// Resource Manager's getIamPolicy is at v3, which takes the policy version
// in the body; IAM's takes it in the query, options.requestedPolicyVersion.
const (
	callProject               = "GET " + resourceManagerHost + "/v3/projects/{project}"
	callFolder                = "GET " + resourceManagerHost + "/v3/folders/{folder}"
	callProjectPolicy         = "POST " + resourceManagerHost + "/v3/projects/{project}:getIamPolicy"
	callFolderPolicy          = "POST " + resourceManagerHost + "/v3/folders/{folder}:getIamPolicy"
	callOrganizationPolicy    = "POST " + resourceManagerHost + "/v3/organizations/{organization}:getIamPolicy"
	callPools                 = "GET " + iamHost + "/v1/projects/{project}/locations/global/workloadIdentityPools"
	callProviders             = "GET " + iamHost + "/v1/projects/{project}/locations/{location}/workloadIdentityPools/{pool}/providers"
	callServiceAccounts       = "GET " + iamHost + "/v1/projects/{project}/serviceAccounts"
	callServiceAccountPolicy  = "POST " + iamHost + "/v1/projects/{project}/serviceAccounts/{account}:getIamPolicy"
	callRole                  = "GET " + iamHost + "/v1/roles/{role}"
	callProjectRole           = "GET " + iamHost + "/v1/projects/{project}/roles/{role}"
	callOrganizationRole      = "GET " + iamHost + "/v1/organizations/{organization}/roles/{role}"
	callSearchAllIamPolicies  = "GET " + cloudAssetHost + "/v1/projects/{project}:searchAllIamPolicies"
	resourceManagerPolicyBody = `{"options":{"requestedPolicyVersion":3}}`
)

// assetQuery is what Cloud Asset's search is asked for. Its query "is
// compared against each IAM policy binding, including its principals,
// roles, and IAM conditions", and words are compared as tokens: "Characters
// that aren't alphanumeric ([a-zA-Z0-9]), underscores (_), or ampersands
// (&) are treated as delimiters" and "the query values are case-insensitive"
// (https://docs.cloud.google.com/asset-inventory/docs/query-syntax). Every
// principal and principal set of a workload identity pool holds the token
// workloadIdentityPools. Observed on 2026-10-09, this query found a binding
// of a principal://…/subject/… member, one of a principalSet:// member, and
// one of a member whose subject holds a percent escape; policy:principalSet
// found the principalSet:// binding alone, and a query on the subject as
// written without its escape did not find the escaped one. Whether a member
// spelt with a percent escape in the segment workloadIdentityPools itself is
// matched, Google's pages do not say.
const assetQuery = "policy:workloadIdentityPools"

// The page sizes asked for, each the largest Google documents: "The maximum
// value is 1000" for pools
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools/list),
// "The maximum value is 100" for providers
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers/list),
// "the maximum is 100" for service accounts
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/list),
// and "Page size is capped at 500" for Cloud Asset's search
// (https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies).
const (
	poolPageSize           = 1000
	providerPageSize       = 100
	serviceAccountPageSize = 100
	assetPageSize          = 500
)

// The page caps. Google documents no most pools in a project, providers in
// a pool or results of a search, and a page can hold fewer items than asked
// for, none included, so each cap is the collector's own bound against a
// list that never ends: a thousand pages of each. Reaching one is a limit
// line and a partial list, never silence.
const (
	poolPages           = 1000
	providerPages       = 1000
	serviceAccountPages = 1000
	assetPages          = 1000
)

// maxFolders bounds how many folders the collector walks up from the
// project, its own bound against a chain of parents that never ends.
const maxFolders = 32

// concurrency is how many pools, service accounts or roles are read at
// once. Each answer goes to its own slot, so the bundle never depends on
// which answered first.
const concurrency = 8

// Reader holds what a collection needs: the project, by its ID or number;
// where its tokens come from; the HTTP client and the three endpoints it
// calls; the clock it stamps the bundle with and reads Retry-After's dates
// by; how it waits; where to name each call (nil names nothing); and the
// collector's own name and version.
type Reader struct {
	Project         string
	Tokens          TokenSource
	Client          *http.Client
	ResourceManager string // ResourceManagerBase, unless a test stands in for it
	IAM             string // IAMBase, unless a test stands in for it
	CloudAsset      string // CloudAssetBase, unless a test stands in for it
	Clock           func() time.Time
	Sleep           func(context.Context, time.Duration) error // nil waits on a timer
	Explain         io.Writer
	Collector       string
}

// collection is one run of a Reader.
type collection struct {
	Reader
	client    *http.Client
	clock     func() time.Time
	sleep     func(context.Context, time.Duration) error
	session   *session
	project   string // the project as the collection's paths name it: its ID once Resource Manager gave it
	explainMu sync.Mutex
}

// Collect reads the project the Reader names. Without a project given in
// Google's form, or a token from the source, there is nothing to write and
// the error says why, as it does when Resource Manager answers for another
// project than the one asked for; everything after that Google refuses is a
// line in the bundle instead. A context that ends before every call is
// made ends the collection with an error and no bundle: what was read by
// then would depend on timing. So does a 401 the session could not cure.
func (r Reader) Collect(ctx context.Context) (Bundle, error) {
	switch {
	case r.Tokens == nil || r.Client == nil || r.Clock == nil:
		return Bundle{}, errors.New("a Reader needs a token source, an HTTP client and a clock")
	case !IsProjectID(r.Project) && !IsProjectNumber(r.Project):
		return Bundle{}, errors.New("a Reader needs a project's ID or number")
	}
	c := &collection{Reader: r, clock: r.Clock, sleep: r.Sleep, project: r.Project}
	if c.ResourceManager == "" {
		c.ResourceManager = ResourceManagerBase
	}
	if c.IAM == "" {
		c.IAM = IAMBase
	}
	if c.CloudAsset == "" {
		c.CloudAsset = CloudAssetBase
	}
	if c.sleep == nil {
		c.sleep = sleepFor
	}
	client := *r.Client
	client.CheckRedirect = noRedirects
	c.client = &client
	c.session = &session{source: r.Tokens}
	if err := c.session.open(ctx); err != nil {
		return Bundle{}, fmt.Errorf("no access token: %w", err)
	}

	bundle := Bundle{
		Format:          Format,
		Provider:        Provider,
		CollectedAt:     r.Clock().UTC(),
		Collector:       r.Collector,
		Ancestors:       Ancestors{Items: []Ancestor{}},
		Pools:           Pools{Items: []Pool{}},
		ServiceAccounts: ServiceAccounts{Items: []ServiceAccount{}},
		Roles:           Roles{Items: []Role{}},
		Assets:          Assets{Items: []json.RawMessage{}},
		Refused:         []Refused{},
		Limits:          []string{},
		People:          []Replaced{},
	}
	if err := c.readProject(ctx, &bundle); err != nil {
		return Bundle{}, err
	}
	c.readAncestors(ctx, &bundle)
	c.readPolicies(ctx, &bundle)
	c.readPools(ctx, &bundle)
	c.readServiceAccounts(ctx, &bundle)
	c.readAssets(ctx, &bundle)
	c.readRoles(ctx, &bundle)
	if err := ctx.Err(); err != nil {
		return Bundle{}, fmt.Errorf("%w: %w", errStopped, err)
	}
	if err := c.session.failure(); err != nil {
		return Bundle{}, err
	}
	c.finish(&bundle)
	return bundle, nil
}

// readProject asks Resource Manager for the project: its ID, its number and
// its parent. A refusal leaves the project named as it was given, and what
// stands above it not read; an answer for another project than the one
// asked for ends the collection.
func (c *collection) readProject(ctx context.Context, bundle *Bundle) error {
	r := request{method: http.MethodGet, target: c.ResourceManager + "/v3/projects/" + url.PathEscape(c.Project),
		call: callProject, reads: "the project's ID, number and parent"}
	given := Project{Status: StatusRefused}
	if IsProjectNumber(c.Project) {
		given.Number = c.Project
	} else {
		given.ID = c.Project
	}
	bundle.Project = given
	got, refused := c.call(ctx, r)
	if refused != nil {
		bundle.Refused = append(bundle.Refused, *refused)
		return nil
	}
	fields, ok := objectMembers(got)
	var name, id, parent string
	if ok {
		ok = stringMember(fields, "name", &name) && stringMember(fields, "projectId", &id) && optionalString(fields, "parent", &parent)
	}
	number, numbered := strings.CutPrefix(name, "projects/")
	if !ok || !numbered || !IsProjectNumber(number) || !segment(id, false) || (parent != "" && !isAncestorName(parent)) {
		bundle.Refused = append(bundle.Refused, *c.unanswered(r, http.StatusOK,
			"Resource Manager answered with what is not a project: an object holding name projects/<number>, a projectId and a parent folders/<number> or organizations/<number>, or none"))
		return nil
	}
	if (given.Number != "" && number != given.Number) || (given.ID != "" && id != given.ID) {
		return fmt.Errorf("Resource Manager answered projects.get for %s with another project, %s", c.Project, id)
	}
	bundle.Project = Project{Status: StatusRead, ID: id, Number: number, Parent: parent}
	c.project = id
	return nil
}

// readAncestors walks up from the project's parent with folders.get, one
// folder at a time, to the organisation or to a folder with no parent. A
// folders.get refused, or an answer that is not a folder, leaves that
// folder in the list with no parent and the list partial: what stands
// above it is not known.
func (c *collection) readAncestors(ctx context.Context, bundle *Bundle) {
	if bundle.Project.Status != StatusRead {
		bundle.Ancestors.Status = StatusRefused
		return
	}
	bundle.Ancestors.Status = StatusRead
	seen := map[string]bool{}
	for parent, folders := bundle.Project.Parent, 0; parent != ""; folders++ {
		if seen[parent] {
			bundle.Ancestors.Status = StatusPartial
			bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s named %s above itself, so what stands above it is not read", callFolder, parent))
			return
		}
		seen[parent] = true
		if strings.HasPrefix(parent, "organizations/") {
			bundle.Ancestors.Items = append(bundle.Ancestors.Items, Ancestor{Name: parent})
			return
		}
		if folders == maxFolders {
			bundle.Ancestors.Status = StatusPartial
			bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s named more than %d folders above the project, the most the collector walks, so what stands above %s is not read", callFolder, maxFolders, parent))
			return
		}
		r := request{method: http.MethodGet, target: c.ResourceManager + "/v3/" + parent, call: callFolder, on: parent, reads: "the parent of " + parent}
		got, refused := c.call(ctx, r)
		folder := Ancestor{Name: parent}
		if refused == nil {
			fields, ok := objectMembers(got)
			var name, above string
			if ok && stringMember(fields, "name", &name) && stringMember(fields, "parent", &above) && name == parent && isAncestorName(above) {
				folder.Parent = above
			} else {
				refused = c.unanswered(r, http.StatusOK, "Resource Manager answered with what is not this folder: an object holding its name and a parent folders/<number> or organizations/<number>")
			}
		}
		bundle.Ancestors.Items = append(bundle.Ancestors.Items, folder)
		if refused != nil {
			bundle.Refused = append(bundle.Refused, *refused)
			bundle.Ancestors.Status = StatusPartial
			return
		}
		parent = folder.Parent
	}
}

// readPolicies reads the allow policy of the project and of each of its
// ancestors, at version 3.
func (c *collection) readPolicies(ctx context.Context, bundle *Bundle) {
	type read struct {
		policy  Policy
		refused *Refused
		people  *Replaced
	}
	asks := []request{{method: http.MethodPost, target: c.ResourceManager + "/v3/projects/" + url.PathEscape(c.project) + ":getIamPolicy",
		body: []byte(resourceManagerPolicyBody), call: callProjectPolicy, reads: "the allow policy of projects/" + c.project + " at version 3 (a read, which Google defines as a POST)"}}
	for _, a := range bundle.Ancestors.Items {
		call := callFolderPolicy
		if strings.HasPrefix(a.Name, "organizations/") {
			call = callOrganizationPolicy
		}
		asks = append(asks, request{method: http.MethodPost, target: c.ResourceManager + "/v3/" + a.Name + ":getIamPolicy",
			body: []byte(resourceManagerPolicyBody), call: call, on: a.Name, reads: "the allow policy of " + a.Name + " at version 3 (a read, which Google defines as a POST)"})
	}
	got := make([]read, len(asks))
	c.each(len(asks), func(i int) {
		name := asks[i].on
		if name == "" {
			name = "projects/" + c.project
		}
		got[i].policy, got[i].refused, got[i].people = c.policy(ctx, asks[i], "the allow policy of "+name)
	})
	for i, g := range got {
		if i == 0 {
			bundle.Policy = g.policy
		} else {
			bundle.Ancestors.Items[i-1].Policy = g.policy
		}
		c.note(bundle, g.refused, "")
		countPeople(bundle, g.people)
	}
}

// policy reads one allow policy with r, keeping it as keptPolicy writes it,
// and the count of the members written (removed), under the label that
// names the policy, or nil when there are none.
func (c *collection) policy(ctx context.Context, r request, label string) (Policy, *Refused, *Replaced) {
	got, refused := c.call(ctx, r)
	if refused != nil {
		return Policy{Status: StatusRefused}, refused, nil
	}
	got = bytes.TrimSpace(got)
	kept, removed, err := keptPolicy(got)
	if err != nil || !isKind(got, '{') {
		return Policy{Status: StatusRefused}, c.unanswered(r, http.StatusOK, "Google answered with what is "+errNotPolicy.Error()+", so it is not kept"), nil
	}
	return Policy{Status: StatusRead, Policy: kept}, nil, replaced(removed, label)
}

// readPools lists the project's workload identity pools, soft-deleted ones
// included, and each one's providers, soft-deleted ones included: a
// soft-deleted provider is restored by one call, and "existing tokens still
// grant access" through a disabled one
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers).
// Pools are listed at locations/global alone. Google's list takes any
// location in its path, projects/*/locations/*
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools/list,
// last updated 2025-05-21, read 2026-10-09), and says nothing of where a
// pool can be; observed on 2026-10-09, IAM refused a list at a regional
// location and one at a wildcard location, each 400 INVALID_ARGUMENT, so
// global is the one location a pool was listed at.
// A pool keeps its name, state, disabled, mode and expireTime; its display
// name and description are free text. A pool whose name is not a pool of
// this project's, or that is listed twice, is not kept, and the list is
// partial. A provider is kept as Google wrote it, which the engine reads
// whole, but for the text of its display name and description
// (keptProvider).
func (c *collection) readPools(ctx context.Context, bundle *Bundle) {
	got := c.list(ctx, listing{
		request: request{method: http.MethodGet, call: callPools, reads: "the project's workload identity pools, soft-deleted ones included",
			target: fmt.Sprintf("%s/v1/projects/%s/locations/global/workloadIdentityPools?pageSize=%d&showDeleted=true", c.IAM, url.PathEscape(c.project), poolPageSize)},
		items: "workloadIdentityPools", pages: poolPages,
		why: "Google documents no most pools in a project, and the collector bounds the list",
	})
	bundle.Pools.Status = got.status
	c.note(bundle, got.refused, got.limit)
	notPools := 0
	for _, raw := range got.items {
		pool, ok := c.pool(raw, bundle.Project)
		if !ok {
			notPools++
			continue
		}
		bundle.Pools.Items = append(bundle.Pools.Items, pool)
	}
	if notPools > 0 {
		bundle.Pools.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered %s that %s not an object holding a pool's name in this project, and a string state, mode and expireTime and a boolean disabled, or none, %s",
			callPools, counted(notPools, "pool", "pools"), isAre(notPools), notKept(notPools)))
	}
	slices.SortStableFunc(bundle.Pools.Items, func(a, b Pool) int { return strings.Compare(poolName(a), poolName(b)) })
	var repeated []string
	bundle.Pools.Items, repeated = once(bundle.Pools.Items, poolName)
	for _, name := range repeated {
		bundle.Pools.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered the pool %s more than once, so one of its answers is kept and the others are not", callPools, name))
	}
	type read struct {
		providers Providers
		listed    listed
		limits    []string
	}
	providers := make([]read, len(bundle.Pools.Items))
	c.each(len(providers), func(i int) {
		name := poolName(bundle.Pools.Items[i])
		got := c.list(ctx, listing{
			request: request{method: http.MethodGet, call: callProviders, on: name, reads: "the providers of " + name + ", soft-deleted ones included",
				target: fmt.Sprintf("%s/v1/%s/providers?pageSize=%d&showDeleted=true", c.IAM, escapedPath(name), providerPageSize)},
			items: "workloadIdentityPoolProviders", pages: providerPages,
			why: "Google documents no most providers in a pool, and the collector bounds the list",
		})
		if listedAsDeleted(bundle.Pools.Items[i], got) {
			got.refused.Why = deletedPoolProviders
		}
		providers[i] = read{providers: Providers{Status: got.status, Items: []json.RawMessage{}}, listed: got}
		notProviders := 0
		type named struct {
			name string
			raw  json.RawMessage
		}
		var kept []named
		for _, raw := range got.items {
			fields, ok := objectMembers(raw)
			written, writable := keptProvider(raw)
			var provider string
			if !ok || !writable || !stringMember(fields, "name", &provider) || !providerOf(name, provider) {
				notProviders++
				continue
			}
			kept = append(kept, named{provider, written})
		}
		if notProviders > 0 {
			providers[i].providers.Status = StatusPartial
			providers[i].limits = append(providers[i].limits, fmt.Sprintf("%s for %s answered %s that %s not an object whose name is one of this pool's providers, %s",
				callProviders, name, counted(notProviders, "provider", "providers"), isAre(notProviders), notKept(notProviders)))
		}
		slices.SortStableFunc(kept, func(a, b named) int {
			if n := strings.Compare(a.name, b.name); n != 0 {
				return n
			}
			return bytes.Compare(a.raw, b.raw)
		})
		kept, repeated := once(kept, func(n named) string { return n.name })
		for _, provider := range repeated {
			providers[i].providers.Status = StatusPartial
			providers[i].limits = append(providers[i].limits, fmt.Sprintf("%s for %s answered the provider %s more than once, so one of its answers is kept and the others are not", callProviders, name, provider))
		}
		for _, k := range kept {
			providers[i].providers.Items = append(providers[i].providers.Items, k.raw)
		}
	})
	for i, p := range providers {
		bundle.Pools.Items[i].Providers = p.providers
		c.note(bundle, p.listed.refused, p.listed.limit)
		bundle.Limits = append(bundle.Limits, p.limits...)
	}
}

// deletedPoolProviders is why a deleted pool's providers are refused.
// Google's pages say a deleted pool can be viewed and listed, "You cannot
// update deleted pools. However, you can view and list them"
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools/delete,
// last updated 2025-05-21, read 2026-10-09), and say nothing of its
// providers; observed on 2026-10-09, the list of a deleted pool's providers
// was answered 404 NOT_FOUND, soft-deleted ones asked for too. The
// providers stay refused, so the engine reads the pool's members as
// admitting everything, which is sound whatever they are; the why says
// that the refusal is the answer Google gives every deleted pool, not a
// permission the reader lacks.
const deletedPoolProviders = "the pool is deleted, and Google lists no providers under a deleted pool, so this pool's providers are not read"

// listedAsDeleted reports whether got, the list of pool's providers, was
// refused as Google refuses a deleted pool's: the pool is deleted, and its
// first page was answered 404 NOT_FOUND in Google's error JSON. Any other
// refusal is not that answer and is kept as Google gave it: one of a pool
// not deleted, one not 404, and one not in Google's JSON, whose why the
// collector has written already.
func listedAsDeleted(pool Pool, got listed) bool {
	var state string
	return got.refused != nil && got.status == StatusRefused && got.refused.Code == http.StatusNotFound && got.refused.Status == "NOT_FOUND" &&
		json.Unmarshal(pool.State, &state) == nil && state == "DELETED"
}

// pool is one pool as the bundle keeps it, or false when it is not one the
// collector reads: an object writing each member once, its name a pool of
// project's, its state, mode and expireTime strings and its disabled a
// boolean, each null or absent when Google wrote none.
func (c *collection) pool(raw json.RawMessage, project Project) (Pool, bool) {
	fields, ok := objectMembers(raw)
	var name string
	if !ok || !stringMember(fields, "name", &name) || !isPoolName(name, project, c.project) {
		return Pool{}, false
	}
	pool := Pool{Name: fields["name"]}
	for _, f := range []struct {
		member string
		kind   byte
		into   *json.RawMessage
	}{{"state", '"', &pool.State}, {"mode", '"', &pool.Mode}, {"expireTime", '"', &pool.ExpireTime}, {"disabled", 'b', &pool.Disabled}} {
		value, present := fields[f.member]
		switch {
		case !present || isKind(value, 'n'):
			continue
		case f.kind == 'b' && (isKind(value, 't') || isKind(value, 'f')), isKind(value, f.kind):
			*f.into = value
		default:
			return Pool{}, false
		}
	}
	return pool, true
}

// poolName is a kept pool's name.
func poolName(p Pool) string {
	var name string
	if json.Unmarshal(p.Name, &name) != nil {
		return ""
	}
	return name
}

// isPoolName is whether name is a workload identity pool of the project:
// projects/<the project's ID or number>/locations/<location>/workloadIdentityPools/<pool>,
// each value a segment. Whether IAM names a pool's project by its ID or its
// number, Google's pages do not say, so either is taken; when projects.get
// was refused, the one the collection was not given is not known, and any
// ID or number stands for it, since the pools were listed under the
// project.
func isPoolName(name string, project Project, path string) bool {
	parts := strings.Split(name, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "workloadIdentityPools" {
		return false
	}
	switch p := parts[1]; {
	case p == path, p != "" && (p == project.ID || p == project.Number):
	case project.Number == "" && IsProjectNumber(p), project.ID == "" && IsProjectID(p):
	default:
		return false
	}
	return segment(parts[3], false) && segment(parts[5], false)
}

// providerOf is whether provider names one of the pool's providers:
// <pool>/providers/<provider>, the provider a segment.
func providerOf(pool, provider string) bool {
	rest, ok := strings.CutPrefix(provider, pool+"/providers/")
	return ok && segment(rest, false)
}

// readServiceAccounts lists the project's service accounts and reads each
// one's allow policy at version 3. A service account keeps its name, email,
// unique ID, disabled and display name; its description is free text. One
// whose name is not projects/<project>/serviceAccounts/<its email>, or whose
// unique ID is not a number, is not kept, nor is one listed twice, and the
// list is partial.
func (c *collection) readServiceAccounts(ctx context.Context, bundle *Bundle) {
	got := c.list(ctx, listing{
		request: request{method: http.MethodGet, call: callServiceAccounts, reads: "the project's service accounts",
			target: fmt.Sprintf("%s/v1/projects/%s/serviceAccounts?pageSize=%d", c.IAM, url.PathEscape(c.project), serviceAccountPageSize)},
		items: "accounts", pages: serviceAccountPages,
		why: "a project holds 100 service accounts unless Google raises its quota, and the collector bounds the list",
	})
	bundle.ServiceAccounts.Status = got.status
	c.note(bundle, got.refused, got.limit)
	notAccounts := 0
	for _, raw := range got.items {
		fields, ok := objectMembers(raw)
		var account ServiceAccount
		ok = ok && stringMember(fields, "name", &account.Name) && stringMember(fields, "email", &account.Email) &&
			stringMember(fields, "uniqueId", &account.UniqueID) && optionalString(fields, "displayName", &account.DisplayName) &&
			optionalBool(fields, "disabled", &account.Disabled)
		if !ok || !isServiceAccountName(account.Name, account.Email) || !IsProjectNumber(account.UniqueID) {
			notAccounts++
			continue
		}
		bundle.ServiceAccounts.Items = append(bundle.ServiceAccounts.Items, account)
	}
	if notAccounts > 0 {
		bundle.ServiceAccounts.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered %s that %s not an object holding a name projects/<project>/serviceAccounts/<its email> and a numeric uniqueId, %s",
			callServiceAccounts, counted(notAccounts, "service account", "service accounts"), isAre(notAccounts), notKept(notAccounts)))
	}
	slices.SortStableFunc(bundle.ServiceAccounts.Items, func(a, b ServiceAccount) int {
		return compareKeys([]string{a.UniqueID, a.Name, a.Email, a.DisplayName}, []string{b.UniqueID, b.Name, b.Email, b.DisplayName})
	})
	var repeated []string
	bundle.ServiceAccounts.Items, repeated = once(bundle.ServiceAccounts.Items, func(s ServiceAccount) string { return s.UniqueID })
	for _, id := range repeated {
		bundle.ServiceAccounts.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered the service account %s more than once, so one of its answers is kept and the others are not", callServiceAccounts, id))
	}
	type read struct {
		policy  Policy
		refused *Refused
		people  *Replaced
	}
	policies := make([]read, len(bundle.ServiceAccounts.Items))
	c.each(len(policies), func(i int) {
		account := bundle.ServiceAccounts.Items[i]
		r := request{method: http.MethodPost, call: callServiceAccountPolicy, on: account.UniqueID,
			target: c.IAM + "/v1/" + escapedPath(account.Name) + ":getIamPolicy?options.requestedPolicyVersion=3",
			reads:  "the allow policy of service account " + account.UniqueID + " at version 3 (a read, which Google defines as a POST with an empty body)"}
		policies[i].policy, policies[i].refused, policies[i].people = c.policy(ctx, r, "the allow policy of service account "+account.UniqueID)
	})
	for i, p := range policies {
		bundle.ServiceAccounts.Items[i].Policy = p.policy
		c.note(bundle, p.refused, "")
		countPeople(bundle, p.people)
	}
}

// isServiceAccountName is whether name is projects/<project>/serviceAccounts/<email>,
// the form Google gives a service account's name, the project a segment
// and email the account's own.
func isServiceAccountName(name, email string) bool {
	parts := strings.Split(name, "/")
	return len(parts) == 4 && parts[0] == "projects" && segment(parts[1], false) && parts[2] == "serviceAccounts" &&
		parts[3] == email && segment(email, true)
}

// assetsNotWhole is the line every bundle holds whose Cloud Asset search
// was not answered whole: only that search reads the policies set on the
// project's resources themselves, and the engine makes a resource a door
// where its policy binds a workload identity pool's principal or anyone.
const assetsNotWhole = callSearchAllIamPolicies + " was not answered whole, so the allow policies set on the project's resources themselves " +
	"are not all in this bundle, and a workload identity pool's principal, or anyone, bound directly on a resource may hold a role it does not show"

// unsearchedMembers are the members of a binding the engine reads as
// letting anyone in, or as a workload identity pool's principal, that hold
// no word assetQuery looks for: anyone, in the three spellings the engine
// compares a member with (doorMember), and a Kubernetes service account
// in the spelling Google's page on Workload Identity Federation for GKE
// binds one by, "serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]"
// (https://docs.cloud.google.com/kubernetes-engine/docs/how-to/workload-identity,
// last updated 2026-10-06, read 2026-10-10), which names the pool
// PROJECT_ID.svc.id.goog but not the word workloadIdentityPools.
const unsearchedMembers = "allUsers, allAuthenticatedUsers, principalSet://goog/public:all or a Kubernetes service account written " +
	"serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]"

// assetsReach is the line every bundle holds whose Cloud Asset search was
// answered, whole or in part: an answer is not every binding on a pool set
// on the project's resources. Google says "Not all asset types are
// searchable"
// (https://docs.cloud.google.com/asset-inventory/docs/searching-iam-policies),
// and a resource of a type it cannot search may bind a pool's principal.
// That assetQuery finds a pool's principal:// members as well as its
// principalSet:// ones, and one whose subject holds a percent escape, was
// observed (assetQuery), and the line says so, naming no binding. A read
// that called the answer whole would say no more is bound where more can
// be.
//
// Nor is an answer every binding the engine makes a door of. Google says
// of the search's query that it "is compared against each IAM policy
// binding, including its principals, roles, and IAM conditions", and that
// "The returned IAM policies will only contain the bindings that match
// your query"
// (https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies,
// last updated 2025-07-30, read 2026-10-10). assetQuery looks for the word
// workloadIdentityPools, which none of unsearchedMembers holds once cut at
// the delimiters Google names (assetQuery), so a binding to one of them,
// and to no pool's principal:// or principalSet:// member, is not looked
// for, and the line names each.
const assetsReach = callSearchAllIamPolicies + " searched the policies set on the project's resources for " + assetQuery +
	", which was observed to find a workload identity pool's principal:// and principalSet:// members alike, and one whose subject holds a percent escape, " +
	"but not all asset types are searchable, so a workload identity pool's principal bound directly on a resource may hold a role this bundle does not show; " +
	"and Google returns only the bindings a query matches, so a binding on a resource to " + unsearchedMembers + ", none of which holds the word workloadIdentityPools, " +
	"is not looked for, and anyone, or such an account, may hold a role there that this bundle does not show"

// readAssets asks Cloud Asset for every policy on the project's resources
// that names a workload identity pool, every page of it. A result keeps its
// resource, assetType, project, folders and organization, and its policy as
// every policy is kept; one in another shape is not kept, and the list is
// partial.
//
// Every request names the project, as it was given, as its quota project:
// X-Goog-User-Project is "A caller-specified project for quota and billing
// purposes. The caller must have serviceusage.services.use permission on
// the project" (https://docs.cloud.google.com/apis/docs/system-parameters,
// last updated 2026-10-07, read 2026-10-09), and Google says to "Enable
// the Cloud Asset Inventory API in the project you're running Cloud Asset
// Inventory commands from"
// (https://docs.cloud.google.com/asset-inventory/docs/searching-iam-policies,
// last updated 2026-10-07, read 2026-10-09). Observed on 2026-10-09, a
// search naming a project whose Cloud Asset API is not enabled was refused
// 403 SERVICE_DISABLED, and the same search naming none was answered 200
// with no result, as was a search naming a project whose API is enabled.
// So without the header a disabled API would read as a search that found
// nothing. With it, the search is answered only where the project scanned
// has the API enabled and the caller may use it there, which a read-only
// collector cannot arrange; so its refusal is the expected case, and a
// line says what the bundle then lacks. An answer, whole or in part, has a
// line of its own saying what the search cannot reach, so no read of a
// project is ever whole.
func (c *collection) readAssets(ctx context.Context, bundle *Bundle) {
	got := c.list(ctx, listing{
		request: request{method: http.MethodGet, call: callSearchAllIamPolicies, userProject: c.Project,
			reads:  "the policies set on the project's resources that name a workload identity pool, by Cloud Asset's search for " + assetQuery,
			target: fmt.Sprintf("%s/v1/projects/%s:searchAllIamPolicies?query=%s&pageSize=%d", c.CloudAsset, url.PathEscape(c.project), url.QueryEscape(assetQuery), assetPageSize)},
		items: "results", pages: assetPages,
		why: "Google documents no most results of a search, and the collector bounds the list",
	})
	bundle.Assets.Status = got.status
	c.note(bundle, got.refused, got.limit)
	type result struct {
		resource string
		raw      json.RawMessage
		removed  int
	}
	var results []result
	notResults := 0
	for _, raw := range got.items {
		kept, removed, err := keptResult(raw)
		fields, ok := objectMembers(kept)
		var resource string
		if err != nil || !ok || !optionalString(fields, "resource", &resource) {
			notResults++
			continue
		}
		results = append(results, result{resource, kept, removed})
	}
	if notResults > 0 {
		bundle.Assets.Status = StatusPartial
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("%s answered %s that %s %s, %s",
			callSearchAllIamPolicies, counted(notResults, "result", "results"), isAre(notResults), errNotResult.Error(), notKept(notResults)))
	}
	slices.SortStableFunc(results, func(a, b result) int {
		if n := strings.Compare(a.resource, b.resource); n != 0 {
			return n
		}
		return bytes.Compare(a.raw, b.raw)
	})
	for i, r := range results {
		bundle.Assets.Items = append(bundle.Assets.Items, r.raw)
		countPeople(bundle, replaced(r.removed, fmt.Sprintf("the allow policy in assets.items[%d]", i)))
	}
	if bundle.Assets.Status != StatusRead {
		bundle.Limits = append(bundle.Limits, assetsNotWhole)
	}
	if bundle.Assets.Status != StatusRefused {
		bundle.Limits = append(bundle.Limits, assetsReach)
	}
}

// readRoles reads the permissions of every role a policy read binds to a
// member the engine weighs by them (doorMember): the engine reads a door
// as open to a member by the permissions a binding gives, never by a
// role's name, since a custom role, a basic role or a role renamed
// _withcond_ can carry the permission to act as a service account. A role
// in none of the three forms roles.get reads, or whose permissions Google
// did not give, is not in the list, and the list is not read whole.
func (c *collection) readRoles(ctx context.Context, bundle *Bundle) {
	var policies []json.RawMessage
	if bundle.Policy.Status == StatusRead {
		policies = append(policies, bundle.Policy.Policy)
	}
	for _, a := range bundle.Ancestors.Items {
		if a.Policy.Status == StatusRead {
			policies = append(policies, a.Policy.Policy)
		}
	}
	for _, s := range bundle.ServiceAccounts.Items {
		if s.Policy.Status == StatusRead {
			policies = append(policies, s.Policy.Policy)
		}
	}
	for _, result := range bundle.Assets.Items {
		fields, _ := objectMembers(result)
		if policy, ok := fields["policy"]; ok && isKind(policy, '{') {
			policies = append(policies, policy)
		}
	}
	names := map[string]bool{}
	for _, p := range policies {
		for _, role := range doorRoles(p) {
			names[role] = true
		}
	}
	var asks []request
	unreadable := 0
	for _, name := range slices.Sorted(maps.Keys(names)) {
		r, ok := c.roleRequest(name)
		if !ok {
			unreadable++
			continue
		}
		asks = append(asks, r)
	}
	type read struct {
		role    Role
		refused *Refused
	}
	got := make([]read, len(asks))
	c.each(len(asks), func(i int) {
		body, refused := c.call(ctx, asks[i])
		if refused != nil {
			got[i].refused = refused
			return
		}
		fields, ok := objectMembers(body)
		var name string
		permissions, listed := fields["includedPermissions"]
		if !ok || !stringMember(fields, "name", &name) || name != asks[i].on || !listed || !isStrings(permissions) {
			got[i].refused = c.unanswered(asks[i], http.StatusOK, "Google answered with what is not this role with its includedPermissions, a list of strings, so its permissions are not known")
			return
		}
		got[i].role = Role{Name: name, IncludedPermissions: permissions}
	})
	answered := 0
	for _, g := range got {
		if g.refused != nil {
			bundle.Refused = append(bundle.Refused, *g.refused)
			continue
		}
		bundle.Roles.Items = append(bundle.Roles.Items, g.role)
		answered++
	}
	if unreadable > 0 {
		bundle.Limits = append(bundle.Limits, fmt.Sprintf("the policies read bind %s named in none of the forms roles/<role>, projects/<project>/roles/<role> and organizations/<number>/roles/<role> "+
			"to a workload identity pool's principal, to anyone or to a Kubernetes service account, so %s not asked for and %s not in this bundle",
			counted(unreadable, "role", "roles"), itThey(unreadable)+" "+isAre(unreadable), isAre(unreadable)))
	}
	switch {
	case answered == len(asks) && unreadable == 0:
		bundle.Roles.Status = StatusRead
	case answered == 0:
		bundle.Roles.Status = StatusRefused
	default:
		bundle.Roles.Status = StatusPartial
	}
}

// roleRequest is the roles.get that reads the role name names, or false
// when name is in none of the forms it reads: roles/<role> for a predefined
// role, projects/<project>/roles/<role> and organizations/<number>/roles/<role>
// for a custom one.
func (c *collection) roleRequest(name string) (request, bool) {
	r := request{method: http.MethodGet, on: name, target: c.IAM + "/v1/" + name, reads: "the permissions of " + name}
	parts := strings.Split(name, "/")
	switch {
	case len(parts) == 2 && parts[0] == "roles" && roleID(parts[1]):
		r.call = callRole
	case len(parts) == 4 && parts[0] == "projects" && segment(parts[1], false) && parts[2] == "roles" && roleID(parts[3]):
		r.call = callProjectRole
	case len(parts) == 4 && parts[0] == "organizations" && IsProjectNumber(parts[1]) && parts[2] == "roles" && roleID(parts[3]):
		r.call = callOrganizationRole
	default:
		return request{}, false
	}
	return r, true
}

// roleID is whether id is a role's ID as Google spells one: letters,
// digits, "_" and ".", at most 128 bytes.
func roleID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// doorRoles is every role a binding of policy, as the bundle keeps one,
// gives a member doorMember takes, each time a binding writes one.
func doorRoles(policy json.RawMessage) []string {
	var roles []string
	_, _ = walkObject(policy, func(name string, value json.RawMessage) (json.RawMessage, bool, error) {
		if name != "bindings" {
			return value, true, nil
		}
		_, _, err := walkList(value, func(binding json.RawMessage) (json.RawMessage, int, error) {
			var named []string
			weighed := false
			_, err := walkObject(binding, func(name string, value json.RawMessage) (json.RawMessage, bool, error) {
				var text string
				switch name {
				case "role":
					if json.Unmarshal(value, &text) == nil {
						named = append(named, text)
					}
				case "members":
					var members []string
					if json.Unmarshal(value, &members) == nil {
						weighed = weighed || slices.ContainsFunc(members, doorMember)
					}
				}
				return value, true, nil
			})
			if weighed {
				roles = append(roles, named...)
			}
			return binding, 0, err
		})
		return value, true, err
	})
	return roles
}

// doorMember is whether member is one the engine makes a part of a door
// and weighs by the permissions of its binding's role, so that the role
// is one to read. That is a workload identity pool's principal under any
// reading (googlePoolPrincipal); anyone, in the three spellings the engine
// compares a member with exactly: allUsers and allAuthenticatedUsers,
// which Google's reference of an allow policy gives as "anyone who is on
// the internet; with or without a Google account" and "anyone who is
// authenticated with a Google account or a service account"
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/Policy, last
// updated 2025-05-21, read 2026-10-10), and principalSet://goog/public:all,
// which Google's page of principal identifiers names "All principals" for
// deny and access policies
// (https://docs.cloud.google.com/iam/docs/principal-identifiers, last
// updated 2026-10-07, read 2026-10-10) and the engine reads as anyone
// wherever it is bound; and a Kubernetes service account in the spelling
// Google's page on Workload Identity Federation for GKE binds one by,
// serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]
// (unsearchedMembers), which the engine reads as a principal of the
// project's pool PROJECT_ID.svc.id.goog. Every serviceAccount: member that
// holds ".svc.id.goog[" is taken, and so is each the engine reads that
// way: a role read beyond them is one more fact in the bundle, while one
// not read leaves the engine reading the member as able to act as the
// account, with a doubt the bundle cannot settle.
func doorMember(member string) bool {
	switch member {
	case "allUsers", "allAuthenticatedUsers", "principalSet://goog/public:all":
		return true
	}
	return googlePoolPrincipal(member) || strings.HasPrefix(member, "serviceAccount:") && strings.Contains(member, ".svc.id.goog[")
}

// note writes a refusal and a limit into the bundle, each when there is
// one.
func (c *collection) note(bundle *Bundle, refused *Refused, limit string) {
	if refused != nil {
		bundle.Refused = append(bundle.Refused, *refused)
	}
	if limit != "" {
		bundle.Limits = append(bundle.Limits, limit)
	}
}

// finish sorts the refusals and the limits, so the bundle reads the same
// whichever call answered first.
func (c *collection) finish(bundle *Bundle) {
	slices.SortFunc(bundle.Refused, func(a, b Refused) int {
		return compareKeys([]string{a.Call, a.On, fmt.Sprintf("%03d", a.Code), a.Status, a.Reason, a.Domain, a.Service, a.Permission, a.Why},
			[]string{b.Call, b.On, fmt.Sprintf("%03d", b.Code), b.Status, b.Reason, b.Domain, b.Service, b.Permission, b.Why})
	})
	slices.Sort(bundle.Limits)
	slices.SortFunc(bundle.People, func(a, b Replaced) int {
		if n := strings.Compare(a.Policy, b.Policy); n != 0 {
			return n
		}
		return a.Removed - b.Removed
	})
	slices.SortStableFunc(bundle.Ancestors.Items, func(a, b Ancestor) int { return strings.Compare(a.Name, b.Name) })
}

// replaced is the count of the members of the policy label names written
// (removed), or nil when there are none.
func replaced(removed int, label string) *Replaced {
	if removed == 0 {
		return nil
	}
	return &Replaced{Policy: label, Removed: removed}
}

// countPeople writes a policy's count of members written (removed) into the
// bundle's people, when there is one.
func countPeople(bundle *Bundle, people *Replaced) {
	if people != nil {
		bundle.People = append(bundle.People, *people)
	}
}

// each runs read(i) for every i below n, at most concurrency at once, and
// returns when all have.
func (c *collection) each(n int, read func(i int)) {
	slots := make(chan struct{}, concurrency)
	var done sync.WaitGroup
	for i := range n {
		slots <- struct{}{}
		done.Add(1)
		go func() {
			defer done.Done()
			defer func() { <-slots }()
			read(i)
		}()
	}
	done.Wait()
}

func (c *collection) explain(call, reads string) {
	if c.Explain == nil {
		return
	}
	c.explainMu.Lock()
	defer c.explainMu.Unlock()
	fmt.Fprintf(c.Explain, "cloudarq-collect: calling %s: %s\n", call, reads)
}

// IsProjectID is whether s is a project ID as Google documents one: "It
// must be 6 to 30 lowercase ASCII letters, digits, or hyphens. It must start
// with a letter. Trailing hyphens are prohibited"
// (https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects).
func IsProjectID(s string) bool {
	if len(s) < 6 || len(s) > 30 || s[0] < 'a' || s[0] > 'z' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// IsProjectNumber is whether s is a number as Google gives a project's, a
// folder's, an organisation's or a service account's unique ID: decimal
// digits, not beginning with 0, at most 21 of them.
func IsProjectNumber(s string) bool {
	if s == "" || len(s) > 21 || s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isAncestorName is whether name is folders/<number> or organizations/<number>.
func isAncestorName(name string) bool {
	for _, kind := range []string{"folders/", "organizations/"} {
		if number, ok := strings.CutPrefix(name, kind); ok {
			return IsProjectNumber(number)
		}
	}
	return false
}

// segment is whether s can stand as one segment of a path the collector
// builds and in its own sentences: not empty, "." or "..", and of ASCII
// letters, digits and "-._~:" alone, with "@" too when at says so. Nothing
// of it can leave the path, hide a byte behind a percent escape, or draw on
// a terminal.
func segment(s string, at bool) bool {
	if s == "" || s == "." || s == ".." || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-._~:", c) >= 0 || at && c == '@') {
			return false
		}
	}
	return true
}

// escapedPath is name, a path of segments the collector has read as such,
// each percent-escaped.
func escapedPath(name string) string {
	parts := strings.Split(name, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// objectMembers is raw's members by name, or false when raw is not a JSON
// object or writes a member twice: which of the two Google meant is not
// stated, and a map would keep one silently.
func objectMembers(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	fields := map[string]json.RawMessage{}
	_, err := walkObject(bytes.TrimSpace(raw), func(name string, value json.RawMessage) (json.RawMessage, bool, error) {
		if _, twice := fields[name]; twice {
			return nil, false, errNotPolicy
		}
		fields[name] = value
		return value, true, nil
	})
	if err != nil || !isKind(bytes.TrimSpace(raw), '{') {
		return nil, false
	}
	return fields, true
}

// stringMember reads fields' member name, a JSON string, into into.
func stringMember(fields map[string]json.RawMessage, name string, into *string) bool {
	value, ok := fields[name]
	return ok && isKind(value, '"') && json.Unmarshal(value, into) == nil
}

// optionalString is stringMember, but true with into left empty when the
// member is absent or null, as Google's JSON leaves out an empty string.
func optionalString(fields map[string]json.RawMessage, name string, into *string) bool {
	if value, ok := fields[name]; !ok || isKind(value, 'n') {
		return true
	}
	return stringMember(fields, name, into)
}

// optionalBool reads fields' member name, a JSON boolean, into into, and is
// true with into false when it is absent or null, as Google's JSON leaves
// out a false.
func optionalBool(fields map[string]json.RawMessage, name string, into *bool) bool {
	value, ok := fields[name]
	if !ok || isKind(value, 'n') {
		return true
	}
	return (isKind(value, 't') || isKind(value, 'f')) && json.Unmarshal(value, into) == nil
}

// isStrings is whether raw is a JSON list of strings, none of them null.
func isStrings(raw json.RawMessage) bool {
	var list []*string
	return isKind(raw, '[') && json.Unmarshal(raw, &list) == nil && !slices.Contains(list, nil)
}

// once is items with only the first of those whose keys are one, and the
// key of each item kept that others shared, in the items' order.
func once[T any](items []T, key func(T) string) (kept []T, repeated []string) {
	kept = make([]T, 0, len(items))
	seen := map[string]bool{}
	named := map[string]bool{}
	for _, item := range items {
		k := key(item)
		if !seen[k] {
			seen[k] = true
			kept = append(kept, item)
			continue
		}
		if !named[k] {
			named[k] = true
			repeated = append(repeated, k)
		}
	}
	return kept, repeated
}

// compareKeys orders two rows by their keys in turn.
func compareKeys(a, b []string) int {
	for i := range a {
		if c := strings.Compare(a[i], b[i]); c != 0 {
			return c
		}
	}
	return 0
}

// counted is n and its noun, singular or plural.
func counted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// isAre is the verb for n things.
func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

// itThey is the pronoun for n things.
func itThey(n int) string {
	if n == 1 {
		return "it"
	}
	return "they"
}

// notKept ends a limit line on the n items it says were not kept.
func notKept(n int) string {
	if n == 1 {
		return "so it is not kept"
	}
	return "so they are not kept"
}
