//go:build !tinygo

package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
)

// A Google door's digest, door_sha256 in the findings: the sha256, in hex,
// of a canonical form of the project's facts the door's answer rests on,
// so that two reads of a project that has not changed give each door the
// digest it had, whenever they were read and however the bundle writes
// what it holds, while bundle_sha256, the digest of the file as given,
// moves with every byte. It is read from the bundle alone: the owners
// declared, the engine, collected_at, collector, refused, limits, people,
// and how many doors a removal touches, which rests on the bundle's other
// doors, are not in it. people counts the members written (removed),
// which are in it, one by one, as the policies write them. Only the hex
// is printed; what goes into it may name people, as the bundle does.
//
// The digest is of the project's facts the door's answer rests on, not of
// the read. Refusals and limits are left out, so two bundles that differ
// only in what the collector was refused or capped give the same digest
// though the answers differ: a refusal or a limit beside a status of read
// turns the answer "not known" (readFully, roleOf, poolsUnread,
// aboveProjectUnread, providersWhole), and the digest stays. So an equal
// digest is never an equal answer: two reads with one digest may hold two
// answers, and nothing may reuse an answer by its digest alone. Where a
// read that failed shows in a status, the project's, the ancestors', a
// policy's, or that of the list of pools, of roles or of Cloud Asset's
// search, the digest moves, since what was not read is not there to
// digest: a status that changes moves it, and whoever compares two
// digests compares the statuses beside them first. One that stays
// tells that the project's facts did not change, and the answer is read
// again all the same.
//
// The canonical form is written as the findings write JSON, with no
// whitespace, each object's members in the order named here, and each
// list sorted by the bytes of its items, duplicates kept, so that a member
// written twice in a binding, or a second person written (removed), is a
// fact:
//
//   - door: for a service account, "service-account" and its name, email,
//     uniqueId and disabled, not its displayName, since renaming an
//     account changes nobody's way in; for a resource, "resource" and its
//     kind and name;
//   - project: its status, ID, number and parent;
//   - ancestors: the list's status, and each folder's or the
//     organisation's name and parent;
//   - lists: the statuses of the lists of pools, of roles and of Cloud
//     Asset's search;
//   - policies: each allow policy the door's answer rests on, its own, its
//     project's and those above it, as getIamPolicy read it and as each of
//     Cloud Asset's results writes it, as {"name": the resource it is set
//     on, "sha256": the sha256 of its own canonical form}.
//
// A policy's canonical form is the policy as the bundle holds it, its
// status and its policy, or the whole result of Cloud Asset's search,
// written canonically (canonicalIn), and whether the parser read it,
// "parsed"; then each pool a member of it names, as the answer looks it up
// (poolsOf), a principal a Kubernetes ServiceAccount links counted as its
// GKE pool's (gkeLinked), as {"name": the pool's name, "sha256": the
// sha256 of the pool as the bundle writes it, its state, its providers and
// every member of each, written canonically}; and each role a binding of
// it names that the bundle lists, as {"name": the role's name, "sha256":
// the sha256 of {"name", "includedPermissions", its permissions sorted}}.
// The four are written {"policy", "parsed", "pools", "roles"}. Each
// policy, pool and role is so written once for a bundle, however many
// doors rest on it. A resource's door rests on the roles too, though every
// role opens it (resourceRole), since its answer reads them: a removal's
// words say what the role's permissions leave behind (leftBehindWords
// reads roleOf(role).leaves). How many doors the removal touches
// (countTouching) is not in it: that rests on how many service accounts
// the bundle lists and how many doors rest on each container, and one
// new service account must not move every door's digest.
//
// Written canonically, a value of the bundle is: an object, its members
// sorted by name and then by value; a list, its items sorted; a string,
// its text as decoded, quoted as the findings quote; a number, by its
// value (canonicalNumber), so that 1, 1.0 and 1e0 are one, and a number
// whose exponent is past 2^53 either way as written; true, false and null
// as written. In a policy the parser read, null is the same as absent, as
// the parser reads it; its version, etag and audit configuration, and a
// member the parser does not know, which no answer reads, are left out, so
// that such a member leaves the findings as they were; and so is a
// binding with no member, which binds nobody, and the bindings where none
// is left. A policy the parser did not read is written as it is, every
// member kept. Every list a policy, a pool or a provider holds is one
// whose order Google gives no meaning: bindings, members, providers,
// audiences, permissions. A name Google accepts in two spellings,
// attribute_condition beside attributeCondition, is as written.

// Digest is the service account's digest, door_sha256: an equal digest is
// never an equal answer, and nothing may reuse an answer by its digest
// alone.
func (d GCPDoor) Digest() string {
	name, email, id, disabled := d.Name, d.Email, d.UniqueID, d.Disabled
	return d.project.digestOf(func(e *encoder) {
		e.str("door", doorServiceAccount)
		e.str("name", name)
		e.str("email", email)
		e.str("uniqueId", id)
		e.boolean("disabled", disabled)
	}, slices.Concat([]policySet{d.set()}, d.project.containerSets()))
}

// Digest is the resource's digest, door_sha256: an equal digest is never
// an equal answer, and nothing may reuse an answer by its digest alone.
func (d GCPResource) Digest() string {
	kind, name := d.Kind, d.Name
	return d.project.digestOf(func(e *encoder) {
		e.str("door", doorResource)
		e.str("kind", kind)
		e.str("name", name)
	}, d.sets())
}

// digestOf is the digest of a door, which door writes, resting on sets.
func (p *gcpProject) digestOf(door func(e *encoder), sets []policySet) string {
	e := &encoder{}
	saved := e.begin()
	e.key("door")
	inner := e.begin()
	door(e)
	e.end(inner)
	e.key("project")
	inner = e.begin()
	e.str("status", p.project.Status)
	e.str("id", p.project.ID)
	e.str("number", p.project.Number)
	e.str("parent", p.project.Parent)
	e.end(inner)
	e.key("ancestors")
	inner = e.begin()
	e.str("status", p.ancestry)
	items := make([][]byte, len(p.above))
	for i, a := range p.above {
		item := &encoder{}
		saved := item.begin()
		item.str("name", a.resource)
		item.str("parent", p.parents[i])
		item.end(saved)
		items[i] = item.b
	}
	e.key("items")
	e.sorted(items)
	e.end(inner)
	e.key("lists")
	inner = e.begin()
	e.str("pools", p.poolList)
	e.str("roles", p.roleList)
	e.str("assets", p.assetList)
	e.end(inner)
	var policies [][]byte
	for _, set := range sets {
		read := set.searched
		if set.direct != nil {
			read = slices.Concat([]*policyRead{set.direct}, read)
		}
		for _, policy := range read {
			policies = append(policies, digestNamed(policy.resource, p.policyDigest(policy)))
		}
	}
	e.key("policies")
	e.sorted(policies)
	e.end(saved)
	return digestHex(e.b)
}

// policyDigest is the sha256 of a policy's canonical form, taken once.
func (p *gcpProject) policyDigest(policy *policyRead) string {
	if digest, ok := p.digests[policy.node]; ok {
		return digest
	}
	e := &encoder{}
	saved := e.begin()
	parsed := policy.unread == nil
	mode := asBundleValue
	if parsed {
		mode = asHolder
	}
	e.key("policy")
	e.b = canonicalIn(e.b, policy.node, p.raw, mode)
	e.boolean("parsed", parsed)
	var pools, roles [][]byte
	seenPools, seenRoles := map[*poolRead]bool{}, map[string]bool{}
	for _, m := range policy.members {
		if linked := gkeLinked(m.Member); linked.Pool != "" {
			for _, pool := range p.poolsOf(linked.Pool) {
				if !seenPools[pool] {
					seenPools[pool] = true
					pools = append(pools, digestNamed(pool.name, p.nodeDigest(pool.node)))
				}
			}
		}
		if permissions, listed := p.roles[m.Role]; listed && !seenRoles[m.Role] {
			seenRoles[m.Role] = true
			roles = append(roles, digestNamed(m.Role, p.roleDigest(m.Role, permissions)))
		}
	}
	e.key("pools")
	e.sorted(pools)
	e.key("roles")
	e.sorted(roles)
	e.end(saved)
	digest := digestHex(e.b)
	if policy.node != nil {
		p.cache()[policy.node] = digest
	}
	return digest
}

// nodeDigest is the sha256 of a value of the bundle written canonically,
// taken once.
func (p *gcpProject) nodeDigest(n *node) string {
	if digest, ok := p.digests[n]; ok {
		return digest
	}
	digest := digestHex(canonicalOf(nil, n, p.raw))
	p.cache()[n] = digest
	return digest
}

// roleDigest is the sha256 of a role's name and its permissions, sorted,
// taken once.
func (p *gcpProject) roleDigest(name string, permissions []string) string {
	if digest, ok := p.roleDigests[name]; ok {
		return digest
	}
	e := &encoder{}
	saved := e.begin()
	e.str("name", name)
	e.key("includedPermissions")
	items := make([][]byte, len(permissions))
	for i, permission := range permissions {
		item := &encoder{}
		item.quote(permission)
		items[i] = item.b
	}
	e.sorted(items)
	e.end(saved)
	if p.roleDigests == nil {
		p.roleDigests = map[string]string{}
	}
	p.roleDigests[name] = digestHex(e.b)
	return p.roleDigests[name]
}

// cache is the digests of the policies and pools taken so far, by the
// value of the bundle each is.
func (p *gcpProject) cache() map[*node]string {
	if p.digests == nil {
		p.digests = map[*node]string{}
	}
	return p.digests
}

// digestNamed is {"name":name,"sha256":digest} as the findings write it.
func digestNamed(name, digest string) []byte {
	e := &encoder{}
	saved := e.begin()
	e.str("name", name)
	e.str("sha256", digest)
	e.end(saved)
	return e.b
}

// sorted writes items as a list, in the order of their bytes.
func (e *encoder) sorted(items [][]byte) {
	slices.SortFunc(items, bytes.Compare)
	e.b = append(e.b, '[')
	for i, item := range items {
		e.comma(i)
		e.b = append(e.b, item...)
	}
	e.b = append(e.b, ']')
}

// canonicalMode is how a value of the bundle is written canonically: as
// written; as the object that holds, under "policy", a policy the parser
// read, {status, policy} or a result of Cloud Asset's search; as that
// policy; or as a value inside it.
type canonicalMode int

const (
	asBundleValue canonicalMode = iota
	asHolder
	asPolicy
	inPolicy
)

// readPolicyMember is the one member of a policy the parser reads, its
// bindings (gcp.ParseMembers): Google's version, etag and audit
// configuration, under both spellings, and a member it does not know, are
// never read.
const readPolicyMember = "bindings"

// notPolicyMarks are the members that make the parser read an object as a
// result of Cloud Asset's search, or a page of them, rather than as a
// policy, under both spellings.
var notPolicyMarks = []string{"resource", "assetType", "asset_type", "project", "folders", "organization", "policy", "explanation", "results", "nextPageToken", "next_page_token"}

// canonicalOf appends n, a value of the bundle raw, written canonically to
// b, as written (canonicalIn).
func canonicalOf(b []byte, n *node, raw []byte) []byte {
	return canonicalIn(b, n, raw, asBundleValue)
}

// canonicalIn appends n, a value of the bundle raw, written canonically
// to b: an object's members sorted by name and then by value, a list's
// items sorted, a string's text as decoded and quoted as the findings
// quote, a number by its value (canonicalNumber), true, false and null as
// written; null for no value at all. In a policy the parser read, a member
// written null is left out, as is a member it never reads, any but
// readPolicyMember, a binding with no member, and the bindings where none
// is left.
func canonicalIn(b []byte, n *node, raw []byte, mode canonicalMode) []byte {
	e := &encoder{b: b}
	switch {
	case n == nil:
		e.null()
	case n.kind == kindString:
		e.quote(n.text)
	case n.kind == kindArray:
		items := make([][]byte, 0, len(n.items))
		for _, item := range n.items {
			if mode == asPolicy && !bindsAnyone(item) {
				continue
			}
			items = append(items, canonicalIn(nil, item, raw, innerMode(mode)))
		}
		e.sorted(items)
	case n.kind == kindObject:
		type written struct {
			name  string
			value []byte
		}
		members := make([]written, 0, len(n.members))
		for _, m := range n.members {
			inner := innerMode(mode)
			switch {
			case mode == asHolder && m.name == "policy" && policyShaped(m.value):
				inner = asPolicy
			case mode == asHolder:
				inner = asBundleValue
			case mode == asPolicy && (isNull(m.value, raw) || m.name != readPolicyMember):
				continue
			case mode == asPolicy && m.name == "bindings":
				if m.value.kind == kindArray && !slices.ContainsFunc(m.value.items, bindsAnyone) {
					continue
				}
				inner = asPolicy
			case mode == inPolicy && isNull(m.value, raw):
				continue
			}
			members = append(members, written{m.name, canonicalIn(nil, m.value, raw, inner)})
		}
		slices.SortFunc(members, func(x, y written) int {
			if c := strings.Compare(x.name, y.name); c != 0 {
				return c
			}
			return bytes.Compare(x.value, y.value)
		})
		e.b = append(e.b, '{')
		for i, m := range members {
			e.comma(i)
			e.quote(m.name)
			e.b = append(e.b, ':')
			e.b = append(e.b, m.value...)
		}
		e.b = append(e.b, '}')
	default:
		e.b = append(e.b, canonicalNumber(string(bytes.TrimSpace(raw[n.start:n.end])))...)
	}
	return e.b
}

// innerMode is the mode of the values inside one written in mode: a value
// of the bundle holds values of the bundle, and a policy, or a value in
// it, values inside a policy. A policy's bindings, alone, are read as
// the policy is, so that a binding with no member is left out of them.
func innerMode(mode canonicalMode) canonicalMode {
	if mode == asBundleValue {
		return asBundleValue
	}
	return inPolicy
}

// policyShaped is whether the parser reads n as a policy: an object that
// names no member of a result of Cloud Asset's search or of a page of
// them.
func policyShaped(n *node) bool {
	return n.kind == kindObject && !slices.ContainsFunc(n.members, func(m member) bool { return slices.Contains(notPolicyMarks, m.name) })
}

// bindsAnyone is whether a binding of a policy the parser read writes a
// member: one whose members are absent, null or none binds nobody, and the
// parser reads nothing of it.
func bindsAnyone(binding *node) bool {
	if binding.kind != kindObject {
		return true
	}
	for _, m := range binding.members {
		if m.name == "members" {
			return m.value.kind != kindArray || len(m.value.items) > 0
		}
	}
	return false
}

// canonicalNumber is a JSON number by its value: its digits without the
// zeros that lead or trail them, d, and the power of ten they are scaled
// by, x, written as a decimal, 1000, 1.5 or 0.001, where that takes no
// more than 40 zeros, and as <d>e<x> otherwise, so that 1, 1.0, 1e0 and
// 10e-1 are each 1, and -0 is 0. Any other scalar, true, false or null, is
// as written, and so is a number whose exponent is past 2^53 either way,
// which is left as the bundle writes it rather than refused.
func canonicalNumber(text string) string {
	unsigned, negative := strings.CutPrefix(text, "-")
	if unsigned == "" || unsigned[0] < '0' || unsigned[0] > '9' {
		return text
	}
	// The text is a number encoding/json has already read, so it is ASCII
	// by construction, -?digits(.digits)?([eE][+-]?digits)?, and its one
	// letter is the exponent marker. That is folded by hand, e or E, not
	// by the toolchain's Unicode tables.
	mantissa, exponent, scaled := unsigned, "", false
	if i := strings.IndexAny(unsigned, "eE"); i >= 0 {
		mantissa, exponent, scaled = unsigned[:i], unsigned[i+1:], true
	}
	x := int64(0)
	if scaled {
		n, err := strconv.ParseInt(exponent, 10, 64)
		if err != nil || n > 1<<53 || n < -(1<<53) {
			return text
		}
		x = n
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	d := strings.TrimLeft(whole+fraction, "0")
	x -= int64(len(fraction))
	if d == "" {
		return "0"
	}
	trimmed := strings.TrimRight(d, "0")
	x += int64(len(d) - len(trimmed))
	d = trimmed
	sign := ""
	if negative {
		sign = "-"
	}
	const most = 40
	point := int64(len(d)) + x
	switch {
	case x >= 0 && x <= most:
		return sign + d + strings.Repeat("0", int(x))
	case x < 0 && point > 0:
		return sign + d[:point] + "." + d[point:]
	case x < 0 && -point <= most:
		return sign + "0." + strings.Repeat("0", int(-point)) + d
	}
	return sign + d + "e" + strconv.FormatInt(x, 10)
}

// digestHex is the sha256 of b, in hex.
func digestHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
