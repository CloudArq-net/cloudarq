package report

// This file stands alone, the same bytes below the package clause wherever
// it is kept, as the strips of AWS's and Microsoft's refusals do: it
// imports nothing, reads no other file of its package, and reads bytes
// alone, with no regular expression and no Unicode table, so that every
// build of it, native or WebAssembly, on any toolchain, gives the same
// member for the same member. It is held to testdata/callers/gcp-cases.json,
// case for case, and the classes below are the ones
// testdata/callers/gcp-rationale.md sets out. Its names begin with google
// because a package that holds it may hold the other providers' strips.

// withoutGooglePeople is one member of an allow policy's binding as a
// bundle writes it: the member itself when it can name no person or is one
// the engine reads, and otherwise the member with its value written
// googleRemoved, in its place, so that the member's position in its
// binding stays true. The classes, in the order they are tried:
//
//   - A. A member googlePoolPrincipal reads as a workload identity pool's
//     principal under any reading, miscased and percent-escaped fixed text
//     included: kept byte for byte. It is the engine's input, and a value
//     taken out of it would be read as the string googleRemoved, which
//     admits fewer than the member does.
//   - B. allUsers, allAuthenticatedUsers, principalSet://goog/public:all,
//     and the ServiceAccount and ServiceAgent sets of a project, a folder or
//     an organisation as Resource Manager's principal set names them: kept.
//     They name no one.
//   - C. serviceAccount:, deleted:serviceAccount: and domain: members,
//     and a trust domain's principal in the one spelling
//     googleTrustDomainPrincipal reads: kept. A service account and a
//     trust domain's principal are workloads and a domain an organisation,
//     and one outside the project is what the answer is for.
//   - E. The kinds of member that name people: Google accounts and groups,
//     deleted or not, the principals of a workforce identity pool, which
//     are an organisation's people, and the people and groups the deny
//     policies' identifiers name, deleted or not. The kind, everything up
//     to the value, is kept, and the whole value, domain included, is
//     written googleRemoved, as user:(removed).
//   - F. Anything else: googleRemoved, whole. A member no class names may
//     name anyone, and removing too much is the safer error.
//
// No member is ever written as one of class A that was not: what the
// classes write in place of a value holds no "://" before a host and
// segments the parser reads as a pool's, and a member already written so
// is written the same again.
func withoutGooglePeople(member string) string {
	if googlePoolPrincipal(member) || googleNamesNoOne(member) {
		return member
	}
	for _, kind := range googlePersonKinds {
		if googleHasPrefix(member, kind) {
			return kind + googleRemoved
		}
	}
	return googleRemoved
}

// googleRemoved stands where a person was, the token the AWS and Azure
// strips write too.
const googleRemoved = "(removed)"

// googlePersonKinds are class E's kinds, each written up to the value it
// names, as Google's principal identifiers spell them: Google accounts and
// groups, deleted or not; a workforce identity pool's single identity and
// its sets; and the deny policies' Google account and group, deleted or
// not. A workforce pool is always at locations/global.
var googlePersonKinds = [...]string{
	"user:",
	"deleted:user:",
	"group:",
	"deleted:group:",
	"principal://iam.googleapis.com/locations/global/workforcePools/",
	"principalSet://iam.googleapis.com/locations/global/workforcePools/",
	"deleted:principal://",
	"deleted:principalSet://",
	"principal://goog/subject/",
	"principalSet://goog/group/",
}

// googleNamesNoOne is whether member is of class B or C: a set that names
// no one, a service account, a domain or a trust domain's principal.
func googleNamesNoOne(member string) bool {
	switch member {
	case "allUsers", "allAuthenticatedUsers", "principalSet://goog/public:all":
		return true
	}
	for _, kind := range [...]string{"serviceAccount:", "deleted:serviceAccount:", "domain:"} {
		if googleHasPrefix(member, kind) {
			return true
		}
	}
	return googleResourceManagerSet(member) || googleTrustDomainPrincipal(member)
}

// googleTrustDomainPrincipal is whether member is a trust domain's
// principal, a workload, as Google's principal identifiers write one:
//
//	principal://TRUST_DOMAIN/resources/SERVICE/RESOURCE_PATH
//
// Google's one example puts it in a trust domain
// <label>.global.org-<organisation number>.system.id.goog, and the member
// is kept only in the narrowest spelling that bears out: the scheme
// exactly; a trust domain of labels of lowercase letters, digits and "-",
// none empty, ending .system.id.goog; a service of lowercase letters and
// digits; and a resource path of segments of letters, digits, ".", "_"
// and "-", none empty. No address, escape or ":" can then be kept inside
// one, and every other spelling is class F.
func googleTrustDomainPrincipal(member string) bool {
	const scheme, suffix = "principal://", ".system.id.goog"
	if !googleHasPrefix(member, scheme) {
		return false
	}
	domain, rest, _ := googleCut(member[len(scheme):], "/")
	if len(domain) <= len(suffix) || domain[len(domain)-len(suffix):] != suffix || !googleSegments(domain, ".", false, "-") {
		return false
	}
	parts := googleSplit(rest, 3)
	return len(parts) == 3 && parts[0] == "resources" && googleSpelt(parts[1], false, "") && googleSegments(parts[2], "/", true, "._-")
}

// googleSegments is whether text, cut at each sep, is segments none of
// which is empty, each googleSpelt with upper and punctuation.
func googleSegments(text, sep string, upper bool, punctuation string) bool {
	for {
		segment, after, found := googleCut(text, sep)
		if !googleSpelt(segment, upper, punctuation) {
			return false
		}
		if !found {
			return true
		}
		text = after
	}
}

// googleSpelt is whether text is not empty and holds only lowercase ASCII
// letters, digits, uppercase ones when upper is, and the bytes of
// punctuation.
func googleSpelt(text string, upper bool, punctuation string) bool {
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9':
		case upper && 'A' <= c && c <= 'Z':
		case googleContains(punctuation, c):
		default:
			return false
		}
	}
	return true
}

// googleResourceManagerSet is whether member is the ServiceAccount or the
// ServiceAgent set of one project, folder or organisation, as Resource
// Manager's principal set names them:
//
//	principalSet://cloudresourcemanager.googleapis.com/<projects|folders|organizations>/<number>/type/<ServiceAccount|ServiceAgent>
func googleResourceManagerSet(member string) bool {
	const scheme = "principalSet://cloudresourcemanager.googleapis.com/"
	if !googleHasPrefix(member, scheme) {
		return false
	}
	parts := googleSplit(member[len(scheme):], 4)
	if len(parts) != 4 || parts[2] != "type" || (parts[3] != "ServiceAccount" && parts[3] != "ServiceAgent") {
		return false
	}
	if parts[0] != "projects" && parts[0] != "folders" && parts[0] != "organizations" {
		return false
	}
	if parts[1] == "" {
		return false
	}
	for i := 0; i < len(parts[1]); i++ {
		if parts[1][i] < '0' || parts[1][i] > '9' {
			return false
		}
	}
	return true
}

// googlePoolPrincipal is whether member is a workload identity pool's
// principal under any reading. It is the test parseMember in
// internal/parse/gcp/binding.go applies before it takes a member apart into
// a pool, made the same way: the scheme is principal or principalSet,
// exactly or in another ASCII case, and never by a percent escape; after
// "://" come the host and at least six segments, of which the host and the
// segments projects, locations and workloadIdentityPools are Google's text
// exactly, in another ASCII case, or holding a "%", and the project, the
// location and the pool are not empty. A member parseMember gives a pool
// is one this keeps whole, and the case table holds the two to the same
// members.
func googlePoolPrincipal(member string) bool {
	scheme, rest, ok := googleCut(member, "://")
	if !ok {
		return false
	}
	if !googleFold(scheme, "principal") && !googleFold(scheme, "principalSet") {
		return false
	}
	host, path, _ := googleCut(rest, "/")
	parts := googleSplit(path, 7)
	if len(parts) < 6 {
		return false
	}
	fixed := [...]struct{ got, want string }{{host, "iam.googleapis.com"}, {parts[0], "projects"}, {parts[2], "locations"}, {parts[4], "workloadIdentityPools"}}
	for _, piece := range fixed {
		if !googleFold(piece.got, piece.want) && !googleContains(piece.got, '%') {
			return false
		}
	}
	return parts[1] != "" && parts[3] != "" && parts[5] != ""
}

// googleCut is text before and after the first sep, and whether sep was
// there; when it was not, before is text and after is empty.
func googleCut(text, sep string) (before, after string, found bool) {
	for i := 0; i+len(sep) <= len(text); i++ {
		if text[i:i+len(sep)] == sep {
			return text[:i], text[i+len(sep):], true
		}
	}
	return text, "", false
}

// googleSplit is text cut at each "/" into at most n parts, the last
// holding the rest: the empty text is one empty part.
func googleSplit(text string, n int) []string {
	var parts []string
	for len(parts) < n-1 {
		before, after, found := googleCut(text, "/")
		if !found {
			break
		}
		parts = append(parts, before)
		text = after
	}
	return append(parts, text)
}

// googleHasPrefix is whether text begins with prefix, byte for byte.
func googleHasPrefix(text, prefix string) bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

// googleContains is whether text holds the byte c.
func googleContains(text string, c byte) bool {
	for i := 0; i < len(text); i++ {
		if text[i] == c {
			return true
		}
	}
	return false
}

// googleFold is whether a and b are the same bytes but for the case of
// ASCII letters. It folds by hand: a letter beyond ASCII that a Unicode
// table would fold makes another text on every build.
func googleFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
