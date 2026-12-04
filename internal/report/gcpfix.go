//go:build !tinygo

package report

import (
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/gcp"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// How to shut a population out of a Google Cloud door, a service account
// or a resource, proven or not at all, as azurefix.go says it for an Entra
// door. A member of a binding is one part, and the one change the engine
// proves is removing it from its binding. For a population pinned to named
// owners, the engine answers the door again without the member: every
// other member bound again from its bytes, its binding's and its
// provider's, which must state the grant it states in the bundle, and
// placed again with the same owners. It offers the removal only for a door
// read whole, every policy that can grant on it and every provider of each
// pool a member names read whole, never for one that is not, nor for a
// member Cloud Asset's search alone shows, of which the policy read whole
// says nothing; and only when the member lets in no population but this
// one's owners, no member left lets any of them in by name, and every
// grant left lands where it does now. The fix then has the status proven
// and no Edit: the change is made in Google Cloud, to the binding, and not
// to bytes the reader holds. Its sentence names the member, its binding's
// role and the allow policy the change is made in, and, for a container's
// policy, which applies to everything in it, how many doors of the bundle
// the same change touches, and last what the change leaves working: on a
// service account's door, every token issued before it (issuedBeforeWords);
// on a resource's, a token minted with the role, a federated token being
// refused once the change has propagated (resourceChangeWords); ShutsOut
// what goes, and After the headline of the door read again (afterRemoval).
//
// No other change is proven. Disabling or soft-deleting a provider is
// never one: Google says of a disabled provider that "existing tokens
// still grant access" (noRevocationWords). Tightening a provider's
// attributeCondition, or binding a narrower member, is named in words.

// maxMemberProofPlacements bounds the grants the engine places again for
// one door's fixes. A proof places every grant but the member's again, so
// a door costs about the square of its grants. No limit Google sets on an
// allow policy's members or a pool's providers was checked for it, so it
// bounds the engine's work and not a door Google allows: past it, a fix
// says so.
const maxMemberProofPlacements = 4096

// bindingFixes sets the fix of every population of a door's grants, with
// the owners declared. Every grant is bound again from its bytes once, for
// every proof.
func (a *Answer) bindingFixes(placed []placed, r *bindingsRead, declared ring.Declarations) {
	again, differs := r.eachAgain()
	for k := range a.Grants {
		dg := r.grants[k]
		st := a.Document.Statements[dg.part]
		ref := partRef(r.of, dg.part, st, false)
		for j := range a.Grants[k].Populations {
			pop := placed[k].placement.Populations[j]
			var fix *Fix
			switch {
			case dg.kind == anyoneGrant:
				fix = unproven(checkPrincipal, slices.Concat(spans(Span{Text: "this way in is through "}), ref, spans(Span{Text: " which names anyone; removing it from its binding would take this way in away, and the engine does not prove that change yet."})))
			case dg.kind == unboundGrant:
				fix = unproven(checkPrincipal, slices.Concat(spans(Span{Text: "this way in is through "}), ref, spans(Span{Text: " whose pool's providers were not read, so who it lets in, and what would shut them out, is not known."})))
			case pop.Place == ring.Platform:
				fix = bindingPlatformFix(placed[k], pop, ref)
			case pop.Place == ring.Outsider, pop.Place == ring.Yours:
				fix = r.prove(k, pop, st, placed, declared, again, differs)
			default:
				fix = unproven(checkPrincipal, slices.Concat(spans(Span{Text: "this way in is through "}), ref, spans(Span{Text: " whose provider lets in people the engine cannot name, so no member or attributeCondition it names would shut them out."})))
			}
			a.Grants[k].Populations[j].Way.Fix = fix
		}
	}
}

// bindingPlatformFix is the fix of a population on a platform, as
// gcpPlatformFix is for a pool's providers: a member that selects one
// owner's identities, or an attributeCondition on the provider naming an
// owner by the claims the census records as naming one, in words; or why
// none the engine can name would pin it.
func bindingPlatformFix(g placed, pop ring.Population, ref []Span) *Fix {
	if pop.Basis != ring.Unpinned && pop.Basis != ring.UnreadConstraint {
		return unproven(checkCondition, spans(Span{Text: unconfined(pop.Basis, pop.Bounded, g.issuer) + ", so no member or attributeCondition the engine can name would pin it."}))
	}
	lead := slices.Concat(spans(Span{Text: "A member that selects one owner's identities, in place of "}), ref, spans(Span{Text: " or an attributeCondition on its provider naming an owner of yours"}))
	claims := ownerAttributes(g)
	if len(claims) == 0 {
		return inWords(slices.Concat(lead, spans(Span{Text: ", on a claim of these credentials that names one, would let in only that owner's credentials through it; the engine does not prove either change yet."})))
	}
	s := spans(Span{Text: " by "})
	for k, c := range claims {
		switch {
		case k > 0 && k == len(claims)-1:
			s = append(s, Span{Text: " or "})
		case k > 0:
			s = append(s, Span{Text: ", "})
		}
		s = append(s, Span{Text: c, Mark: "code"})
	}
	return inWords(slices.Concat(lead, s, spans(Span{Text: ", would let in only that owner's credentials through it; the engine does not prove either change yet."})))
}

// eachAgain binds every grant met with a provider again from its bytes:
// the member read again from its binding's bytes alone, as a policy of
// that one binding, and met with the provider read again from its own
// bytes, with the same doubt on its role. A binding and a provider are read
// again once, however many grants are of them. It returns the grant each
// states then; differs is the number of the first whose grant is not the
// one it states in the bundle, 0 when every one is. A grant of a member
// that names anyone, or whose pool's providers were not read, rests on the
// member's text alone and is itself.
func (r *bindingsRead) eachAgain() (again []trust.Grant, differs int) {
	members, providers := map[*node][]gcp.Member{}, map[*providerRead]*gcp.Provider{}
	for k, g := range r.grants {
		if g.kind != providerGrant {
			again = append(again, g.grant)
			continue
		}
		part := r.parts[g.part]
		of, ok := members[part.member.binding]
		if !ok {
			of = r.membersAgain(part.member.binding)
			members[part.member.binding] = of
		}
		by, ok := providers[g.provider]
		if !ok {
			by = r.providerAgain(g.provider)
			providers[g.provider] = by
		}
		bound, ok := r.boundAgain(part, by, of)
		if !ok || !sameGrant(bound, g.grant) {
			if differs == 0 {
				differs = k + 1
			}
			again = append(again, g.grant)
			continue
		}
		again = append(again, bound)
	}
	return again, differs
}

// membersAgain are a binding's members, read again from its bytes alone, as
// a policy of that one binding; none where they do not read.
func (r *bindingsRead) membersAgain(binding *node) []gcp.Member {
	members, err := gcp.ParseMembers(slices.Concat([]byte(`{"bindings": [`), r.project.raw[binding.start:binding.end], []byte(`]}`)))
	if err != nil {
		return nil
	}
	return members
}

// providerAgain is a provider read again from its bytes, nil where it does
// not read.
func (r *bindingsRead) providerAgain(provider *providerRead) *gcp.Provider {
	p, err := readProvider(r.project.raw[provider.lay.start:provider.lay.end], r.project.project)
	if err != nil {
		return nil
	}
	return &p
}

// boundAgain is part's member among its binding's members read again, met
// with the provider read again, and whether both read and the member is the
// one the bundle writes there.
func (r *bindingsRead) boundAgain(part doorPart, provider *gcp.Provider, members []gcp.Member) (trust.Grant, bool) {
	if provider == nil || part.member.index >= len(members) || members[part.member.index].Text != part.member.Text {
		return trust.Grant{}, false
	}
	g, ok := provider.Bind(gkeLinked(members[part.member.index]), r.target)
	if !ok {
		return trust.Grant{}, false
	}
	return r.withRole(part, unsourced(g), true), true
}

// prove is the fix of grant k's population pop, pinned to named owners:
// the removal of grant k's member from its binding, offered only when every
// check holds. again is every grant bound again from its bytes, and
// differs the first that bound otherwise.
func (r *bindingsRead) prove(k int, pop ring.Population, st Statement, placed []placed, declared ring.Declarations, again []trust.Grant, differs int) *Fix {
	targets := pop.Owners
	part := r.parts[r.grants[k].part]
	noun := r.of.noun()
	var gone []int
	for m, g := range r.grants {
		if g.part == r.grants[k].part {
			gone = append(gone, m+1)
		}
	}
	switch {
	// A policy or a provider not read whole may hold another member that
	// lets the same owners in, or place a grant otherwise once this member
	// goes, and the proof places only the grants read.
	case r.listed.incomplete():
		return unproven(checkGrants, spans(Span{Text: "not everything this " + noun + "'s answer rests on was read whole, so what removing this member leaves is not known."}))
	// The policy read whole does not hold this member: the two reads of one
	// policy disagree, and which of them holds is not known.
	case part.policy.searched:
		return unproven(checkGrants, spans(Span{Text: "this member is in Cloud Asset's search result for this policy and not in the policy getIamPolicy read whole, so what removing it leaves is not known."}))
	case differs != 0:
		return unproven(checkGrants, spans(Span{Text: "grant " + strconv.Itoa(differs) + ", bound again from its member's and its provider's bytes, states another grant than it does in this bundle, so what removing this member leaves is not known."}))
	case (k+1)*len(r.grants) > maxMemberProofPlacements:
		return unproven(checkBound, spans(Span{Text: "proving it would take the engine past the " + strconv.Itoa(maxMemberProofPlacements) + " grants it places again for one answer's fixes."}))
	case len(targets) == 0 || slices.ContainsFunc(gone, func(n int) bool {
		return slices.ContainsFunc(placed[n-1].placement.Populations, func(other ring.Population) bool { return !pinnedTo(other, targets) })
	}):
		return unproven(checkPrincipal, append(partRef(r.of, r.grants[k].part, st, false), Span{Text: " also lets in a term placed with other owners, or with none, so removing it would shut that out too."}))
	}
	var left []trust.Grant
	var numbers []int
	for m, g := range again {
		if !slices.Contains(gone, m+1) {
			left, numbers = append(left, g), append(numbers, m+1)
		}
	}
	placedAgain := placeParts(left, numbers, declared.Owners, nil)
	r.unsettle(placedAgain, numbers)
	var still []ring.Owner
	for _, t := range targets {
		if len(lettingIn(placedAgain, nil, []ring.Owner{t})) > 0 {
			still = append(still, t)
		}
	}
	if len(still) > 0 {
		return unproven(checkOwner, memberStillLetInWords(still, placedAgain))
	}
	for m, g := range placedAgain {
		if !placedAlike(g, placed[numbers[m]-1]) {
			return unproven(checkPlacements, spans(Span{Text: "with this member removed, grant " + strconv.Itoa(numbers[m]) + " would not be placed as it is now."}))
		}
	}
	removal := slices.Concat(spans(Span{Text: "Remove "}), partRef(r.of, r.grants[k].part, st, false),
		spans(Span{Text: " from its binding of "}, Span{Text: part.member.Role, Mark: "code"}, Span{Text: " in the allow policy of "}, Span{Text: part.policy.resource, Mark: "code"}),
		r.touchingWords(part))
	instruction := provenSentence(removal)
	if r.of != serviceAccount {
		instruction = sentence(slices.Concat(removal, spans(Span{Text: resourceChangeWords(noun)})))
	}
	if behind := r.leftBehindWords(part.member.Role); behind != "" {
		instruction = sentence(append(instruction.Spans, Span{Text: behind}))
	}
	return &Fix{
		Status:   fixProven,
		Sentence: instruction.Sentence,
		Spans:    instruction.Spans,
		ShutsOut: sentence(shutsOutWords(gone, targets)),
		After:    r.afterRemoval(part, gone, placedAgain, declared),
	}
}

// afterRemoval is the headline of the door read again without part, whose
// grants gone were, the grants left placed again: the door's own, as its
// answer gives it. A resource whose own policy then names no pool's
// principal and no member that names anyone is no door of the bundle read
// again, and the headline says so.
func (r *bindingsRead) afterRemoval(part doorPart, gone []int, left []placed, declared ring.Declarations) *Sentence {
	google := slices.DeleteFunc(r.googleAccounts(), func(n int) bool { return slices.Contains(gone, n) })
	var after Answer
	after.doorRingsListed(left, declared, r.of, &r.listed)
	after.googleAccountsSaid(left, google, r.of, &r.listed)
	if r.of == serviceAccount || r.ownFederated > 1 || part.policy != r.own {
		return after.Headline
	}
	return sentence(append(slices.Clone(after.Headline.Spans), Span{Text: " The " + r.of.noun() + "'s own allow policy then names no workload identity pool's principal and no member that names anyone, so this bundle read again would hold no door for it."}))
}

// resourceChangeWords end a proven removal on a resource's door, the
// project's, a folder's, the organization's or a resource's in them,
// where issuedBeforeWords would not be true. The door is the role held on
// the resource itself, and "When an authenticated principal attempts to
// access a resource, IAM checks the resource's allow policy to determine
// whether the principal has the required permissions"
// (https://docs.cloud.google.com/iam/docs/overview, last updated
// 2026-10-07, read 2026-10-10). So a federated token issued before the
// change, used directly on the resource, is refused once the change has
// reached the check, and no sooner: access changes "are eventually
// consistent", "principals might still be able to use a recently revoked
// role", and a change made by editing an allow policy takes "Typically 2
// minutes, potentially 7 minutes or longer"
// (https://docs.cloud.google.com/iam/docs/access-change-propagation, last
// updated 2026-10-07, read 2026-10-10). The words quote that bound and
// give no shorter one. A role held on a resource can also mint a token:
// roles/iam.workloadIdentityUser on the project lets its holder act as
// the project's service accounts, and an access token minted for one is
// the account's, whose lifetime "By default, the maximum allowed value is
// 1 hour. To set a lifetime of up to 12 hours, you can add the service
// account as an allowed value in an Organization Policy that enforces the
// constraints/iam.allowServiceAccountCredentialLifetimeExtension
// constraint"
// (https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken,
// last updated 2025-05-21, read 2026-10-10). No page read says what
// becomes of such a token when the member that minted it loses the role,
// so the words say that it keeps working until it expires, as a service
// account's door says of every token, which errs toward more access and
// never less, and name no lifetime.
func resourceChangeWords(noun string) string {
	return " IAM checks allow policies each time a principal tries to access the " + noun +
		`, so once the change has propagated, which Google says takes "typically 2 minutes, potentially 7 minutes or longer", a federated token issued before it no longer holds the role through this member;` +
		" a token minted with the role before then, such as a service account's access token, keeps working until it expires."
}

// keysPermission and hmacKeysPermission let a member make a key of a
// service account, a private key or one Cloud Storage reads.
const (
	keysPermission     = "iam.serviceAccountKeys.create"
	hmacKeysPermission = "storage.hmacKeys.create"
)

// makesAKey is whether a permission lets its member make a key.
func makesAKey(permission string) bool {
	return permission == keysPermission || permission == hmacKeysPermission
}

// leavesBehind is whether what a member did with a permission stays once
// the member no longer holds it: a key it made is the account's own, and a
// binding it wrote is the policy's.
func leavesBehind(permission string) bool {
	return makesAKey(permission) || strings.HasSuffix(permission, ".setIamPolicy")
}

// leftBehindWords say what the role let its member do that a removal of
// the member leaves as it was, "" where it lets it do neither. A role
// whose permissions the bundle does not list, which a resource's door
// opens all the same, may let it do either.
func (r *bindingsRead) leftBehindWords(role string) string {
	if r.project.role(role) == roleNotRead {
		return " The role's permissions were not read; where it holds " + keysPermission + ", " + hmacKeysPermission + " or a setIamPolicy permission, the keys made and the bindings written with it stay after the change."
	}
	var keys, policies []string
	for _, written := range r.project.roleOf(role).leaves {
		if makesAKey(permissionOf(written)) {
			keys = append(keys, written)
		} else {
			policies = append(policies, written)
		}
	}
	words := ""
	if len(keys) > 0 {
		words += " The role holds " + prose(keys) + ", so a key it was used to make stays after the change; which keys there are was not read."
	}
	if len(policies) > 0 {
		words += " The role holds " + prose(policies) + ", so a binding it was used to write stays after the change; which bindings it wrote was not read."
	}
	return words
}

// touchingWords end the sentence of a removal from a container's policy:
// the policy applies to everything in the container, and the same change
// touches every door of the bundle that takes the member as a part. A
// removal from any other policy touches the door alone.
func (r *bindingsRead) touchingWords(part doorPart) []Span {
	if part.container == "" {
		return spans(Span{Text: "."})
	}
	n := r.project.touching[part.member.path]
	if n <= 1 {
		return spans(Span{Text: ", which applies to everything in the " + part.container + "; of this bundle's doors, the change touches this one alone."})
	}
	return spans(Span{Text: ", which applies to everything in the " + part.container + ", so the same change touches " + strconv.Itoa(n) + " doors of this bundle, this one among them."})
}

// memberStillLetInWords is why removing the member does not shut its owners
// out: the grants left that let any of them in by name, each with the
// owners it lets in, as azureStillLetInWords says it of credentials.
func memberStillLetInWords(still []ring.Owner, left []placed) []Span {
	var s []Span
	clauses := 0
	for _, g := range left {
		var owners []ring.Owner
		for _, t := range still {
			if len(lettingIn([]placed{g}, nil, []ring.Owner{t})) > 0 {
				owners = append(owners, t)
			}
		}
		if len(owners) == 0 {
			continue
		}
		if clauses > 0 {
			s = append(s, Span{Text: ", "})
		}
		s = append(append(append(s, Span{Text: "grant " + strconv.Itoa(g.number) + " also lets "}), ownersSpans(owners)...), Span{Text: " in by name"})
		clauses++
	}
	pronoun := "it"
	if len(still) > 1 {
		pronoun = "them"
	}
	return append(s, Span{Text: ", so removing this member does not shut " + pronoun + " out."})
}
