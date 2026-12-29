package report

import (
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// What GitHub writes in a run's token: its issuer (narrowIssuer), the refs
// a run may be on (writtenRef, pullRefs) and the form of the ids it carries
// (decimalID). A GitHub way in's finding (findinggithub.go) and a narrowing
// of one (fixnarrow.go) both read a run by these.

// narrowIssuer is the issuer whose tokens the engine narrows.
const narrowIssuer trust.IssuerRef = "https://token.actions.githubusercontent.com"

// pullRefs is what a pull request's ref begins with, as GitHub writes it
// for a run a pull request started, refs/pull/<number>/merge.
const pullRefs = "refs/pull/"

// writtenRef reports whether ref is one GitHub writes for a run: a
// branch's, refs/heads/<branch>, or a tag's, refs/tags/<tag>, whose name
// git accepts (refRejected) and is not one git branch, git tag or
// git check-ref-format --branch refuses (createRefused), nor one GitHub
// refuses a push of (pushRefused) or that looks like a Git object ID
// (objectIDLike), or a pull request's,
// refs/pull/<number>/merge. GitHub's documentation of its token's claims
// lists ref and does not say a token may carry none, so a run with no
// ref, or on any other, is tried only as one a narrowing may shut out,
// never as the run that shows that someone still gets in.
func writtenRef(ref string) bool {
	for _, under := range []string{"refs/heads/", "refs/tags/"} {
		if name, ok := strings.CutPrefix(ref, under); ok && name != "" {
			refuser, _ := createRefused(ref)
			return refRejected(ref) == "" && refuser == "" && pushRefused(ref) == "" && !objectIDLike(ref)
		}
	}
	number, pull := strings.CutPrefix(ref, pullRefs)
	number, merge := strings.CutSuffix(number, "/merge")
	return pull && merge && number != "" && number[0] != '0' && madeOf(number, "0123456789")
}

// refRejected is why git rejects ref as the name of a ref, by the rules
// of git check-ref-format (https://git-scm.com/docs/git-check-ref-format),
// each in its order there, or "" where git accepts it: no
// slash-separated component begins with a dot or ends with .lock; it
// holds a slash; no two dots in a row; no byte below \040, no \177, no
// space, ~, ^ or :; no ?, * or [; it neither begins nor ends with a
// slash, and holds no two in a row; it does not end with a dot; it holds
// no @{; it is not @ alone; and it holds no \. GitHub writes a run only
// on a branch or a tag git holds, so no run is on a ref git rejects.
func refRejected(ref string) string {
	for _, part := range strings.Split(ref, "/") {
		switch {
		case strings.HasPrefix(part, "."):
			return "a part of it between slashes begins with a dot"
		case strings.HasSuffix(part, ".lock"):
			return "a part of it between slashes ends with .lock"
		}
	}
	switch {
	case !strings.Contains(ref, "/"):
		return "it holds no slash"
	case strings.Contains(ref, ".."):
		return "it holds two dots in a row"
	case strings.ContainsFunc(ref, func(c rune) bool { return c < 0o40 || c == 0o177 }):
		return "it holds a control character"
	case strings.ContainsAny(ref, " ~^:"):
		return "it holds a space, a ~, a ^ or a :"
	case strings.ContainsAny(ref, "?*["):
		return "it holds a ?, a * or a ["
	case strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/"):
		return "it begins or ends with a slash"
	case strings.Contains(ref, "//"):
		return "it holds two slashes in a row"
	case strings.HasSuffix(ref, "."):
		return "it ends with a dot"
	case strings.Contains(ref, "@{"):
		return "it holds @{"
	case ref == "@":
		return "it is @ alone"
	case strings.Contains(ref, `\`):
		return `it holds a \`
	}
	return ""
}

// createRefused is the command of git's that refuses ref, whose name
// git accepts as a ref's (refRejected), as a branch or a tag, said as the
// words before ref, and why, said as the words after it; or "" where
// none of these does. They are the commands the sources name, not git at
// large: git update-ref writes refs/tags/-x.
//
// Of a branch, git check-ref-format --branch "may be stricter than what
// git check-ref-format refs/heads/$name says (e.g. a dash may appear at
// the beginning of a ref component, but it is explicitly forbidden at the
// beginning of a branch name)"
// (https://git-scm.com/docs/git-check-ref-format), and git's release
// notes for 2.16.0 say "git branch" and "git checkout -b" "are now
// forbidden from creating a branch whose name is "HEAD""
// (https://github.com/git/git/blob/master/Documentation/RelNotes/2.16.0.adoc).
//
// Of a tag, git tag -- -x, run with git 2.43, printed "fatal: '-x' is not
// a valid tag name."; in 2.43 the check is strbuf_check_tag_ref in
// builtin/tag.c, which refuses a name that begins with a dash and not
// HEAD, and git tag HEAD succeeds there. git's release notes for 2.48.0
// say ""git tag" has been taught to refuse to create refs/tags/HEAD", so
// git tag refuses it from 2.48.0 on
// (https://github.com/git/git/blob/master/Documentation/RelNotes/2.48.0.adoc).
//
// A push of such a ref to a bare repository is taken, and nothing GitHub
// documents says it writes no run on one. The engine does not take a run
// on one as one GitHub writes, so it proves no narrowing that rests on
// one, and refuses a narrowing to one as not proven, never as one that
// lets no one in.
func createRefused(ref string) (refuser, why string) {
	if name, ok := strings.CutPrefix(ref, "refs/heads/"); ok {
		switch {
		case strings.HasPrefix(name, "-"):
			return "git's rules for a branch name, git check-ref-format --branch, refuse ", ", since they forbid a dash at the beginning of a branch name"
		case name == "HEAD":
			return "git branch refuses to create ", ", since git's release notes for 2.16.0 say git branch and git checkout -b are forbidden from creating a branch whose name is HEAD"
		}
	}
	if name, ok := strings.CutPrefix(ref, "refs/tags/"); ok {
		switch {
		case strings.HasPrefix(name, "-"):
			return "git tag refuses to create ", ": with git 2.43, it says a name that begins with a dash \"is not a valid tag name\""
		case name == "HEAD":
			return "git tag, from git 2.48.0 on, refuses to create ", ", as git's release notes for 2.48.0 say"
		}
	}
	return "", ""
}

// pushRefused is why GitHub refuses a push of ref as a branch or a tag,
// or "" where it does not say it does. GitHub "restricts a small number
// of branch and tag names from being pushed up": "No names which look
// like Git object IDs (40 characters containing only 0-9 and A-F)" and
// "No names beginning with refs/"
// (https://docs.github.com/en/get-started/using-git/dealing-with-special-characters-in-branch-and-tag-names);
// a push of one is refused with the error GH002, which that page does not
// name. GitHub writes a run only on a branch or a tag its repository
// holds, so no run is on one of these. The page spells a name that looks
// like a Git object ID with 0-9 and A-F alone; one with a lowercase a-f
// looks like one too, and is read as one GitHub may refuse
// (objectIDLike).
func pushRefused(ref string) string {
	for _, under := range []string{"refs/heads/", "refs/tags/"} {
		name, ok := strings.CutPrefix(ref, under)
		switch {
		case !ok:
		case len(name) == 40 && madeOf(name, "0123456789ABCDEF"):
			return "GitHub refuses a push of a branch or a tag whose name is 40 characters of 0-9 and A-F, which looks like a Git object ID"
		case strings.HasPrefix(name, "refs/"):
			return "GitHub refuses a push of a branch or a tag whose name begins with refs/"
		}
	}
	return ""
}

// objectIDLike reports whether ref is a branch's or a tag's whose name is
// 40 hexadecimal characters, a lowercase a-f among them. GitHub's page
// restricts names that look like Git object IDs, and spells them as "40
// characters containing only 0-9 and A-F" (pushRefused); a name with a
// lowercase a-f looks like one too, so the engine reads it as one GitHub
// may refuse, but does not say GitHub refuses it. It does not take a run
// on it as one GitHub writes, and proves no narrowing to it or resting on
// it.
func objectIDLike(ref string) bool {
	for _, under := range []string{"refs/heads/", "refs/tags/"} {
		if name, ok := strings.CutPrefix(ref, under); ok && len(name) == 40 && madeOf(name, "0123456789abcdefABCDEF") && pushRefused(ref) == "" {
			return true
		}
	}
	return false
}

// decimalID reports whether id is in the form GitHub's documentation
// shows its ids in: a decimal number, digits with no leading 0. That
// documentation states no rule for an id's form; it shows a token's ids
// so, "repository_id": "74" and "repository_owner_id": "65"
// (https://docs.github.com/en/actions/concepts/security/openid-connect),
// and its reference the ids of the immutable sub,
// "repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main"
// (https://docs.github.com/en/actions/reference/security/oidc).
func decimalID(id string) bool {
	return id != "" && id[0] != '0' && madeOf(id, "0123456789")
}

// madeOf reports whether s holds no byte but those of characters, as "" does.
// strings.Trim answers it too, but it and its kin (TrimLeft, TrimRight, and
// those of bytes) are about 4,200 compressed bytes of the browser's engine,
// which nothing else there needs.
func madeOf(s, characters string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(characters, s[i]) < 0 {
			return false
		}
	}
	return true
}
