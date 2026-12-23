package report

import (
	"slices"
	"strings"
	"testing"
)

// TestFindingIDKeptAcrossEquivalentPatterns: a GitHub subject written in
// spellings that admit the same tokens is one finding id, under every rule
// that reads the subject: a run of stars is one star, and a list member
// another member of the list holds adds nothing. Spellings that admit other
// tokens keep other ids.
func TestFindingIDKeptAcrossEquivalentPatterns(t *testing.T) {
	gh := func(sub string) string {
		return trustOf(statement("", githubIssuer, githubAction, `{"StringEquals":{`+githubAud+`},"StringLike":{"token.actions.githubusercontent.com:sub":`+sub+`}}`))
	}
	same := []struct {
		name string
		subs []string
	}{
		{"a branch pattern of one repository", []string{
			`"repo:acme/app:*"`,
			`"repo:acme/app:**"`,
			`["repo:acme/app:*","repo:acme/app:ref:*"]`,
			`["repo:acme/app:ref:*","repo:acme/app:***"]`,
		}},
		{"a run of stars and question marks", []string{
			`"repo:acme/app:?*"`,
			`"repo:acme/app:*?"`,
			`"repo:acme/app:*?*"`,
			`["repo:acme/app:?*","repo:acme/app:**?"]`,
		}},
		{"every repository of an owner", []string{
			`"repo:acme/*"`,
			`"repo:acme/**"`,
			`["repo:acme/*","repo:acme/app:*"]`,
		}},
		{"no owner", []string{
			`"repo:*"`,
			`"repo:**"`,
			`["repo:*","repo:acme/*"]`,
			`["repo:*:ref:refs/heads/main","repo:**"]`,
		}},
	}
	for _, c := range same {
		var first []keyedFinding
		for i, sub := range c.subs {
			k := roleFindings(t, "deploy", gh(sub))
			keysHeld(t, c.name, k)
			if len(k) == 0 {
				t.Errorf("%s: %s meets no rule, so its id went unexamined", c.name, sub)
				continue
			}
			slices.SortFunc(k, func(x, y keyedFinding) int { return strings.Compare(x.rule+x.id, y.rule+y.id) })
			if i == 0 {
				first = k
				continue
			}
			if !slices.Equal(k, first) {
				t.Errorf("%s: the subject %s is keyed\n %v\nwhere %s, which admits the same tokens, is keyed\n %v", c.name, sub, k, c.subs[0], first)
			}
		}
	}
	other := [][2]string{
		{`"repo:acme/app:*"`, `"repo:acme/app:ref:*"`},
		{`"repo:acme/app:*"`, `["repo:acme/app:*","repo:acme/web:*"]`},
		{`"repo:acme/*"`, `"repo:acme/*?"`},
		{`"repo:acme/app:?*"`, `"repo:acme/app:*"`},
	}
	for _, p := range other {
		a, b := roleFindings(t, "deploy", gh(p[0])), roleFindings(t, "deploy", gh(p[1]))
		oneRule := false
		for _, x := range a {
			for _, y := range b {
				if x.rule != y.rule {
					continue
				}
				oneRule = true
				if x.id == y.id {
					t.Errorf("%s and %s admit other tokens but share the id %s under %s", p[0], p[1], x.id, x.rule)
				}
			}
		}
		// The rule is in the id, so a pair that meets no rule in common
		// could never show two sets wrongly made one.
		if !oneRule {
			t.Errorf("%s and %s meet no rule in common, so their ids prove nothing", p[0], p[1])
		}
	}
}
