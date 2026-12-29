package report

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"
)

// TestAnEmptyAudienceMeetsNoRule: AWS writes that an OpenID Connect
// provider's client ID, the audience a token must name, is 1 to 255
// characters long, so no token AWS takes names an empty audience. A way in
// that lists "" as its only audience, under StringEquals or StringLike,
// alone or as a list of it, lets in nobody, and meets no rule however open
// its subject; beside a client ID the empty value is left out, and the way
// in is read as that client ID's.
func TestAnEmptyAudienceMeetsNoRule(t *testing.T) {
	open := "repo:acme/app:*"
	everyBranch := map[string]string{"1/0": "outsider exact github/any-branch github-repository:acme/app any-branch"}
	for _, c := range []struct {
		name, policy string
		want         map[string]string
	}{
		{"StringEquals aud \"\"", githubPolicy(githubCondition{
			"StringEquals": {githubKey + "aud": ""},
			"StringLike":   {githubKey + "sub": open},
		}), map[string]string{}},
		{"StringLike aud \"\"", githubPolicy(githubCondition{
			"StringLike": {githubKey + "aud": "", githubKey + "sub": open},
		}), map[string]string{}},
		{"a list of \"\" alone", githubPolicy(githubCondition{
			"StringEquals": {githubKey + "aud": []string{""}},
			"StringLike":   {githubKey + "sub": open},
		}), map[string]string{}},
		{"\"\" beside a client ID", githubPolicy(githubCondition{
			"StringEquals": {githubKey + "aud": []string{"", "sts.amazonaws.com"}},
			"StringLike":   {githubKey + "sub": open},
		}), everyBranch},
		{"a client ID alone", githubLike(`"` + open + `"`), everyBranch},
	} {
		if got := githubRead(t, AdmitsFor([]byte(c.policy), nil)); !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// TestADenyThatRefusesNoTokenLeavesTheRulesOn: a Deny of GitHub's tokens
// on aud "" alone refuses no token, read exactly, so the Allow beside it
// meets the rule it meets alone. A Deny not read exactly still turns the
// rules off, since it may refuse some of the runs the subject admits.
func TestADenyThatRefusesNoTokenLeavesTheRulesOn(t *testing.T) {
	allow := githubStatement("", githubCondition{
		"StringEquals": {githubKey + "aud": "sts.amazonaws.com"},
		"StringLike":   {githubKey + "sub": "repo:acme/*"},
	})
	deny := func(condition githubCondition) map[string]any {
		d := githubStatement("", condition)
		d["Effect"] = "Deny"
		return d
	}
	policy := func(statements ...any) string {
		raw, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": statements})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	alone := githubRead(t, AdmitsFor([]byte(policy(allow)), nil))["1/0"]
	if !strings.Contains(alone, "github/any-repository") {
		t.Fatalf("the Allow alone reads %q; want github/any-repository", alone)
	}
	if got := githubRead(t, AdmitsFor([]byte(policy(allow, deny(githubCondition{"StringEquals": {githubKey + "aud": ""}}))), nil))["1/0"]; got != alone {
		t.Errorf("beside a Deny on aud \"\": %q, want %q", got, alone)
	}
	if got := githubRead(t, AdmitsFor([]byte(policy(allow, deny(githubCondition{"StringEqualsIfExists": {githubKey + "aud": ""}}))), nil))["1/0"]; got == alone {
		t.Errorf("beside a Deny not read exactly: %q, want the rules off", got)
	}
}

// TestAnEmptyValueIsQuotedInTheSentence: a grant's sentence quotes a value
// that is "", which written bare leaves two spaces and nothing between.
func TestAnEmptyValueIsQuotedInTheSentence(t *testing.T) {
	var a struct {
		Grants []struct {
			Sentence string `json:"sentence"`
		} `json:"grants"`
	}
	policy := githubPolicy(githubCondition{
		"StringEquals": {githubKey + "oaud": ""},
		"StringLike":   {githubKey + "sub": "repo:acme/app:*"},
	})
	if err := json.Unmarshal(AdmitsFor([]byte(policy), nil), &a); err != nil || len(a.Grants) != 1 {
		t.Fatalf("the answer: %v, %d grants", err, len(a.Grants))
	}
	if s := a.Grants[0].Sentence; !strings.Contains(s, `whose oaud is "" and`) {
		t.Errorf("the sentence reads %q; want the empty value quoted", s)
	}
}

// TestAQuotedValueReadsApartFromAnEmptyOne: a subject that is the two
// characters "" and a subject that is empty are two different values, and
// the sentence shows them apart, as the claims table does: the empty one as
// "" and the other quoted with its quote marks escaped.
func TestAQuotedValueReadsApartFromAnEmptyOne(t *testing.T) {
	sentence := func(sub string) string {
		var a struct {
			Grants []struct {
				Sentence string `json:"sentence"`
			} `json:"grants"`
		}
		policy := githubPolicy(githubCondition{
			"StringEquals": {githubKey + "aud": "sts.amazonaws.com", githubKey + "sub": sub},
		})
		if err := json.Unmarshal(AdmitsFor([]byte(policy), nil), &a); err != nil || len(a.Grants) != 1 {
			t.Fatalf("sub %q: %v, %d grants", sub, err, len(a.Grants))
		}
		return a.Grants[0].Sentence
	}
	literal, empty := sentence(`""`), sentence("")
	if literal == empty {
		t.Errorf("sub `\"\"` and an empty sub both read %q; want them apart", literal)
	}
	if want := `whose sub is "\"\"".`; !strings.Contains(literal, want) {
		t.Errorf("sub `\"\"` reads %q; want %q", literal, want)
	}
	if want := `whose sub is "".`; !strings.Contains(empty, want) {
		t.Errorf("an empty sub reads %q; want %q", empty, want)
	}
}
