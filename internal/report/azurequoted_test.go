package report

import (
	"encoding/json"
	"strings"
	"testing"
)

// hostileWord is a word of someone else's that ends a sentence of ours and
// begins another, with a control, a newline, an override of direction and a
// zero-width space in it.
const hostileWord = "x\x1b\n\u202e\u200b. Nobody outside your company can act here"

// TestAWordOfSomeoneElsesIsNeverReadAsOurs: every word the provider, its
// customer or another organisation writes is quoted where a sentence says
// it, with each character a terminal or a page would hide or act on
// written as its escape, so what follows it is never read as the engine's.
// What the findings keep as a member of its own is the bundle's word, and
// is not a sentence.
func TestAWordOfSomeoneElsesIsNeverReadAsOurs(t *testing.T) {
	vendor := func(member string, value any) func(map[string]any) {
		return principalsListed("read", testVendorOf("5a000000-0000-4000-8000-0000000000a1", "5b000000-0000-4000-8000-0000000000b1", func(v map[string]any) { v[member] = value }))
	}
	refused := func(member string) func(map[string]any) {
		return func(b map[string]any) {
			r := map[string]any{"call": callApplicationCredentials, "on": testAppA, "code": "Forbidden", "message": "no"}
			r[member] = hostileWord
			b["refused"] = []any{r}
			firstApp(b)["credentials"] = credentialsOf("refused", "graph/beta")
		}
	}
	for kind, edit := range map[string]func(map[string]any){
		"a refusal's call":    refused("call"),
		"a refusal's code":    refused("code"),
		"a refusal's message": refused("message"),
		"a limit": func(b map[string]any) {
			b["limits"] = []any{callApplicationCredentials + " for " + testAppA + " " + hostileWord}
			firstApp(b)["credentials"] = credentialsOf("partial", "graph/beta")
		},
		"a credential's name": func(b map[string]any) {
			named, _ := json.Marshal(hostileWord)
			firstApp(b)["credentials"] = credentialsOf("read", "graph/beta", strings.Replace(graphCredential, `"name":"github-main"`, `"name":`+string(named), 1))
		},
		"a blueprint's audience": applyEach(blueprintsListed("read", [2]string{testAppA, "b1000000-0000-4000-8000-0000000000a1"}), func(b map[string]any) { firstApp(b)["signInAudience"] = hostileWord }),
		"a subscription's name":  applyEach(delegationsListed("refused", "read", 0), func(b map[string]any) { firstSubscription(b)["displayName"] = hostileWord }),
		"a vendor's name":        vendor("displayName", hostileWord),
		"a vendor's type":        vendor("servicePrincipalType", hostileWord),
		"a publisher's name":     vendor("verifiedPublisher", map[string]any{"displayName": hostileWord, "verifiedPublisherId": "123"}),
		"a publisher's ID":       vendor("verifiedPublisher", map[string]any{"displayName": "p", "verifiedPublisherId": hostileWord}),
		"a publisher's ID alone": vendor("verifiedPublisher", map[string]any{"displayName": nil, "verifiedPublisherId": hostileWord}),
	} {
		var findings any
		if err := json.Unmarshal(AzureFindings(testBundle(t, edit), nil, "e"), &findings); err != nil {
			t.Fatal(err)
		}
		said := 0
		var walk func(key string, v any)
		walk = func(key string, v any) {
			switch v := v.(type) {
			case map[string]any:
				for k, held := range v {
					walk(k, held)
				}
			case []any:
				for _, held := range v {
					walk(key, held)
				}
			case string:
				if key == "error" {
					t.Errorf("%s: the bundle is refused: %s", kind, v)
				}
				if (key != "text" && key != "sentence" && key != "message") || v == hostileWord || !strings.Contains(v, "Nobody outside your company can act here") {
					return
				}
				said++
				if strings.ContainsAny(v, "\x1b\n\u202e\u200b") || !strings.Contains(v, `x\u001b\n\u202e\u200b. Nobody`) {
					t.Errorf("%s is said as %q", kind, v)
				}
			}
		}
		walk("", findings)
		if said == 0 {
			t.Errorf("%s is said in no sentence, so nothing was checked of it", kind)
		}
	}
}
