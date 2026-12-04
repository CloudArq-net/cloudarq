package azure

import (
	"strings"
	"testing"
)

// TestACollectionThatMayNotBeWholeIsRefused: a list of credentials beside a
// member the parser does not know may be part of one, or not the answer the
// list was asked for, and what it does not hold could let anyone in.
func TestACollectionThatMayNotBeWholeIsRefused(t *testing.T) {
	const held = `{"issuer":"https://token.actions.githubusercontent.com","subject":"repo:acme/app:ref:refs/heads/main","audiences":["api://AzureADTokenExchange"]}`
	for _, member := range []string{
		`"error":{"code":"Authorization_RequestDenied"}`, `"hasMore":true`, `"skipToken":"abc"`, `"$skipToken":"x"`, `"status":"partial"`,
		`"items":[]`, `"credentials":[` + held + `]`, `"next_link":"https://"`, `"count":5`, `"totalCount":5`, `"Value":[]`,
		`"nextLin` + "K" + `":"x"`, `"@odata.nextLinK":"x"`, `"ne` + "×" + `tLink":"x"`,
	} {
		for _, value := range []string{"", held} {
			if cs, err := ParseFederatedCredentials([]byte(`{"value":[` + value + `],` + member + `}`)); err == nil {
				t.Errorf("a list of %d credentials beside %s is read as whole", len(cs), member)
			}
		}
	}
	for _, member := range []string{`"@odata.context":"x"`, `"@odata.nextLink":null`, `"nextLink":null`, `"@odata.count":1`} {
		if _, err := ParseFederatedCredentials([]byte(`{"value":[` + held + `],` + member + `}`)); err != nil {
			t.Errorf("a list beside %s is refused: %v", member, err)
		}
	}
	_, err := ParseFederatedCredentials([]byte(`{"value":[],"hasMore":true}`))
	if err == nil || !strings.Contains(err.Error(), `holds the member "hasMore" beside its list of credentials, which this parser does not know, so whether it is the whole list is not known`) {
		t.Errorf("the refusal says %v", err)
	}
}
