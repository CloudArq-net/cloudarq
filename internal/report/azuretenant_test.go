package report

import (
	"encoding/json"
	"strings"
	"testing"
)

// delegationsListed sets what the bundle's subscription holds of its Azure
// Lighthouse delegations, as cloudarq-collect azure writes them: the
// managing tenants of its definitions, and a number of assignments, each
// list with its status.
func delegationsListed(definitions, assignments string, held int, managing ...string) func(map[string]any) {
	return func(b map[string]any) {
		sub := firstSubscription(b)
		items, assigned := []any{}, []any{}
		for _, tenant := range managing {
			items = append(items, map[string]any{"id": "/subscriptions/" + testSubA + "/providers/Microsoft.ManagedServices/registrationDefinitions/" + tenant,
				"managedByTenantId": tenant, "managedByTenantName": "Fabrikam Ltd", "authorizations": []any{}, "eligibleAuthorizations": []any{}})
		}
		for range held {
			assigned = append(assigned, map[string]any{"id": "one", "scope": "/subscriptions/" + testSubA, "registrationDefinitionId": "one"})
		}
		sub["managedByTenants"] = []any{}
		sub["registration_definitions"] = map[string]any{"status": definitions, "items": items}
		sub["registration_assignments"] = map[string]any{"status": assignments, "items": assigned}
		sub["resource_groups"] = map[string]any{"status": "read", "read_whole": 1, "not_asked": 0, "items": []any{}}
		sub["role_definitions"] = []any{}
	}
}

// subscriptionSentences is what the findings say beside the bundle's one
// subscription.
func subscriptionSentences(t *testing.T, raw []byte) []Sentence {
	t.Helper()
	var f struct {
		Error         string `json:"error"`
		Subscriptions struct {
			Items []struct {
				Sentences []Sentence `json:"sentences"`
			} `json:"items"`
		} `json:"subscriptions"`
	}
	if err := json.Unmarshal(AzureFindings(raw, nil, "e"), &f); err != nil {
		t.Fatal(err)
	}
	if f.Error != "" || len(f.Subscriptions.Items) != 1 {
		t.Fatalf("the findings hold %d subscriptions, error %q", len(f.Subscriptions.Items), f.Error)
	}
	return f.Subscriptions.Items[0].Sentences
}

// TestASubscriptionsDelegationsAreSaidNotCounted: a delegation gives Azure
// roles on a subscription to principals the subscription's own assignments
// never show, and no door answers it, so a subscription whose delegations
// the bundle holds, or did not read, or that names a managing tenant none
// of them names, says in one sentence that no answer counts them, and that
// an exact one is not of the subscription's roles; a subscription whose
// lists were read whole and hold none says nothing.
func TestASubscriptionsDelegationsAreSaidNotCounted(t *testing.T) {
	const (
		managing, other = "fd000000-0000-4000-8000-0000000000d1", "fe000000-0000-4000-8000-0000000000e1"
		lead            = `Azure Lighthouse delegations on the subscription "production" (` + testSubA + ") "
		bounded         = "; an exact in an answer here is of who can sign in as the identity it is on, never of who holds an Azure role on this subscription or its resource groups."
	)
	edit := func(change func(sub map[string]any)) func(map[string]any) {
		return func(b map[string]any) { change(firstSubscription(b)) }
	}
	for name, c := range map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"none": {delegationsListed("read", "read", 0), ""},
		"held": {delegationsListed("read", "read", 1, managing),
			lead + "are not counted in any answer here: this bundle holds 1 registration definition and 1 registration assignment of them" + bounded},
		"assignments alone": {delegationsListed("read", "read", 2),
			lead + "are not counted in any answer here: this bundle holds 0 registration definitions and 2 registration assignments of them" + bounded},
		"definitions refused": {delegationsListed("refused", "read", 0),
			lead + "were not read whole and are not counted in any answer here: its list of registration definitions was refused" + bounded},
		"assignments partial, held": {delegationsListed("read", "partial", 1, managing),
			lead + "were not read whole and are not counted in any answer here: this bundle holds 1 registration definition and 1 registration assignment of them; its list of registration assignments was read in part" + bounded},
		"a resource group refused": {applyEach(delegationsListed("read", "read", 0), edit(func(sub map[string]any) {
			at(sub, "resource_groups").(map[string]any)["items"] = []any{map[string]any{"id": "/subscriptions/" + testSubA + "/resourceGroups/data", "registration_assignments": map[string]any{"status": "refused"}}}
		})), lead + "were not read whole and are not counted in any answer here: the registration assignments of 1 resource group of it were not read whole" + bounded},
		"resource groups partial": {applyEach(delegationsListed("read", "read", 0), edit(func(sub map[string]any) {
			at(sub, "resource_groups").(map[string]any)["status"] = "partial"
		})), lead + "were not read whole and are not counted in any answer here: its list of resource groups was read in part" + bounded},
		"a tenant no definition names": {applyEach(delegationsListed("read", "read", 0, managing), edit(func(sub map[string]any) {
			sub["managedByTenants"] = []any{map[string]any{"tenantId": strings.ToUpper(managing)}, map[string]any{"tenantId": other}}
		})), lead + "are not counted in any answer here: this bundle holds 1 registration definition and 0 registration assignments of them; Azure Resource Manager names the tenant " + other + " as managing it, and no registration definition here names that tenant" + bounded},
		"absent": {nil, lead + "were not read whole and are not counted in any answer here: this bundle holds no list of its registration definitions, no list of its registration assignments, no list of its resource groups and no list of the tenants that manage it" + bounded},
		"a list read beside its own refusal": {applyEach(delegationsListed("read", "read", 0), func(b map[string]any) {
			b["refused"] = []any{map[string]any{"call": "GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.ManagedServices/registrationDefinitions", "on": testSubA, "code": "AuthorizationFailed", "message": "no"}}
		}), lead + "were not read whole and are not counted in any answer here: its list of registration definitions was refused" + bounded},
	} {
		said := subscriptionSentences(t, testBundle(t, c.edit))
		switch {
		case c.want == "" && len(said) > 0:
			t.Errorf("%s: the subscription says %q", name, said[0].Sentence)
		case c.want != "" && len(said) != 1:
			t.Errorf("%s: the subscription says %d sentences, and one is wanted:\n%s", name, len(said), c.want)
		case c.want != "" && said[0].Sentence != c.want:
			t.Errorf("%s: the subscription says\n%s\nnot\n%s", name, said[0].Sentence, c.want)
		}
		for _, s := range said {
			for _, span := range s.Spans {
				if span.Mark == "exact" {
					t.Errorf("%s: a limit marks %q exact", name, span.Text)
				}
			}
		}
	}
}

// TestAnApplicationsOtherWaysInAreSaidNotRead: an application's secrets and
// certificates are doors of their own that no read of the collector lists,
// and its owners are read nowhere, so every application and blueprint says
// once that they were not read, one with no federated credential too; a
// managed identity, which has none of them, does not.
func TestAnApplicationsOtherWaysInAreSaidNotRead(t *testing.T) {
	const want = notReadLine
	for name, edit := range map[string]func(map[string]any){
		"applications": nil,
		"a blueprint":  func(b map[string]any) { firstApp(b)["@odata.type"] = blueprintType },
		"lists absent": func(b map[string]any) { delete(b, "agent_identity_blueprints") },
	} {
		b, err := ReadAzureBundle(testBundle(t, edit))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range b.Doors {
			said := 0
			for i, s := range d.Reach {
				if s.Sentence != want {
					continue
				}
				said++
				if s.Spans[0] != (Span{Text: "Not read", Mark: "unknown"}) || i != len(d.Reach)-1 {
					t.Errorf("%s: the %s %s says it as sentence %d of %d, its first words %+v", name, d.Noun(), d.ID, i+1, len(d.Reach), s.Spans[0])
				}
			}
			if wanted := d.Door != doorManagedIdentity; said != map[bool]int{true: 1}[wanted] {
				t.Errorf("%s: the %s %s says %d times that its other ways in were not read:\n%+v", name, d.Noun(), d.ID, said, d.Reach)
			}
		}
	}
}
