package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// linedBundle is a bundle of two applications, an identity, a vendor and
// the resource its permissions are on, every list read whole and the first
// application's empty, with these lines among its refusals and limits.
func linedBundle(t testing.TB, refused []any, limits ...any) []byte {
	t.Helper()
	return testBundle(t, applyEach(
		principalsListed("read", testVendorOf(linedVendor, "5b000000-0000-4000-8000-0000000000b1", nil)),
		delegationsListed("read", "read", 0),
		func(b map[string]any) {
			b["refused"], b["limits"] = refused, limits
			at(b, "subscriptions").(map[string]any)["status"] = "read"
		}))
}

const linedVendor = "5a000000-0000-4000-8000-0000000000a1"

// TestALineThatNamesAListReadIsNeverPassedOver: the collector writes a
// refusal or a limit only beside a list that was not read whole, so a line
// that names a list this bundle says was read, or the door, subscription or
// principal it is of, refuses the bundle in whatever shape it is written:
// passed over, a door Microsoft refused would be a door nobody can sign in
// through.
func TestALineThatNamesAListReadIsNeverPassedOver(t *testing.T) {
	const (
		apps     = "GET graph.microsoft.com/v1.0/applications"
		appCreds = "GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials"
		armCreds = "GET management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{resourceName}/federatedIdentityCredentials"
		armList  = "GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.ManagedIdentity/userAssignedIdentities"
	)
	identity := testIdentity(testSubA, "deployer")
	upper := strings.ToUpper
	refusal := func(call, on string) []byte {
		return linedBundle(t, []any{map[string]any{"call": call, "on": on, "code": "X", "message": "no"}})
	}
	limit := func(line string) []byte { return linedBundle(t, []any{}, line) }
	if _, err := ReadAzureBundle(linedBundle(t, []any{})); err != nil {
		t.Fatalf("the bundle with no line at all is refused: %v", err)
	}
	for name, raw := range map[string][]byte{
		"a refusal on the door in upper case":              refusal(appCreds, upper(testAppB)),
		"a refusal on the identity in upper case":          refusal(armCreds, upper(identity)),
		"a refusal on the vendor in upper case":            refusal(callAppRoleAssignments, upper(linedVendor)),
		"a refusal on the subscription in upper case":      refusal(armList, upper(testSubA)),
		"a refusal of the list on the tenant":              refusal(apps, testTenant),
		"a refusal of the list on the tenant, upper case":  refusal(apps, upper(testTenant)),
		"a refusal of a door's call on the tenant":         refusal(appCreds, testTenant),
		"a refusal of a door's call on nothing":            refusal(appCreds, ""),
		"a refusal of a door's call on no ID":              refusal(armCreds, "every identity"),
		"a refusal whose call ends on a space":             refusal(appCreds+" ", testAppB),
		"a refusal whose call is in lower case":            refusal(strings.ToLower(apps), ""),
		"a refusal of the call as it was asked":            refusal("GET https://graph.microsoft.com/beta/applications/"+testAppB+"/federatedIdentityCredentials?$top=100", ""),
		"a refusal of the list as it was asked":            refusal("GET https://graph.microsoft.com/v1.0/applications?$top=999", ""),
		"a refusal of the identity's call as it was asked": refusal("GET management.azure.com"+identity+"/federatedIdentityCredentials?api-version=2025-01-31-preview", ""),
		"a refusal of the call without its method":         refusal(strings.TrimPrefix(appCreds, "GET "), testAppB),
		"a refusal of a call not known, on the door":       refusal("the credentials", testAppB),
		"a refusal of a call not known, in its message":    linedBundle(t, []any{map[string]any{"call": "list", "on": "", "code": "X", "message": "could not read " + upper(testAppB)}}),
		"a limit on the door in upper case":                limit(appCreds + " for " + upper(testAppB) + " was still paging after 10 pages"),
		"a limit that ends at the door's ID":               limit(appCreds + " for " + testAppB),
		"a limit that ends at the identity's ID":           limit(armCreds + " for " + identity),
		"a limit on the door, then a comma":                limit(appCreds + " for " + testAppB + ", stopped"),
		"a limit on the identity, then a full stop":        limit(armCreds + " for " + upper(identity) + "."),
		"a limit on the door, quoted":                      limit(appCreds + " for '" + testAppB + "': stopped"),
		"a limit that opens on no call":                    limit("the list for " + testAppB + " was cut"),
		"a limit that opens on no call, by appId":          limit("stopped at the application " + testAppIDB),
		"a limit that opens on the door's ID":              limit(testAppB + ": stopped"),
		"a limit on the subscription's ID alone":           limit("the identities of " + testSubA + " were cut"),
		"a limit on the vendor's ID alone":                 limit("the grants of " + linedVendor + " were cut"),
		"a limit on the resource's ID alone":               limit("the roles of " + upper(testGraph) + " were cut"),
		"a limit on the list, then a colon":                limit(apps + ": stopped after 5 pages"),
		"a limit that is the list's call":                  limit(apps),
		"a limit on the list, with its call inside":        limit("the collector stopped reading " + apps + ", after 5 pages"),
		"a limit on the list, in upper case":               limit(upper(apps) + " stopped after 5 pages"),
		"a limit on the list, by its member's name":        limit("applications: stopped after 5 pages"),
		"a limit on the subscriptions, by their name":      limit("subscriptions stopped after 5 pages"),
		"a limit on a door's call that names no door":      limit(appCreds + " stopped after 5 pages"),
		"a limit on the call as it was asked":              limit("GET graph.microsoft.com/beta/applications/" + testAppB + "/federatedIdentityCredentials stopped"),
	} {
		if b, err := ReadAzureBundle(raw); err == nil {
			t.Errorf("%s: the bundle is read, and its first door answers %q", name, b.Doors[0].Answer(nil).Headline.Sentence)
		} else if !strings.Contains(err.Error(), " says read, and this bundle's ") && !strings.Contains(err.Error(), " say read, and this bundle's ") {
			t.Errorf("%s: refused with %v", name, err)
		}
	}
	for name, raw := range map[string][]byte{
		"a refusal of a role definition":            refusal("GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}", "/subscriptions/"+testSubA+"/providers/Microsoft.Authorization/roleDefinitions/9b000000-0000-4000-8000-0000000000b9"),
		"the line of the version ARM did not serve": limit("ARM did not serve api-version 2025-01-31-preview for user-assigned identities' federated credentials (InvalidApiVersionParameter), so the credentials of 1 identity were read at 2024-11-30, which does not show a flexible credential's claimsMatchingExpression"),
		"a refusal on a door the bundle lacks":      refusal(appCreds, "a9000000-0000-4000-8000-0000000000a9"),
		"a limit on an identity the bundle lacks":   limit(armCreds + " for " + identity + "2 was still paging after 10 pages"),
	} {
		if _, err := ReadAzureBundle(raw); err != nil {
			t.Errorf("%s: refused with %v", name, err)
		}
	}
}

// TestALimitOnADoorIsNeverAProvenFix: a fix is proven by reading the door
// again without what it deletes, which proves nothing of a list a line says
// was cut.
func TestALimitOnADoorIsNeverAProvenFix(t *testing.T) {
	raw := linedBundle(t, []any{}, "GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials for "+strings.ToUpper(testAppA)+", stopped")
	if f := string(AzureFindings(raw, nil, "e")); strings.Contains(f, `"status":"proven"`) || !strings.Contains(f, `"error":"`) {
		t.Errorf("the findings hold a proven fix, or no error: %.200s", f)
	}
}

// TestLinesArePlacedInTimeOfTheBundle: placing every line of a bundle on
// the lists it names takes time that grows as the bundle does, whatever its
// IDs and lines hold, and a bundle whose IDs are not IDs is refused before
// any line is placed.
func TestLinesArePlacedInTimeOfTheBundle(t *testing.T) {
	hostile := func(n int) []byte {
		ids := make([]any, 0, n)
		for i := range n {
			id := "x" + strings.Repeat(" for x", i)
			ids = append(ids, map[string]any{"id": id, "appId": "x", "displayName": "a", "signInAudience": "AzureADMyOrg", "credentials": credentialsOf("read", readAtGraphBeta)})
		}
		return testBundle(t, func(b map[string]any) {
			at(b, "applications").(map[string]any)["items"] = ids
			b["limits"] = []any{strings.Repeat("for x ", n*n/2) + "."}
		})
	}
	named := func(n int) []byte {
		apps, limits, refused := []any{}, []any{}, []any{}
		for i := range n {
			id, appID := fmt.Sprintf("a1000000-0000-4000-8000-%012x", i), fmt.Sprintf("a2000000-0000-4000-8000-%012x", i)
			apps = append(apps, map[string]any{"id": id, "appId": appID, "displayName": "a", "signInAudience": "AzureADMyOrg", "credentials": credentialsOf("partial", readAtGraphBeta)})
			limits = append(limits, "GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials for "+id+" was still paging after 10 pages; "+strings.Repeat("/subscriptions/", 8)+strings.Repeat("graph.microsoft.com/", 4)+strings.Repeat("a1000000-", 8))
			refused = append(refused, map[string]any{"call": "GET x", "on": id, "code": "X", "message": id})
		}
		return testBundle(t, func(b map[string]any) {
			at(b, "applications").(map[string]any)["items"] = apps
			b["limits"], b["refused"] = limits, refused
		})
	}
	for name, c := range map[string]struct {
		of   func(int) []byte
		n    int
		read bool
	}{"IDs that are not IDs": {hostile, 300, false}, "a line on every door": {named, 1500, true}} {
		fastest := func(n int) (time.Duration, int) {
			raw, best := c.of(n), time.Hour
			for range 3 {
				start := time.Now()
				if _, err := ReadAzureBundle(raw); (err == nil) != c.read {
					t.Fatalf("%s: read with %v", name, err)
				}
				best = min(best, time.Since(start))
			}
			return best, len(raw)
		}
		one, small := fastest(c.n)
		three, large := fastest(3 * c.n)
		took, grew := float64(three)/float64(one), float64(large)/float64(small)
		if took > 2*grew {
			t.Errorf("%s: %d bytes took %s and %d took %s, %.1f times as long for %.1f times the bytes", name, large, three.Round(time.Microsecond), small, one.Round(time.Microsecond), took, grew)
		}
		t.Logf("%s: %d bytes took %s and %d took %s", name, large, three.Round(time.Microsecond), small, one.Round(time.Microsecond))
	}
}

// TestLighthouseNotReadWholeIsSaid: a subscription whose delegations a line
// says were not read, or whose own members do not say they were, says that
// they are not known, and one where no group could be delegated says
// nothing.
func TestLighthouseNotReadWholeIsSaid(t *testing.T) {
	const (
		definitions = "GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.ManagedServices/registrationDefinitions"
		assignments = "GET management.azure.com/{scope}/providers/Microsoft.ManagedServices/registrationAssignments"
		groups      = "GET management.azure.com/subscriptions/{subscriptionId}/resourcegroups"
	)
	none := delegationsListed("read", "read", 0)
	sub := func(change func(map[string]any)) func(map[string]any) {
		return func(b map[string]any) { change(firstSubscription(b)) }
	}
	group := func(change func(map[string]any)) func(map[string]any) {
		return sub(func(s map[string]any) { change(s["resource_groups"].(map[string]any)) })
	}
	refusal := func(call, on string) func(map[string]any) {
		return func(b map[string]any) {
			b["refused"] = []any{map[string]any{"call": call, "on": on, "code": "X", "message": "no"}}
		}
	}
	limit := func(line string) func(map[string]any) {
		return func(b map[string]any) { b["limits"] = []any{line} }
	}
	for name, c := range map[string]struct {
		edit func(map[string]any)
		says string
	}{
		"none to delegate":                                        {group(func(g map[string]any) { g["not_asked"], g["read_whole"] = 5, 0 }), ""},
		"the definitions cut":                                     {limit(definitions + " for " + testSubA + " was still paging after 9 pages"), "its list of registration definitions was read in part"},
		"the definitions cut, in any shape":                       {limit("the registration definitions of " + strings.ToUpper(testSubA) + ", cut"), ""},
		"the definitions refused, by an upper-case subscription":  {refusal(definitions, strings.ToUpper(testSubA)), "its list of registration definitions was refused"},
		"the assignments refused at the subscription, upper-case": {refusal(assignments, strings.ToUpper("/subscriptions/"+testSubA)), "its list of registration assignments was refused"},
		"the assignments refused under a resource group":          {refusal(assignments, "/subscriptions/"+testSubA+"/resourceGroups/data"), "the registration assignments of a resource group of it were not read whole"},
		"the assignments cut under a resource group, upper-case":  {limit(assignments + " for " + strings.ToUpper("/subscriptions/"+testSubA+"/resourceGroups/data") + " named its next page"), "the registration assignments of a resource group of it were not read whole"},
		"the resource groups cut":                                 {limit(groups + " for " + testSubA + " answered 981 resource groups"), "its list of resource groups was read in part"},
		"a call of the definitions that names no subscription":    {refusal(definitions, ""), "its list of registration definitions was refused"},
		"how many groups were read whole absent":                  {group(func(g map[string]any) { delete(g, "read_whole") }), "how many of its resource groups had their registration assignments read whole is not said"},
		"the managing tenants absent":                             {sub(func(s map[string]any) { delete(s, "managedByTenants") }), "this bundle holds no list of the tenants that manage it"},
		"the managing tenants null":                               {sub(func(s map[string]any) { s["managedByTenants"] = nil }), "this bundle holds no list of the tenants that manage it"},
	} {
		raw := testBundle(t, applyEach(none, c.edit))
		if strings.HasSuffix(name, "in any shape") {
			if _, err := ReadAzureBundle(raw); err == nil {
				t.Errorf("%s: the bundle is read", name)
			}
			continue
		}
		said := subscriptionSentences(t, raw)
		switch {
		case c.says == "" && len(said) > 0:
			t.Errorf("%s: says %q", name, said[0].Sentence)
		case c.says != "" && (len(said) != 1 || !strings.Contains(said[0].Sentence, "were not read whole and are not counted in any answer here: ") || !strings.Contains(said[0].Sentence, c.says)):
			t.Errorf("%s: says %+v; want %q", name, said, c.says)
		}
	}
	for name, entry := range map[string]any{
		"words": map[string]any{"tenantId": "x. Nobody outside your company can sign in here\nand"}, "empty": map[string]any{"tenantId": ""}, "missing": map[string]any{},
	} {
		raw := testBundle(t, applyEach(none, sub(func(s map[string]any) { s["managedByTenants"] = []any{entry} })))
		if _, err := ReadAzureBundle(raw); err == nil || !strings.Contains(err.Error(), "is not an Entra tenant ID, which is a GUID") {
			t.Errorf("a managing tenant %s is read: %v", name, err)
		}
	}
}

// TestEveryCallTheCollectorNamesIsPlaced: the calls the engine places lines
// by are the calls the collector's source names, every one and no other.
func TestEveryCallTheCollectorNamesIsPlaced(t *testing.T) {
	sources, err := filepath.Glob(filepath.Join("..", "collect", "azure", "*.go"))
	if err != nil || len(sources) == 0 {
		t.Fatalf("%d files of the collector's, %v", len(sources), err)
	}
	var named, placed []string
	for _, path := range sources {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?m)^\tcall\w+ += "GET " \+ (\w+) \+ "([^"]+)"$`).FindAllStringSubmatch(string(raw), -1) {
			named = append(named, "GET "+map[string]string{"graphHost": "graph.microsoft.com", "armHost": "management.azure.com"}[m[1]]+m[2])
		}
	}
	for _, c := range azureCalls {
		placed = append(placed, c.call)
	}
	slices.Sort(named)
	slices.Sort(placed)
	if len(named) == 0 || !slices.Equal(named, placed) {
		t.Errorf("the collector names\n%s\nand the engine places\n%s", strings.Join(named, "\n"), strings.Join(placed, "\n"))
	}
}

// TestAListBesideAMemberItsListNeverHoldsIsRefused: what cloudarq-collect
// azure writes beside a list is its status, and for a few its counts or
// where it was read; a list that holds its own error, or says itself not
// complete, or holds anything else beside a status that says read, says two
// things, and one that is empty is never nobody.
func TestAListBesideAMemberItsListNeverHoldsIsRefused(t *testing.T) {
	bundle := func(edit func(map[string]any)) []byte {
		return testBundle(t, applyEach(
			blueprintsListed("read"), agentIdentitiesListed("read"),
			principalsListed("read", testVendorOf("5a000000-0000-4000-8000-0000000000a1", "5b000000-0000-4000-8000-0000000000b1", nil)),
			delegationsListed("read", "read", 0), edit))
	}
	if _, err := ReadAzureBundle(bundle(func(map[string]any) {})); err != nil {
		t.Fatalf("the bundle every case starts from is refused: %v", err)
	}
	lists := map[string][]any{
		"applications":                                           {"applications"},
		"applications.items[0].credentials":                      {"applications", "items", 0, "credentials"},
		"agent_identity_blueprints":                              {"agent_identity_blueprints"},
		"agent_identities":                                       {"agent_identities"},
		"service_principals":                                     {"service_principals"},
		"service_principals.vendors[0].app_role_assignments":     {"service_principals", "vendors", 0, "app_role_assignments"},
		"service_principals.vendors[0].oauth2_permission_grants": {"service_principals", "vendors", 0, "oauth2_permission_grants"},
		"resource_principals[0]":                                 {"resource_principals", 0},
		"subscriptions":                                          {"subscriptions"},
		"subscriptions.items[0].identities":                      {"subscriptions", "items", 0, "identities"},
		"subscriptions.items[0].identities.items[0].credentials": {"subscriptions", "items", 0, "identities", "items", 0, "credentials"},
		"subscriptions.items[0].registration_definitions":        {"subscriptions", "items", 0, "registration_definitions"},
		"subscriptions.items[0].registration_assignments":        {"subscriptions", "items", 0, "registration_assignments"},
		"subscriptions.items[0].resource_groups":                 {"subscriptions", "items", 0, "resource_groups"},
	}
	for said, path := range lists {
		for member, value := range map[string]any{
			"error": "denied", "errors": []any{}, "complete": false, "truncated": true, "hasMore": true, "skipToken": "x", "refused": nil,
			"nextLink": nil, "@odata.count": len(itemsOf(at(decoded(t, bundle(func(map[string]any) {})), path...))), "@odata.context": "https://graph.microsoft.com/beta/$metadata",
			"\u202eeno\n": 1,
		} {
			for _, emptied := range []bool{false, true} {
				raw := bundle(func(b map[string]any) {
					list := at(b, path...).(map[string]any)
					if _, ok := list["items"]; ok && emptied {
						list["items"] = []any{}
					}
					list[member] = value
				})
				if member == "@odata.count" && emptied {
					continue
				}
				b, err := ReadAzureBundle(raw)
				want := "the bundle's " + said + " holds the member " + strconv.QuoteToASCII(member) + ", which cloudarq-collect azure does not write"
				if err == nil || !strings.HasPrefix(err.Error(), want) {
					t.Errorf("%s beside %q, emptied %t: refused with %v, %d doors; want %q", said, member, emptied, err, len(b.Doors), want)
				}
			}
		}
	}
}

func decoded(t testing.TB, raw []byte) (b map[string]any) {
	t.Helper()
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

// itemsOf is what a list of the bundle holds.
func itemsOf(list any) []any {
	for _, name := range []string{"items", "vendors"} {
		if items, ok := list.(map[string]any)[name].([]any); ok {
			return items
		}
	}
	return nil
}

// TestAnIDThatIsNotOneIsRefusedBeforeAnyLineIsPlaced: the IDs a line is
// placed by are the bundle's own, so one that is not an ID, or is held
// twice, refuses the bundle before any line is looked for in it, whatever
// the lines say of the bundle's lists.
func TestAnIDThatIsNotOneIsRefusedBeforeAnyLineIsPlaced(t *testing.T) {
	contradicted := func(b map[string]any) {
		b["limits"] = []any{callApplications + ": stopped after 5 pages"}
	}
	identity := func(b map[string]any) map[string]any {
		return at(b, "subscriptions", "items", 0, "identities", "items", 0).(map[string]any)
	}
	for says, edit := range map[string]func(map[string]any){
		`the application ID "x for x" is not a GUID, and the engine reads a bundle whose every application ID is one`:                                                                                                              func(b map[string]any) { firstApp(b)["id"] = "x for x" },
		`the application "` + testAppA + `" has the appId "x x", which is not a GUID, and the engine reads a bundle whose every appId is one`:                                                                                      func(b map[string]any) { firstApp(b)["appId"] = "x x" },
		`the application "` + testAppA + `" appears twice in this bundle`:                                                                                                                                                          func(b map[string]any) { secondApp(b)["id"] = testAppA },
		`the subscription ID "x" is not a GUID, and the engine reads a bundle whose every subscription ID is one`:                                                                                                                  func(b map[string]any) { firstSubscription(b)["subscriptionId"] = "x" },
		`the managed identity "/subscriptions/x y" is not named by a user-assigned identity's resource ID, /subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}`: func(b map[string]any) { identity(b)["id"] = "/subscriptions/x y" },
	} {
		for _, lines := range []func(map[string]any){func(map[string]any) {}, contradicted} {
			if _, err := ReadAzureBundle(testBundle(t, applyEach(edit, lines))); err == nil || err.Error() != says {
				t.Errorf("refused with %v; want %q", err, says)
			}
		}
	}
}

// TestALineAgainstAListSaysWhichLineAndWhatToDo: a collector newer than the
// engine can write a line beside a list it read whole, in words this engine
// places as the list's own; the bundle is refused all the same, and the
// refusal names the line and says to upgrade.
func TestALineAgainstAListSaysWhichLineAndWhatToDo(t *testing.T) {
	const todo = "; if a newer cloudarq-collect wrote it, upgrade cloudarq and read it again"
	limit := callApplicationCredentials + " for " + testAppA + " answered in 3 pages"
	for says, edit := range map[string]func(map[string]any){
		"hold one of its own call, " + callApplications + ": " + strconv.Quote(callApplications+" answered at 12:00"): func(b map[string]any) {
			b["limits"] = []any{callApplications + " answered at 12:00"}
		},
		"hold one of its own call, " + callApplicationCredentials + ": " + strconv.Quote(limit): func(b map[string]any) { b["limits"] = []any{limit} },
		"hold one that may be its own, " + strconv.Quote("see "+testAppA):                       func(b map[string]any) { b["limits"] = []any{"see " + testAppA} },
		"hold one of its own call, " + callApplicationCredentials + ": " + strconv.Quote(callApplicationCredentials+" "+testAppA+" Slow"): func(b map[string]any) {
			b["refused"] = []any{map[string]any{"call": callApplicationCredentials, "on": testAppA, "code": "Slow", "message": "m"}}
		},
		"hold one that may be its own, " + strconv.Quote("GET x "+testAppA+" Slow"): func(b map[string]any) {
			b["refused"] = []any{map[string]any{"call": "GET x", "on": testAppA, "code": "Slow", "message": "m"}}
		},
	} {
		if _, err := ReadAzureBundle(testBundle(t, edit)); err == nil || !strings.Contains(err.Error(), says+", so whether it was read") || !strings.HasSuffix(err.Error(), todo) {
			t.Errorf("refused with %v; want %q and %q", err, says, todo)
		}
	}
}
