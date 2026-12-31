package terraform

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// planWith is a plan of the changes given.
func planWith(changes ...string) []byte {
	return []byte(`{"format_version":"1.2","complete":true,"errored":false,"resource_changes":[` + strings.Join(changes, ",") + `]}`)
}

func changeOf(typ, actions, sides string) string {
	return `{"address":"` + typ + `.x","mode":"managed","type":"` + typ + `","change":{"actions":[` + actions + `],` + sides + `}}`
}

func TestBothSidesOfARole(t *testing.T) {
	const arn = `"arn":"arn:aws:iam::111122223333:role/x"`
	none := TrustPolicy{None: true}
	for _, c := range []struct {
		name, change string
		want         RoleChange
	}{
		{"made", changeOf(roleType, `"create"`, `"before":null,"after":{"assume_role_policy":"P"}`), RoleChange{Before: none, After: TrustPolicy{Policy: "P"}}},
		{"changed", changeOf(roleType, `"update"`, `"before":{`+arn+`,"assume_role_policy":"P"},"after":{"assume_role_policy":"Q"}`),
			RoleChange{Account: "111122223333", Before: TrustPolicy{Policy: "P"}, After: TrustPolicy{Policy: "Q"}}},
		{"replaced", changeOf(roleType, `"create","delete"`, `"before":{"assume_role_policy":"P"},"after":{"assume_role_policy":"Q"}`), RoleChange{Before: TrustPolicy{Policy: "P"}, After: TrustPolicy{Policy: "Q"}}},
		{"replaced under another name", changeOf(roleType, `"delete","create"`, `"before":{"name":"a","assume_role_policy":"P"},"after":{"name":"b","assume_role_policy":"P"}`), RoleChange{Was: "a", Becomes: "b", Before: TrustPolicy{Policy: "P"}, After: TrustPolicy{Policy: "P"}}},
		{"replaced under a name marked as sensitive", changeOf(roleType, `"delete","create"`, `"before":{"name":"a","assume_role_policy":"P"},"before_sensitive":{"name":true},"after":{"name":"b","assume_role_policy":"P"}`), RoleChange{Before: TrustPolicy{Policy: "P"}, After: TrustPolicy{Policy: "P"}}},
		{"deleted", changeOf(roleType, `"delete"`, `"before":{"assume_role_policy":"P"},"after":null`), RoleChange{Before: TrustPolicy{Policy: "P"}, After: none}},
		{"forgotten", changeOf(roleType, `"forget"`, `"before":{"assume_role_policy":"P"},"after":null`), RoleChange{Forgotten: true, Before: TrustPolicy{Policy: "P"}, After: TrustPolicy{Policy: "P"}}},
		{"sensitive on one side", changeOf(roleType, `"update"`, `"before":{"assume_role_policy":"P"},"before_sensitive":{"assume_role_policy":true},"after":{"assume_role_policy":"Q"},"after_sensitive":{}`),
			RoleChange{Before: TrustPolicy{Policy: "P", Sensitive: true}, After: TrustPolicy{Policy: "Q"}}},
		{"sensitive whole", changeOf(roleType, `"create"`, `"before":null,"after":{"assume_role_policy":"Q"},"after_sensitive":true`), RoleChange{Before: none, After: TrustPolicy{Policy: "Q", Sensitive: true}}},
		{"known only after apply", changeOf(roleType, `"create"`, `"before":null,"after":{},"after_unknown":{"assume_role_policy":true},"after_sensitive":{"assume_role_policy":true}`),
			RoleChange{Before: none, After: TrustPolicy{Unread: "Its policy is known only after apply.", AfterApply: true, Sensitive: true}}},
		{"no policy", changeOf(roleType, `"create"`, `"before":null,"after":{"assume_role_policy":null}`), RoleChange{Before: none, After: TrustPolicy{Unread: "The plan holds no trust policy for it."}}},
		{"no text", changeOf(roleType, `"create"`, `"before":null,"after":{"assume_role_policy":{"a":1}}`), RoleChange{Before: none, After: TrustPolicy{Unread: "What the plan holds in place of its trust policy isn't text."}}},
		{"an action not known", changeOf(roleType, `"update","abandon"`, `"before":null,"after":{"assume_role_policy":"P"}`), RoleChange{Before: none, After: TrustPolicy{Unread: "The plan does something to it that this version doesn't know."}}},
		{"no action", changeOf(roleType, ``, `"before":null,"after":{"assume_role_policy":"P"}`), RoleChange{Before: none, After: TrustPolicy{Unread: "The plan does something to it that this version doesn't know."}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := ParseChanges(planWith(c.change))
			c.want.Address = "aws_iam_role.x"
			if err != nil || got.Resources != 1 || len(got.Roles) != 1 || !reflect.DeepEqual(got.Roles[0], c.want) {
				t.Errorf("%+v, %v\nwant one role, %+v", got, err, c.want)
			}
		})
	}
}

func TestWhatAProvidersTrustRestsOn(t *testing.T) {
	const oidc, saml = "aws_iam_openid_connect_provider", "aws_iam_saml_provider"
	for _, c := range []struct {
		name, change string
		want         []ProviderChange
	}{
		{"new", changeOf(oidc, `"create"`, `"before":null,"after":{"url":"https://a.example/b/"}`), []ProviderChange{{Address: oidc + ".x", New: true, Makes: "oidc-provider/a.example/b"}}},
		{"new, by a name", changeOf(saml, `"create"`, `"before":null,"after":{"name":"idp"}`), []ProviderChange{{Address: saml + ".x", New: true, Makes: "saml-provider/idp"}}},
		{"new, its address after apply", changeOf(oidc, `"create"`, `"before":null,"after":{},"after_unknown":{"url":true}`), []ProviderChange{{Address: oidc + ".x", New: true, MakesUnread: "address"}}},
		{"new, and the plan holds no address", changeOf(oidc, `"create"`, `"before":null,"after":{}`), []ProviderChange{{Address: oidc + ".x", New: true, MakesUnread: "address"}}},
		{"another name", changeOf(saml, `"delete","create"`, `"before":{"name":"a","saml_metadata_document":"a"},"after":{"name":"b","saml_metadata_document":"a"}`), []ProviderChange{{Address: saml + ".x", Renamed: true, Makes: "saml-provider/b"}}},
		{"another name, after apply", changeOf(saml, `"delete","create"`, `"before":{"name":"a","saml_metadata_document":"a"},"after":{"saml_metadata_document":"a"},"after_unknown":{"name":true}`), []ProviderChange{{Address: saml + ".x", Renamed: true, MakesUnread: "name"}}},
		{"marked as known only after apply, whatever stands there", changeOf(saml, `"delete","create"`, `"before":{"name":"a","saml_metadata_document":"a"},"after":{"name":"a","saml_metadata_document":"a"},"after_unknown":{"name":true}`), []ProviderChange{{Address: saml + ".x", Renamed: true, MakesUnread: "name"}}},
		{"another name and document", changeOf(saml, `"delete","create"`, `"before":{"name":"a","saml_metadata_document":"a"},"after":{"name":"b","saml_metadata_document":"b"}`), []ProviderChange{{Address: saml + ".x", Makes: "saml-provider/b"}}},
		{"deleted", changeOf(oidc, `"delete"`, `"before":{"url":"a"},"after":null`), []ProviderChange{{Address: oidc + ".x", Deleted: true}}},
		{"forgotten", changeOf(oidc, `"forget"`, `"before":{"url":"a"},"after":null`), nil},
		{"untouched", changeOf(oidc, `"no-op"`, `"before":{"url":"a"},"after":{"url":"a"}`), nil},
		{"its tags", changeOf(oidc, `"update"`, `"before":{"url":"a","client_id_list":["b"],"tags":{}},"after":{"url":"https://a","client_id_list":[ "b" ],"tags":{"c":"d"}}`), nil},
		{"its audiences", changeOf(oidc, `"update"`, `"before":{"client_id_list":["b"]},"after":{"client_id_list":["b","c"]}`), []ProviderChange{{Address: oidc + ".x"}}},
		{"its thumbprints alone", changeOf(oidc, `"update"`, `"before":{"thumbprint_list":["b"]},"after":{"thumbprint_list":["c"]}`), []ProviderChange{{Address: oidc + ".x", Thumbprints: true}}},
		{"its thumbprints and its audiences", changeOf(oidc, `"update"`, `"before":{"client_id_list":["b"],"thumbprint_list":["b"]},"after":{"client_id_list":["c"],"thumbprint_list":["c"]}`), []ProviderChange{{Address: oidc + ".x"}}},
		{"its thumbprints, after apply", changeOf(oidc, `"update"`, `"before":{"thumbprint_list":["b"]},"after":{"thumbprint_list":["b"]},"after_unknown":{"thumbprint_list":[true]}`), []ProviderChange{{Address: oidc + ".x", Thumbprints: true}}},
		{"its address", changeOf(oidc, `"delete","create"`, `"before":{"url":"a"},"after":{"url":"https://b"}`), []ProviderChange{{Address: oidc + ".x", Makes: "oidc-provider/b"}}},
		{"its document", changeOf(saml, `"update"`, `"before":{"saml_metadata_document":"a"},"after":{"saml_metadata_document":"b"}`), []ProviderChange{{Address: saml + ".x"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := ParseChanges(planWith(c.change))
			if err != nil || !reflect.DeepEqual(got.Providers, c.want) {
				t.Errorf("%+v, %v, want %+v", got.Providers, err, c.want)
			}
		})
	}
}

// Every type that carries trust is one the comparison reads or one it says it
// doesn't, and a resource the plan leaves alone is only counted.
func TestWhatIsNotCompared(t *testing.T) {
	const sides = `"before":{},"after":{}`
	data := strings.Replace(changeOf("aws_iam_policy_document", `"read"`, `"before":null,"after":{}`), "managed", "data", 1)
	deposed := strings.Replace(changeOf(roleType, `"delete"`, sides), `"mode"`, `"deposed":"d","mode"`, 1)
	got, err := ParseChanges(planWith(changeOf("google_iam_workload_identity_pool_provider", `"update"`, sides), changeOf("awscc_iam_role", `"create"`, sides),
		changeOf("azuread_application_federated_identity_credential", `"no-op"`, sides), changeOf("aws_s3_bucket", `"create"`, sides), data, deposed))
	if err != nil {
		t.Fatal(err)
	}
	var others []string
	for _, r := range got.Others {
		others = append(others, r.Address)
	}
	if want := []string{"awscc_iam_role.x", "google_iam_workload_identity_pool_provider.x"}; !reflect.DeepEqual(others, want) || got.Resources != 4 || len(got.Roles) != 0 {
		t.Errorf("%q of %d resources, want %q of 4", others, got.Resources, want)
	}
}

func TestAPolicyWaitsFor(t *testing.T) {
	const config = `"configuration":{"root_module":{"module_calls":{"ci":{"module":{"resources":[{"address":"aws_iam_role.x","expressions":{"assume_role_policy":{"references":["data.aws_iam_policy_document.trust.json","data.aws_iam_policy_document.trust","var.sub","data.aws_iam_policy_document.trust.id"]}}}]}}}}}`
	change := strings.Replace(changeOf(roleType, `"create"`, `"before":null,"after":{},"after_unknown":{"assume_role_policy":true}`), "aws_iam_role.x", `module.ci[0].aws_iam_role.x`, 1)
	got, err := ParseChanges([]byte(`{"format_version":"1.2","errored":true,"complete":false,"resource_changes":[` + change + `],` + config + `}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"module.ci[0].data.aws_iam_policy_document.trust", "var.sub"}; !reflect.DeepEqual(got.Roles[0].After.WaitsFor, want) {
		t.Errorf("waits for %q, want %q", got.Roles[0].After.WaitsFor, want)
	}
	if !got.Errored || !got.Incomplete {
		t.Errorf("errored %v, incomplete %v; the plan says both", got.Errored, got.Incomplete)
	}
}

func TestChangesComeInTheOrderOfTheirAddresses(t *testing.T) {
	var changes []string
	for _, typ := range []string{roleType, "aws_iam_saml_provider"} {
		c := changeOf(typ, `"create"`, `"before":null,"after":{"assume_role_policy":"P"}`)
		changes = append(changes, strings.Replace(c, typ+".x", typ+".z", 1), c)
	}
	got, err := ParseChanges(planWith(changes...))
	if err != nil || len(got.Roles) != 2 || got.Roles[0].Address != "aws_iam_role.x" || len(got.Providers) != 2 || got.Providers[0].Address != "aws_iam_saml_provider.x" {
		t.Errorf("%+v, %v; want each two by address", got, err)
	}
}

func TestChangesAreOfAPlan(t *testing.T) {
	if _, err := ParseChanges([]byte(`{"format_version":"1.0","values":{}}`)); err == nil {
		t.Error("a state is read as a plan")
	}
}

// Every plan the corpus holds is read, and each of its roles has an address.
func TestChangesOfTheCorpus(t *testing.T) {
	plans, _ := filepath.Glob("../../../testdata/terraform/*/plan.json")
	if len(plans) == 0 {
		t.Fatal("no plan in the corpus")
	}
	for _, path := range plans {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		changes, err := ParseChanges(raw)
		if _, whole := ParsePlan(raw, ""); (err == nil) != (whole == nil) {
			t.Errorf("%s: %v, where ParsePlan says %v", path, err, whole)
		}
		for _, r := range changes.Roles {
			if r.Address == "" {
				t.Errorf("%s: a role with no address", path)
			}
		}
	}
}
