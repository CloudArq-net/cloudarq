package report

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const oktaARN = "arn:aws:iam::" + bundleAccount + ":saml-provider/Okta"

func keyOf(digit string) string { return "sha256:" + strings.Repeat(digit, 64) }

// oktaProvider is a provider as the collector writes one whose keys it read,
// with member set to value, or taken out where value is nil.
func oktaProvider(member string, value any) map[string]any {
	p := map[string]any{
		"Arn": oktaARN, "entity_id": "http://www.okta.com/exk1", "sign_in_host": "acme.okta.com",
		"keys": []any{keyOf("1"), keyOf("a")},
	}
	if member != "" {
		p[member] = value
	}
	if value == nil {
		delete(p, member)
	}
	return p
}

func providersSaid(t *testing.T, listed ...any) (any, bool, string) {
	t.Helper()
	raw := bundleOf(t, func(b map[string]any) {
		b["saml_providers"] = append([]any{}, listed...)
	}, testRole{"deploy", githubTrust})
	return providersIn(t, Findings(raw, nil, "cloudarq test"))
}

func providersIn(t *testing.T, findings []byte) (any, bool, string) {
	t.Helper()
	var read map[string]any
	if err := json.Unmarshal(findings, &read); err != nil {
		t.Fatalf("%v:\n%s", err, findings)
	}
	said, is := read["saml_providers"]
	why, _ := read["error"].(string)
	return said, is, why
}

// The findings pass on who the account's sign-in providers are, as the bundle
// holds them, and say nothing where the bundle does not: a reader takes no
// list for one not read, and an empty one for an account with none.
func TestTheFindingsPassOnTheKeysOfEachProvider(t *testing.T) {
	entra := map[string]any{"Arn": "arn:aws:iam::" + bundleAccount + ":saml-provider/team/Entra",
		"keys_not_read": "AWS refused iam:GetSAMLProvider with the code arn:aws:iam::" + bundleAccount + ":user/dana"}
	hostless := oktaProvider("other_keys", []any{"descriptor:" + keyOf("2"), "encryption:" + keyOf("2"), "signature:" + keyOf("0")})
	delete(hostless, "sign_in_host")
	hostless["Arn"] = "arn:aws:iam::" + bundleAccount + ":saml-provider/Ping"
	said, _, why := providersSaid(t, oktaProvider("", ""), entra, hostless)
	want := []any{
		map[string]any{"arn": oktaARN, "entity_id": "http://www.okta.com/exk1", "sign_in_host": "acme.okta.com", "keys": []any{keyOf("1"), keyOf("a")}},
		map[string]any{"arn": entra["Arn"], "keys_not_read": "AWS refused iam:GetSAMLProvider with the code arn:aws:iam::" + bundleAccount + ":user/(removed)"},
		map[string]any{"arn": hostless["Arn"], "entity_id": "http://www.okta.com/exk1", "keys": []any{keyOf("1"), keyOf("a")}, "other_keys": hostless["other_keys"]},
	}
	if !reflect.DeepEqual(said, want) {
		t.Fatalf("said %v (%s)\nwant %v", said, why, want)
	}
	if said, _, why := providersSaid(t); !reflect.DeepEqual(said, []any{}) {
		t.Fatalf("an account with no provider: %v (%s)", said, why)
	}
	raw := bundleOf(t, nil, testRole{"deploy", githubTrust})
	if said, is, why := providersIn(t, Findings(raw, nil, "cloudarq test")); is || why != "" {
		t.Fatalf("a bundle that says nothing of providers: %v (%s)", said, why)
	}
}

// A key in the findings carries a person's answer from one account to another,
// so nothing the collector never writes is taken for one.
func TestAProviderTheCollectorNeverWritesRefusesTheBundle(t *testing.T) {
	many := []any{}
	for i := range 33 {
		many = append(many, "sha256:"+strings.Repeat("0", 62)+string("0123456789abcdef"[i/16])+string("0123456789abcdef"[i%16]))
	}
	if said, _, why := providersSaid(t, oktaProvider("keys", many[:32])); why != "" {
		t.Fatalf("32 keys: %v (%s)", said, why)
	}
	for name, listed := range map[string][]any{
		"no ARN":                      {oktaProvider("Arn", nil)},
		"another account's":           {oktaProvider("Arn", "arn:aws:iam::999999999999:saml-provider/Okta")},
		"an ARN of no provider":       {oktaProvider("Arn", "arn:aws:iam::"+bundleAccount+":saml-provider/")},
		"an OIDC provider's":          {oktaProvider("Arn", "arn:aws:iam::"+bundleAccount+":oidc-provider/x")},
		"one twice":                   {oktaProvider("", ""), oktaProvider("keys", []any{keyOf("2")})},
		"neither keys nor why":        {oktaProvider("keys", nil)},
		"an empty list of keys":       {oktaProvider("keys", []any{})},
		"keys and why not":            {oktaProvider("keys_not_read", "x")},
		"what it says beside why not": {map[string]any{"Arn": oktaARN, "entity_id": "x", "keys_not_read": "x"}},
		"a host beside why not":       {map[string]any{"Arn": oktaARN, "sign_in_host": "x", "keys_not_read": "x"}},
		"no entity ID":                {oktaProvider("entity_id", nil)},
		"an empty entity ID":          {oktaProvider("entity_id", "")},
		"a long entity ID":            {oktaProvider("entity_id", strings.Repeat("e", 1025))},
		"an address for a host":       {oktaProvider("sign_in_host", "https://acme.okta.com/")},
		"a host in capitals":          {oktaProvider("sign_in_host", "ACME.okta.com")},
		"an empty host":               {oktaProvider("sign_in_host", "")},
		"more keys than are read":     {oktaProvider("keys", many)},
		"a key twice":                 {oktaProvider("keys", []any{keyOf("1"), keyOf("1")})},
		"keys out of order":           {oktaProvider("keys", []any{keyOf("2"), keyOf("1")})},
		"another hash":                {oktaProvider("keys", []any{"sha1:" + strings.Repeat("1", 64)})},
		"a short key":                 {oktaProvider("keys", []any{keyOf("1")[:70]})},
		"a long key":                  {oktaProvider("keys", []any{keyOf("1") + "1"})},
		"a key in capitals":           {oktaProvider("keys", []any{keyOf("A")})},
		"a key with its place":        {oktaProvider("keys", []any{"signature:" + keyOf("1")})},
		"an empty list of others":     {oktaProvider("other_keys", []any{})},
		"another with no place":       {oktaProvider("other_keys", []any{keyOf("2")})},
		"another in no known place":   {oktaProvider("other_keys", []any{"signing:" + keyOf("2")})},
		"others out of order":         {oktaProvider("other_keys", []any{"signature:" + keyOf("2"), "encryption:" + keyOf("2")})},
		"another twice":               {oktaProvider("other_keys", []any{"signature:" + keyOf("2"), "signature:" + keyOf("2")})},
		"another that signs too":      {oktaProvider("other_keys", []any{"signature:" + keyOf("1")})},
		"too many with the others":    {map[string]any{"Arn": oktaARN, "entity_id": "x", "keys": many[:32], "other_keys": []any{"signature:" + keyOf("2")}}},
		"others beside why not":       {map[string]any{"Arn": oktaARN, "other_keys": []any{"signature:" + keyOf("2")}, "keys_not_read": "x"}},
	} {
		t.Run(name, func(t *testing.T) {
			said, is, why := providersSaid(t, listed...)
			if is || !strings.Contains(why, "is not as cloudarq-collect wrote it") {
				t.Fatalf("said %v (%s)", said, why)
			}
		})
	}
	raw := bundleOf(t, func(b map[string]any) {
		b["saml_providers"] = []any{}
		b["refused"] = []any{map[string]any{"call": "iam:ListSAMLProviders", "code": "AccessDenied", "message": "no"}}
	}, testRole{"deploy", githubTrust})
	if said, is, why := providersIn(t, Findings(raw, nil, "cloudarq test")); is || !strings.Contains(why, "is not as cloudarq-collect wrote it") {
		t.Fatalf("a list beside its own refusal: %v (%s)", said, why)
	}
}

// Which providers an account has, and their keys, change nothing of who can
// get in: every role's answer is the one without them.
func TestAProvidersKeysMoveNoAnswer(t *testing.T) {
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + oktaARN + `"},"Action":"sts:AssumeRoleWithSAML","Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}]}`
	roles := func(edit func(map[string]any)) any {
		var read map[string]any
		if err := json.Unmarshal(Findings(bundleOf(t, edit, testRole{"people", trust}), nil, "cloudarq test"), &read); err != nil {
			t.Fatal(err)
		}
		return read["roles"]
	}
	with := roles(func(b map[string]any) { b["saml_providers"] = []any{oktaProvider("", "")} })
	if without := roles(nil); without == nil || !reflect.DeepEqual(with, without) {
		t.Fatalf("with the provider's keys:\n%v\nwithout:\n%v", with, without)
	}
}
