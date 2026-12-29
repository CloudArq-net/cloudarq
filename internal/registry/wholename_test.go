package registry

import (
	"reflect"
	"strings"
	"testing"

	"github.com/CloudArq-net/issuers/tenancy"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestANameThatIsNotAPlainHostAndPathIsNoPlatforms: every issuer the census
// records, with every placeholder filled, is read alike with a scheme at its
// start and one slash at its end; and written any other way it is an issuer
// nobody surveyed, neither the platform nor a tenant of it. The name is asked
// as a parser asks it, by the key the parser files a grant under, and as a
// caller may, by the text itself.
func TestANameThatIsNotAPlainHostAndPathIsNoPlatforms(t *testing.T) {
	facts := func(name string) []ring.Facts {
		asked, _ := Facts(trust.IssuerRef(name))
		key, ok := trust.NormaliseIssuer(name)
		if !ok {
			return []ring.Facts{asked}
		}
		filed, _ := Facts(key)
		return []ring.Facts{asked, filed}
	}
	entries := 0
	for _, e := range tenancy.All() {
		bare := strings.TrimSuffix(strings.TrimPrefix(instance(e), "https://"), "/")
		surveyed, names := Facts(trust.IssuerRef("https://" + bare))
		if names.Entry != e.Name || surveyed.IssuerKind == ring.NotSurveyed {
			t.Fatalf("%s: %q is read as %+v", e.Name, bare, names)
		}
		entries++
		host, path, _ := strings.Cut(bare, "/")
		for _, name := range []string{bare, bare + "/", "https://" + bare + "/", "HTTPS://" + strings.ToUpper(host) + strings.TrimPrefix(bare, host), "http://" + bare} {
			for _, f := range facts(name) {
				if !reflect.DeepEqual(f, surveyed) {
					t.Errorf("%s: %q is not read as %q is", e.Name, name, bare)
				}
			}
		}
		for _, name := range []string{
			bare + "//", bare + "///", "https://" + bare + "//", "https://" + bare + "///",
			"idp.example.com/x://" + bare, "https://idp.example.com/x://" + bare, "idp.example.com://" + bare, "idp.example.com?://" + bare,
			"https://https://" + bare, "http://https://" + bare, "https://http://" + bare,
			"ai://" + bare, "idp://" + bare, "localhost://" + bare, "ftp://" + bare, "https://ai://" + bare,
			"://" + bare, "https://://" + bare, "//" + bare, "https:////" + bare, "/x://" + bare,
			bare + "?a=b", bare + "/?a=b", bare + "#f", "me@" + bare, host + ":443" + strings.TrimPrefix(bare, host), host + "./" + path,
			host + "//" + path,
		} {
			for _, f := range facts(name) {
				if !reflect.DeepEqual(f, ring.Facts{}) {
					t.Errorf("%s: %q is read as a surveyed issuer: %+v", e.Name, name, f)
				}
			}
		}
	}
	if entries < 25 {
		t.Fatalf("%d entries", entries)
	}
}

// TestTheKeysOfANameThatIsNotPlainAreNotKnown: what AWS documents of a
// provider's condition keys is said of the provider it names, and not of a
// name that holds the provider's after another host, or that ends in two
// slashes.
func TestTheKeysOfANameThatIsNotPlainAreNotKnown(t *testing.T) {
	const host = "token.actions.githubusercontent.com"
	for name, want := range map[string]bool{
		host: true, host + "/": true, "https://" + host: true,
		host + "//": false, host + "///": false, "idp.example.com/x://" + host: false, "idp.example.com://" + host: false, "ai://" + host: false, "://" + host: false,
	} {
		issuer, ok := aws.ProviderIssuer(name)
		if !ok {
			t.Fatalf("%q names no provider", name)
		}
		if _, known := AWSDocumentsConditionKey(issuer, "sub"); known != want {
			t.Errorf("%q: the keys of its tokens are known: %v, want %v", name, known, want)
		}
		if _, known := AWSRequiredConditionKeys(issuer); known != want {
			t.Errorf("%q: the keys AWS requires are known: %v, want %v", name, known, want)
		}
	}
}
