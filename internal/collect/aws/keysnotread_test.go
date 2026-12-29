package aws

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// kind is what a provider with no keys tells whoever kept its keys from an
// earlier read, and so what they may still say of it.
type kind string

const (
	// its document was not seen, so what was known of it stands
	notSeen kind = "not seen"
	// IAM holds the provider no more, so nothing of it stands
	gone kind = "gone"
	// its document was seen and gives no key, so it is not known to be the one
	// read before
	noKeyInIt kind = "no key in it"
)

// kindOf reads a reason's kind from its words, as a reader of the bundle does,
// who has nothing else to read it from. It knows each way a document was not
// seen, and that a provider is gone; whatever else is said is of a document
// that was seen, so a reason it was never told of keeps nothing standing.
func kindOf(reason string) kind {
	switch reason {
	case "iam:GetSAMLProvider was not answered",
		"the run ended before iam:GetSAMLProvider was asked of this provider",
		"iam:GetSAMLProvider failed for 10 providers in a row before this one, so it was not asked of this provider":
		return notSeen
	case "IAM no longer held this provider when iam:GetSAMLProvider was asked of it":
		return gone
	}
	if strings.HasPrefix(reason, "AWS refused iam:GetSAMLProvider with the code ") {
		return notSeen
	}
	return noKeyInIt
}

// Every reason a provider has no keys says of which kind it is, in words a
// reader can tell apart, and each reason of two words or more that providers.go
// or metadata.go writes is met here: one written there after these is red until
// a provider meets it and its kind is said.
func TestEveryReasonAProviderHasNoKeysIsOfTheKindItsWordsSay(t *testing.T) {
	okta, another := newSigner(t), newSigner(t)
	good := keyDescriptor("signing", okta.certificate())
	document := func(text string) func() (int, string) {
		return func() (int, string) { return providerXML(text) }
	}
	refusedWith := func(status int, code string) func() (int, string) {
		return func() (int, string) { return status, refusedXML(code, "not said") }
	}
	refused := refusedWith(403, "AccessDenied")
	many := ""
	for range mostKeys + 1 {
		many += keyDescriptor("signing", newSigner(t).certificate())
	}
	type met struct {
		answer func() (int, string)
		kind   kind
	}
	var said []string
	for name, c := range map[string]struct {
		met []met
		// endsAt is the provider whose call the run ends in, -1 for none.
		endsAt int
	}{
		"each on its own": {[]met{
			{refused, notSeen},
			{func() (int, string) { return 200, "<GetSAMLProviderResponse><" }, notSeen},
			{document(""), notSeen},
			// AWS's other refusals of this call, and another of NoSuchEntity's
			// status, leave the provider standing
			{refusedWith(400, "InvalidInput"), notSeen},
			{refusedWith(500, "ServiceFailure"), notSeen},
			{refusedWith(404, "UnknownOperation"), notSeen},
			{refusedWith(404, "NoSuchEntity"), gone},
			{document("{}"), noKeyInIt},
			{document(metadata(signOn)), noKeyInIt},
			{document(metadata(good + `<x>` + good + `</x>`)), noKeyInIt},
			{document(metadata(keyDescriptor("signing", okta.certificate(), another.certificate()))), noKeyInIt},
			{document(metadata(many)), noKeyInIt},
			{document(strings.Replace(metadata(good), oktaEntity, "mailto:dana@acme.example", 1)), noKeyInIt},
		}, -1},
		"refused until it is asked no more": {slices.Repeat([]met{{refused, notSeen}}, mostRefused+1), -1},
		"the run's end":                     {slices.Repeat([]met{{document(metadata(good)), notSeen}}, 2), 0},
	} {
		s := standing(t)
		run, end := context.WithCancel(context.Background())
		defer end()
		var names []string
		for i := range c.met {
			names = append(names, fmt.Sprintf("p%02d", i))
		}
		s.providers = func() (int, string) { return providersXML(names...) }
		s.provider = func(arn string) (int, string) {
			i := slices.Index(names, strings.TrimPrefix(arn, providerARN("")))
			if i == c.endsAt {
				end()
			}
			return c.met[i].answer()
		}
		bundle, err := reader(s, nil).Collect(run)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bundle.SAMLProviders == nil || len(*bundle.SAMLProviders) != len(c.met) {
			t.Fatalf("%s: %d providers listed, and the bundle holds %v", name, len(c.met), bundle.SAMLProviders)
		}
		for i, provider := range *bundle.SAMLProviders {
			why := provider.KeysNotRead
			if why == "" {
				t.Errorf("%s: provider %d does not say why it has no keys: %+v", name, i, provider)
			} else if got := kindOf(why); got != c.met[i].kind {
				t.Errorf("%s: %q reads as %q, and it is %q", name, why, got, c.met[i].kind)
			}
			said = append(said, why)
		}
	}
	all := strings.Join(said, "\n")
	for _, words := range wordsOfReasons(t, 12, "providers.go", "metadata.go") {
		if !strings.Contains(all, words) {
			t.Errorf("no provider here says %q, which the collector can write: meet it, and say its kind", words)
		}
	}
}
