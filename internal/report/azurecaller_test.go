package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// azureCallerCases is the table the engine's and the collector's copies of
// the Azure strip are both held to.
const azureCallerCases = testdata + "/callers/azure-cases.json"

// azureCallerShapes is how many cases of each shape the table holds. A
// loader that read fewer, or a shape gone from the table, would leave a
// form of the grammar unheld while every case left passed.
var azureCallerShapes = map[string]int{
	"forged": 14, "address": 11, "arm-client": 8, "no-person": 6, "guest": 3, "unanswered": 2,
}

// The table's size, and how many of its cases the strip must change.
const (
	azureCallerCaseCount    = 44
	azureCallerCasesChanged = 34
)

// azureCallerTable reads the table as callerTable reads AWS's: no member it
// does not know, nothing after the list, no empty field, no id twice, and
// the counts azureCallerShapes gives.
func azureCallerTable(t testing.TB) []callerCase {
	t.Helper()
	raw, err := os.ReadFile(azureCallerCases)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var cases []callerCase
	if err := decoder.Decode(&cases); err != nil {
		t.Fatalf("%s: %v", azureCallerCases, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		t.Fatalf("%s holds something after its list of cases (%v)", azureCallerCases, err)
	}
	shapes, ids, changed := map[string]int{}, map[string]bool{}, 0
	for _, c := range cases {
		if c.ID == "" || c.Shape == "" || c.Message == "" || c.Want == "" || c.Source == "" {
			t.Fatalf("%s: a case with an empty field: %+v", azureCallerCases, c)
		}
		if ids[c.ID] {
			t.Fatalf("%s: the id %s twice", azureCallerCases, c.ID)
		}
		ids[c.ID] = true
		shapes[c.Shape]++
		if c.Want != c.Message {
			changed++
		}
	}
	if len(cases) != azureCallerCaseCount || !maps.Equal(shapes, azureCallerShapes) || changed != azureCallerCasesChanged {
		t.Fatalf("%s holds %d cases of shapes %v, %d of them changed by the strip; it holds %d of shapes %v, %d changed",
			azureCallerCases, len(cases), shapes, changed, azureCallerCaseCount, azureCallerShapes, azureCallerCasesChanged)
	}
	return cases
}

// TestEveryCaseOfTheAzureCallerTableReadsAsItsWant holds the engine's
// Azure strip to the table, byte for byte, and each want to itself.
func TestEveryCaseOfTheAzureCallerTableReadsAsItsWant(t *testing.T) {
	cases := azureCallerTable(t)
	matched, changed, fixed := 0, 0, 0
	for _, c := range cases {
		if got := withoutAzurePeople(c.Message); got != c.Want {
			t.Errorf("%s (%s):\n got %+q\nwant %+q", c.ID, c.Shape, got, c.Want)
		} else {
			matched++
			if got != c.Message {
				changed++
			}
		}
		if again := withoutAzurePeople(c.Want); again != c.Want {
			t.Errorf("%s: its want, stripped, reads %+q", c.ID, again)
		} else {
			fixed++
		}
	}
	t.Logf("%d of %d cases read as their want, %d of them changed; %d wants unchanged when stripped again", matched, len(cases), changed, fixed)
}

// The pieces the property tests draw messages from. People are drawn with
// a seven-letter marker no other piece holds, so a marker found in the
// stripped message is a person the strip left in it.
var (
	azureMarkers = []string{"Qzjanex", "Qzjohnx", "Qzmateo", "Qzjorge", "Qzaliya", "Qzbjorn"}
	// azureLocalCharacters are what the drawn address's local part may hold
	// beside its marker: letters, digits and the marks RFC 5322 allows,
	// the apostrophe and the guest's # among them.
	azureLocalCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.!#$%&'*+-/=?^_`|~"
	azureDomains         = []string{"contoso.com", "fabrikam.onmicrosoft.com", "müller.example", "example.org"}
	azureSeparators      = []string{" ", "\t", "\n", "\r\n", "\x00", "\x7f", `"`, "(", ")", ",", ";", "<", ">", "[", "]", "{", "}"}
	// azureProse is text around the people: none of it holds "@", "%40",
	// "#EXT#" or an apostrophe, so it holds no address and no phrase.
	azureProse = []string{
		"The request was denied", "Access denied for", "may not read", "over scope", "/subscriptions/11111111-1111-4111-8111-111111111111",
		"client", "object id", "Insufficient privileges", "café", "—", ".", ":", "(removed)", "100%", "#1",
	}
	azurePersonKinds = []string{"address", "percent-encoded", "guest", "guest-without-at", "arm-client", "object-id", "quoted-address"}
)

// azureDraws counts what the generator drew, so a property can say it
// examined each kind of person it claims to hold.
type azureDraws struct {
	kinds      map[string]int
	separators map[string]int
}

func (d azureDraws) missing() []string {
	var gone []string
	for _, k := range azurePersonKinds {
		if d.kinds[k] == 0 {
			gone = append(gone, "a person of kind "+k)
		}
	}
	for _, s := range azureSeparators {
		if d.separators[s] == 0 {
			gone = append(gone, "the separator "+strings.ReplaceAll(s, "\x00", `\x00`))
		}
	}
	return gone
}

// genAzureLocal draws an address's local part around a marker.
func genAzureLocal(t *rapid.T, marker string) string {
	var b strings.Builder
	for range rapid.IntRange(0, 4).Draw(t, "local before") {
		b.WriteByte(azureLocalCharacters[rapid.IntRange(0, len(azureLocalCharacters)-1).Draw(t, "local character")])
	}
	b.WriteString(marker)
	for range rapid.IntRange(0, 4).Draw(t, "local after") {
		b.WriteByte(azureLocalCharacters[rapid.IntRange(0, len(azureLocalCharacters)-1).Draw(t, "local character")])
	}
	return b.String()
}

// genAzurePerson draws one person in one of the forms the strip removes,
// with its marker.
func genAzurePerson(t *rapid.T, d azureDraws) (text, marker string) {
	marker = rapid.SampledFrom(azureMarkers).Draw(t, "marker")
	kind := rapid.SampledFrom(azurePersonKinds).Draw(t, "kind")
	d.kinds[kind]++
	domain := rapid.SampledFrom(azureDomains).Draw(t, "domain")
	local := genAzureLocal(t, marker)
	switch kind {
	case "address":
		return local + "@" + domain, marker
	case "percent-encoded":
		return "https://graph.microsoft.com/v1.0/users/" + local + "%40" + domain, marker
	case "guest":
		return local + "_" + domain + rapid.SampledFrom([]string{"#EXT#", "#ext#", "#Ext#"}).Draw(t, "ext") + "@contoso.onmicrosoft.com", marker
	case "guest-without-at":
		return local + "_" + domain + "#EXT#", marker
	case "arm-client":
		// A display name may hold spaces and anything but an apostrophe.
		return rapid.SampledFrom([]string{"The client '", "the Client '", "client '"}).Draw(t, "client") +
			marker + rapid.SampledFrom([]string{"", " Doe", " (ops), team"}).Draw(t, "name rest") + "' with object id '" + marker + "-0000'", marker
	case "object-id":
		return rapid.SampledFrom([]string{"object id '", "Object ID '"}).Draw(t, "object id") + marker + "-0000-4000-8000-000000000001'", marker
	default: // quoted-address
		return "The client '" + local + "@" + domain + "' with object id '" + marker + "'", marker
	}
}

// genAzureMessage draws prose and one to four people, each set off by a
// separator, and the markers of the people drawn.
func genAzureMessage(t *rapid.T, d azureDraws) (string, []string) {
	var b strings.Builder
	var markers []string
	for range rapid.IntRange(1, 4).Draw(t, "people") {
		b.WriteString(rapid.SampledFrom(azureProse).Draw(t, "prose"))
		separator := rapid.SampledFrom(azureSeparators).Draw(t, "separator")
		d.separators[separator]++
		b.WriteString(separator)
		person, marker := genAzurePerson(t, d)
		b.WriteString(person)
		markers = append(markers, marker)
		after := rapid.SampledFrom(azureSeparators).Draw(t, "separator after")
		d.separators[after]++
		b.WriteString(after)
	}
	b.WriteString(rapid.SampledFrom(azureProse).Draw(t, "prose"))
	return b.String(), markers
}

// TestNoPersonSurvivesTheAzureStrip draws messages naming people in every
// form the grammar reads, among prose and separators of every kind, and
// holds the strip to what it is for: no person's marker left, and the
// message stripped twice reading as it does stripped once. The generator
// must have drawn every kind of person and every separator.
func TestNoPersonSurvivesTheAzureStrip(t *testing.T) {
	d := azureDraws{kinds: map[string]int{}, separators: map[string]int{}}
	examined := 0
	rapid.Check(t, func(t *rapid.T) {
		message, markers := genAzureMessage(t, d)
		examined++
		got := withoutAzurePeople(message)
		for _, marker := range markers {
			if strings.Contains(got, marker) {
				t.Fatalf("%s survived:\nmessage %+q\n    got %+q", marker, message, got)
			}
		}
		if again := withoutAzurePeople(got); again != got {
			t.Fatalf("stripped twice differs from once:\nmessage %+q\n   once %+q\n  twice %+q", message, got, again)
		}
	})
	if gone := d.missing(); len(gone) > 0 {
		t.Fatalf("after %d messages the generator never drew %s", examined, strings.Join(gone, ", "))
	}
	t.Logf("%d messages, people by kind %v", examined, d.kinds)
}

// TestTextWithoutAMarkOrAnApostropheIsLeftAsItIs: the strip changes a
// message only for an "@", a "%40", a "#EXT#" or a phrase, which needs an
// apostrophe; any text holding none of "@", "%" and "'", and no "#" before
// "EXT#", in any bytes at all, is left byte for byte.
func TestTextWithoutAMarkOrAnApostropheIsLeftAsItIs(t *testing.T) {
	examined := 0
	rapid.Check(t, func(t *rapid.T) {
		raw := rapid.SliceOf(rapid.Byte()).Draw(t, "bytes")
		var b strings.Builder
		for _, c := range raw {
			if c != '@' && c != '%' && c != '\'' && c != '#' {
				b.WriteByte(c)
			}
		}
		text := b.String() + rapid.SampledFrom([]string{"", "client", "object id", "EXT", " client ", "Client"}).Draw(t, "phrase without its apostrophe")
		examined++
		if got := withoutAzurePeople(text); got != text {
			t.Fatalf("%+q became %+q", text, got)
		}
	})
	t.Logf("%d texts left as they were", examined)
}

// FuzzWithoutAzurePeople holds the strip, on any bytes, to what its
// grammar promises whatever it is given: no "@", "%40" or "#EXT#" left,
// and a second strip changing nothing.
func FuzzWithoutAzurePeople(f *testing.F) {
	for _, c := range azureCallerTable(f) {
		f.Add(c.Message)
	}
	f.Fuzz(func(t *testing.T, message string) {
		got := withoutAzurePeople(message)
		if strings.Contains(got, "@") || strings.Contains(got, "%40") || strings.Contains(strings.ToLower(got), "#ext#") {
			t.Fatalf("an address survived:\nmessage %+q\n    got %+q", message, got)
		}
		if again := withoutAzurePeople(got); again != got {
			t.Fatalf("stripped twice differs from once:\nmessage %+q\n   once %+q\n  twice %+q", message, got, again)
		}
	})
}
