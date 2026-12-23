package registry

import (
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/CloudArq-net/issuers/tenancy"

	"github.com/CloudArq-net/cloudarq/internal/jsonread"
	"github.com/CloudArq-net/cloudarq/internal/jsonread/jsonreadtest"
)

// What matchTenancy reads of the tenancy data is of the kinds jsonread
// reads, and has no method encoding/json would call in place of them.
func TestTheTenancyDataIsReadAsKindsJSONReadReads(t *testing.T) {
	jsonreadtest.OfKindsRead(t, reflect.TypeFor[tenancyFile]())
}

// The copy of the tenancy data is the release's: read either way, it holds
// the entries tenancy.All hands out, in their order, and the census date.
func TestTheTenancyCopyIsTheRequiredRelease(t *testing.T) {
	type data struct {
		CensusDate string           `json:"census_date"`
		Issuers    []tenancy.Issuer `json:"issuers"`
	}
	var library, ours data
	if err := json.Unmarshal(tenancyData, &library); err != nil {
		t.Fatal(err)
	}
	if err := jsonread.Unmarshal(tenancyData, &ours); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(library, ours) {
		t.Fatalf("jsonread reads the copy otherwise than encoding/json:\n%+v\n%+v", ours, library)
	}
	if ours.CensusDate != tenancy.CensusDate() {
		t.Fatalf("the copy's census is of %s, the release's of %s", ours.CensusDate, tenancy.CensusDate())
	}
	all := tenancy.All()
	if len(all) < 25 || !reflect.DeepEqual(ours.Issuers, all) {
		t.Fatalf("the copy holds %d entries and the release %d, or they differ:\n%+v\n%+v", len(ours.Issuers), len(all), ours.Issuers, all)
	}
}

// matchProbes is issuers to hold matchTenancy to tenancy.Match on: each
// entry's issuer and an instance of it, each spelled in the ways the census
// reads alike and in ways it does not, and issuers assembled at random from
// the labels and segments of every entry and from values a placeholder may
// or may not hold.
func matchProbes() []string {
	var probes, labels, segments []string
	values := []string{"p", "P", "a-b", "a_b", "a.b", "", "0", "é", "%41", "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb", "FFFFFFFF-EEEE-DDDD-CCCC-BBBBBBBBBBBB",
		"ffffffff-eeee-dddd-cccc-bbbbbbbbbbb", "ffffffffeeee-dddd-cccc-bbbbbbbbbbbbb", "gfffffff-eeee-dddd-cccc-bbbbbbbbbbbb", "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbbb"}
	for _, e := range tenancy.All() {
		for _, s := range []string{e.Issuer, instance(e)} {
			bare := s
			if i := strings.Index(s, "://"); i >= 0 {
				bare = s[i+3:]
			}
			probes = append(probes, s, bare, s+"/", s+"//", strings.ToUpper(s), "HTTPS://"+bare, "http://"+bare, "https:///"+bare,
				"https://"+strings.ToUpper(bare), s+"/x", strings.TrimSuffix(s, "/")+"/x/", "https://x."+bare, " "+s, s+"?a=b", "https://"+bare+"#")
			host, path, _ := strings.Cut(strings.TrimSuffix(bare, "/"), "/")
			labels = append(labels, strings.Split(host, ".")...)
			if path != "" {
				segments = append(segments, strings.Split(path, "/")...)
			}
			if i := strings.LastIndex(s, "/"); i > len("https://") {
				probes = append(probes, s[:i])
			}
		}
		for _, v := range values {
			probes = append(probes, strings.ReplaceAll(instance(e), "p1", v), strings.ReplaceAll(instance(e), "ffffffff-eeee-dddd-cccc-bbbbbbbbbbb1", v))
		}
	}
	labels = append(labels, values...)
	segments = append(segments, values...)
	r := rand.New(rand.NewPCG(7, 8))
	schemes := []string{"https://", "", "HTTPS://", "http://", "https:/", "hTtPs://"}
	entries := tenancy.All()
	for range 100000 {
		if r.IntN(2) == 0 {
			// An entry's issuer, each placeholder filled with a value or a
			// label or segment of the census, the scheme and the case of
			// the rest as they come.
			s := entries[r.IntN(len(entries))].Issuer
			for strings.Contains(s, "<") {
				open := strings.Index(s, "<")
				end := open + strings.Index(s[open:], ">")
				v := values[r.IntN(len(values))]
				if r.IntN(3) == 0 {
					v = labels[r.IntN(len(labels))]
				}
				s = s[:open] + v + s[end+1:]
			}
			if r.IntN(4) == 0 {
				s = strings.ToUpper(s)
			}
			if r.IntN(4) == 0 {
				s = schemes[r.IntN(len(schemes))] + strings.TrimPrefix(s, "https://")
			}
			probes = append(probes, s)
			continue
		}
		var b strings.Builder
		b.WriteString(schemes[r.IntN(len(schemes))])
		for n := range 1 + r.IntN(5) {
			if n > 0 {
				b.WriteString(".")
			}
			l := labels[r.IntN(len(labels))]
			if r.IntN(4) == 0 {
				l = strings.ToUpper(l)
			}
			b.WriteString(l)
		}
		for range r.IntN(7) {
			b.WriteString("/" + segments[r.IntN(len(segments))])
		}
		if r.IntN(5) == 0 {
			b.WriteString("/")
		}
		probes = append(probes, b.String())
	}
	return probes
}

// matchTenancy answers every probe as tenancy.Match does: the same entry,
// the same tenant, and an entry of the caller's own.
func TestMatchTenancyIsTenancyMatch(t *testing.T) {
	matched, patterns := 0, 0
	for _, issuer := range matchProbes() {
		want, wantTenant, wantOK := tenancy.Match(issuer)
		got, tenant, ok := matchTenancy(issuer)
		if ok != wantOK || tenant != wantTenant || !reflect.DeepEqual(got, want) {
			t.Fatalf("%q: matchTenancy %v %q %+v, tenancy.Match %v %q %+v", issuer, ok, tenant, got, wantOK, wantTenant, want)
		}
		if ok {
			matched++
			if tenant != "" {
				patterns++
			}
			// What a caller is handed is its own.
			for _, list := range [][]string{got.NotAControlledTenant, got.NotTenancy, got.NeverPin, got.AWSIdentityProviderControlKeys,
				got.MultiValuedClaims, got.OwnerNameCharacters, got.RepositoryNameCharacters} {
				for n := range list {
					list[n] = "edited"
				}
			}
			for n := range got.TenancyClaims {
				got.TenancyClaims[n].Claim = "edited"
			}
			for n := range got.AWSConditionKeys {
				got.AWSConditionKeys[n].Key = "edited"
			}
			for _, f := range got.SubjectForms {
				for n := range f.OwnerParts {
					f.OwnerParts[n].Kind = "edited"
				}
				for n := range f.RepositoryParts {
					f.RepositoryParts[n].Kind = "edited"
				}
			}
			if again, _, _ := matchTenancy(issuer); !reflect.DeepEqual(again, want) {
				t.Fatalf("%q: an edit to the entry handed out reached the next caller", issuer)
			}
		}
	}
	if matched < 1000 || patterns < 1000 {
		t.Fatalf("%d probes matched, %d of them naming a tenant; the test compared too few", matched, patterns)
	}
	t.Logf("%d probes matched, %d naming a tenant", matched, patterns)
}
