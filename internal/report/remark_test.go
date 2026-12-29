package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// thisBuild is the engine that wrote the answer kept and the one that
// re-marks it, in every test here but those about another build.
const thisBuild = "cloudarq v0.0.0-remark-test"

// fataler is what a check needs of a test, so that one check serves a test
// and a rapid property alike.
type fataler interface {
	Fatalf(format string, args ...any)
}

// remarkNow re-marks an answer this build kept with the owners declared now.
func remarkNow(kept []byte, owners string) []byte {
	return Remark(kept, []byte(owners), thisBuild, thisBuild)
}

// asPlacedAgain is a read's answer as Remark gives it: the same bytes, with
// placedAgain written last, which every answer Remark gives writes and no
// read does.
func asPlacedAgain(read []byte) []byte {
	return append(bytes.Clone(read[:len(read)-1]), `,"placedAgain":true}`...)
}

// jsonMembers is the members of the JSON object b, each as written.
func jsonMembers(t fataler, b []byte) map[string]json.RawMessage {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(b, &members); err != nil {
		t.Fatalf("not a JSON object: %v\n%s", err, b)
	}
	return members
}

// declinedOf reads what Remark returned as a Declined. ok is false when it
// is an answer: only a decline carries "declined".
func declinedOf(b []byte) (d Declined, ok bool) {
	var members map[string]json.RawMessage
	if json.Unmarshal(b, &members) != nil {
		return Declined{}, false
	}
	if _, ok := members["declined"]; !ok {
		return Declined{}, false
	}
	if json.Unmarshal(b, &d) != nil {
		return Declined{}, false
	}
	return d, true
}

// answerOf decodes an answer a test holds to be one.
func answerOf(t fataler, b []byte) Answer {
	var a Answer
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatalf("not an answer: %v\n%s", err, b)
	}
	return a
}

// The forms an answer is kept in. A scan keeps each role's answer inside its
// findings, and a caller that parsed them passes the answer back as its own
// serialiser writes it: other key order, other spacing, other escapes. The
// answer is decoded, so each form must re-mark alike.
var keptForms = []struct {
	name string
	form func(t fataler, kept []byte) []byte
}{
	{"as written", func(_ fataler, kept []byte) []byte { return kept }},
	{"re-serialised", func(t fataler, kept []byte) []byte {
		var v any
		if err := json.Unmarshal(kept, &v); err != nil {
			t.Fatalf("the answer kept is not JSON: %v", err)
		}
		// Marshalling a map sorts its keys and escapes <, > and &, and the
		// indent adds what a pretty-printer would.
		b, err := json.MarshalIndent(v, "", "\t")
		if err != nil {
			t.Fatalf("%v", err)
		}
		return b
	}},
}

// Owner declarations past each of the declaration's bounds, which refuse
// the whole declaration: too many bytes, too many lines, one line too long.
var overruns = []string{
	strings.Repeat("github:"+strings.Repeat("a", 500)+"\n", 40),
	strings.Repeat("github:acme\n", ring.MaxDeclarationLines+1),
	"github:" + strings.Repeat("a", ring.MaxDeclarationLineBytes) + "\n",
}

// pastABound reports whether a declaration is refused whole.
func pastABound(owners string) bool { return ring.ReadDeclarations(owners).Overrun != nil }

// remarks holds Remark to AdmitsFor and tallies what it answered. The
// corpus is re-marked one document at a time in parallel, so the counts are
// taken under a lock.
type remarks struct {
	mu    sync.Mutex
	equal int // AdmitsFor's bytes
	moved int // of those, answers in which the owners now moved a grant
	// declinedForOwners are the declines for a declaration refused whole.
	declinedForOwners int
	// declinedSettlingADoubt are the declines of an answer whose population
	// pinned to an owner's name the owners now would place exact.
	declinedSettlingADoubt int
}

// settlesADoubt reports whether a population pinned to an owner's name that
// the answer kept placed unknown is placed exact in the answer now.
func settlesADoubt(kept, now Answer) bool {
	if len(kept.Grants) != len(now.Grants) {
		return false
	}
	for i, g := range kept.Grants {
		if len(g.Populations) != len(now.Grants[i].Populations) {
			return false
		}
		for j, k := range g.Populations {
			byName := slices.ContainsFunc(k.Owners, func(o Owner) bool { return o.Scope == "owner" && o.Kind == "name" })
			if n := now.Grants[i].Populations[j]; byName && k.Term == n.Term && k.State == "unknown" && n.State == "exact" {
				return true
			}
		}
	}
	return false
}

func (r *remarks) count(equal, moved, declinedForOwners int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.equal += equal
	r.moved += moved
	r.declinedForOwners += declinedForOwners
}

// answers are what AdmitsFor renders for one policy, by the declaration it
// is given, each rendered once however often a test compares with it. A
// generated policy may be rendered by admitsMeeting instead: AdmitsFor's
// answer with sets the reader does not write met into its grants.
type answers struct {
	policy []byte
	render func(owners []byte) []byte
	by     map[string][]byte
	placed map[string][][]string
}

func answersFor(policy []byte) *answers {
	return answersBy(policy, func(owners []byte) []byte { return AdmitsFor(policy, owners) })
}

func answersBy(policy []byte, render func(owners []byte) []byte) *answers {
	return &answers{policy: policy, render: render, by: map[string][]byte{}, placed: map[string][][]string{}}
}

func (a *answers) with(owners string) []byte {
	if b, ok := a.by[owners]; ok {
		return b
	}
	b := a.render([]byte(owners))
	a.by[owners] = b
	return b
}

// placements are each grant's placement in the answer with owners.
func (a *answers) placements(t fataler, owners string) [][]string {
	if p, ok := a.placed[owners]; ok {
		return p
	}
	p := placementsOf(t, a.with(owners))
	a.placed[owners] = p
	return p
}

// hold holds Remark to AdmitsFor for one policy: the answer AdmitsFor
// renders with the owners at upload, kept in the form given and re-marked
// with the owners now, is AdmitsFor's answer with the owners now, marked as
// placed again, byte for byte. The one decline allowed is for the owners,
// and only where nothing kept can say what AdmitsFor would: the answer kept
// refused the owners at upload whole, after reading the document, and so
// kept no grant; or the answer kept is an error and the owners now are
// refused whole, where an error does not say whether its document was read.
// The one decline of the answer allowed is where AdmitsFor's answer now
// places exact a population pinned to an owner's name that the answer kept
// placed unknown: a re-mark moves a state only from exact to unknown. Any
// other decline that says the answer is not one this build writes, on an
// answer this build wrote, fails: it would hide the class of policy Remark
// cannot rebuild. It reports whether Remark gave AdmitsFor's bytes, marked.
func (r *remarks) hold(t fataler, name string, policy *answers, upload, now string, form func(fataler, []byte) []byte) bool {
	kept, want := policy.with(upload), asPlacedAgain(policy.with(now))
	got := Remark(form(t, kept), []byte(now), thisBuild, thisBuild)
	if bytes.Equal(got, want) {
		moved := 0
		if !slices.EqualFunc(policy.placements(t, upload), policy.placements(t, now), slices.Equal) {
			moved = 1
		}
		r.count(1, moved, 0)
		return true
	}
	d, declined := declinedOf(got)
	if declined && d.Declined == "owners" {
		_, unread := readPolicy(policy.policy)
		keptAnError := answerOf(t, kept).Error != ""
		if unread == nil && pastABound(upload) || keptAnError && pastABound(now) {
			r.count(0, 0, 1)
			return false
		}
	}
	if declined && d.Declined == "answer" && settlesADoubt(answerOf(t, kept), answerOf(t, want)) {
		r.mu.Lock()
		r.declinedSettlingADoubt++
		r.mu.Unlock()
		return false
	}
	at := firstDifference(got, want)
	t.Fatalf("%s: kept with owners %q, re-marked with %q:\nRemark    ...%s...\nAdmitsFor ...%s...\npolicy: %s",
		name, clipped(upload), clipped(now), around(got, at), around(want, at), policy.policy)
	return false
}

func firstDifference(a, b []byte) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return i
		}
	}
	return min(len(a), len(b))
}

// around is the text near a byte of an answer, enough to see what differs.
func around(b []byte, at int) string {
	return string(b[max(0, at-160):min(len(b), at+160)])
}

func clipped(s string) string {
	if len(s) > 120 {
		return s[:120] + "…(" + strconv.Itoa(len(s)) + " bytes)"
	}
	return s
}

// corpusDocument is one JSON file under testdata, whatever it holds: a trust
// policy, a policy the parser refuses, a token, a bundle. AdmitsFor reads
// every one, and Remark re-marks every answer it gives.
type corpusDocument struct {
	path string
	raw  []byte
	// owners is the declaration the case keeps beside its document, for a
	// case of testdata/rings or testdata/answers that has one.
	owners string
}

// everyCorpusDocument is every distinct JSON file under testdata, and the
// policy of each case of testdata/answers, by content: the same bytes
// under two paths are one document.
func everyCorpusDocument(t *testing.T) []corpusDocument {
	t.Helper()
	var docs []corpusDocument
	seen := map[[sha256.Size]byte]bool{}
	err := filepath.WalkDir(testdata, func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || filepath.Ext(path) != ".json" {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(raw); !seen[sum] {
			seen[sum] = true
			owners, err := os.ReadFile(filepath.Join(filepath.Dir(path), "owners.txt"))
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			docs = append(docs, corpusDocument{path: path, raw: raw, owners: string(owners)})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range answerCases(t) {
		raw, owners := answerCase(t, name)
		if sum := sha256.Sum256(raw); !seen[sum] {
			seen[sum] = true
			docs = append(docs, corpusDocument{path: filepath.Join(answersDir, name, "aws.json"), raw: raw, owners: string(owners)})
		}
	}
	return docs
}

// Owners every document is re-marked with besides its own, so that a
// declaration that pins nothing in it is echoed as such: one of each kind
// the grammar declares.
var everyKindOfOwner = []string{
	"github:acme", "github:@123456", "aws:111122223333", "aws:o-a1b2c3d4e5",
	"saml:arn:aws:iam::123456789012:saml-provider/CorpIdP",
	"issuer:https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE",
}

// pinnedOwners are the declarations of every owner a grant of the answer is
// pinned to, each once, in the order the answer names them; and, beside a
// GitHub owner pinned by id, its id declared alone.
func pinnedOwners(a Answer) []string {
	var out []string
	add := func(d string) {
		if d != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			for _, o := range p.Owners {
				add(o.Declaration)
				if o.Scope == "owner" && o.Kind == "id" {
					add("github:@" + o.Value)
				}
			}
		}
	}
	return out
}

// nearMisses are declarations one step from declaring the owner: the name in
// another letter case, a longer name and a shorter one that begins alike,
// the name with a star after it, which declares the name with the star in
// it; an id written as a name; an id, an account or a provider one character
// away.
func nearMisses(declaration string) []string {
	namespace, value, _ := strings.Cut(declaration, ":")
	switch namespace {
	case "github":
		name, id, withID := strings.Cut(value, "@")
		var out []string
		if name != "" {
			out = append(out, "github:"+name+"-evil", "github:"+name+"*")
			if swapped := swapCase(name); swapped != name {
				out = append(out, "github:"+swapped)
			}
			if len(name) > 1 {
				out = append(out, "github:"+name[:len(name)-1], "github:"+name[:len(name)-1]+"*")
			}
		}
		if withID {
			out = append(out, "github:"+id, "github:@"+oneAway(id))
		}
		return out
	case "aws", "saml":
		return []string{namespace + ":" + oneAway(value)}
	}
	return nil
}

// swapCase turns the first ASCII letter of s to the other case.
func swapCase(s string) string {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z':
			return s[:i] + string(c-'a'+'A') + s[i+1:]
		case 'A' <= c && c <= 'Z':
			return s[:i] + string(c-'A'+'a') + s[i+1:]
		}
	}
	return s
}

// oneAway is s with its last character changed, a digit to the next digit
// and anything else to an x, or a y when it is an x.
func oneAway(s string) string {
	if s == "" {
		return "x"
	}
	last := s[len(s)-1]
	switch {
	case '0' <= last && last <= '9':
		last = '0' + (last-'0'+1)%10
	case last == 'x':
		last = 'y'
	default:
		last = 'x'
	}
	return s[:len(s)-1] + string(last)
}

// ownerSets are the declarations a document is kept with and re-marked
// with. At upload: none; all it pins; all of them with every near miss; the
// case's own; one overrun; and a subset drawn by the document's digest. Now:
// those but the overrun and the subset; each owner it pins and each near
// miss alone; all it pins but one; a declaration with refused lines beside
// an owner; every overrun; and two more subsets drawn by the digest, so that
// each document meets its own mix of declared and undeclared owners.
func ownerSets(doc corpusDocument, pinned []string) (upload, now []string) {
	candidates := slices.Clone(pinned)
	for _, k := range everyKindOfOwner {
		if !slices.Contains(candidates, k) {
			candidates = append(candidates, k)
		}
	}
	var misses []string
	for _, p := range pinned {
		for _, m := range nearMisses(p) {
			if !slices.Contains(candidates, m) && !slices.Contains(misses, m) {
				misses = append(misses, m)
			}
		}
	}
	lines := func(owners []string) string { return strings.Join(owners, "\n") }
	sum := sha256.Sum256(doc.raw)
	drawn := func(salt byte) string {
		var owners []string
		for i, c := range candidates {
			if (sum[(i+int(salt))%len(sum)]>>(i%8))&1 == 1 {
				owners = append(owners, c)
			}
		}
		return lines(owners)
	}
	everyOne := append(slices.Clone(candidates), misses...)
	refusedBeside := "gitlab:acme\ngithub:acme/infra\n  \n" + candidates[0]
	upload = []string{"", lines(pinned), lines(everyOne), doc.owners, overruns[int(sum[0])%len(overruns)], drawn(0)}
	now = []string{"", lines(pinned), lines(everyOne), doc.owners, refusedBeside, drawn(7), drawn(13)}
	now = append(now, overruns...)
	now = append(now, everyOne...)
	if len(pinned) > 1 {
		for i := range pinned {
			now = append(now, lines(slices.Delete(slices.Clone(pinned), i, i+1)))
		}
	}
	// A document that pins nothing, or has no declaration of its own, would
	// otherwise be re-marked with the same declaration more than once.
	slices.Sort(upload)
	slices.Sort(now)
	return slices.Compact(upload), slices.Compact(now)
}

// TestRemarkIsAdmitsForOverTheCorpus is the property Remark exists for, over
// every JSON file under testdata: for each, the answer AdmitsFor renders with
// the owners at upload, re-marked with the owners now, is the answer
// AdmitsFor renders with the owners now, or a decline for the owners where
// nothing kept can say what that answer is. The owners are those the
// document pins, their near misses and one of each kind, so that a grant
// moves, stays, and is echoed as unmatched or spelled like another. Half
// the answers are passed back re-serialised, as a caller that parsed the
// findings passes them. Each document is also re-marked as if another build
// had kept it, which is declined.
func TestRemarkIsAdmitsForOverTheCorpus(t *testing.T) {
	docs := everyCorpusDocument(t)
	var r remarks
	var anotherBuild atomic.Int64
	read, pinning, severalOwners := 0, 0, 0
	t.Run("document", func(t *testing.T) {
		for i, doc := range docs {
			plain := Admits(doc.raw)
			a := answerOf(t, plain)
			if a.Document != nil {
				read++
			}
			pinned := pinnedOwners(a)
			if len(pinned) > 0 {
				pinning++
			}
			if slices.ContainsFunc(a.Grants, func(g Grant) bool {
				return slices.ContainsFunc(g.Populations, func(p Population) bool { return len(p.Owners) > 1 })
			}) {
				severalOwners++
			}
			name, _ := filepath.Rel(testdata, doc.path)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				policy := answersFor(doc.raw)
				upload, now := ownerSets(doc, pinned)
				for j, u := range upload {
					for k, n := range now {
						form := keptForms[(i+j+k)%len(keptForms)]
						r.hold(t, doc.path+" ("+form.name+")", policy, u, n, form.form)
					}
				}
				got := Remark(plain, []byte(oneOwnerOf(pinned)), "cloudarq v0.1.0", thisBuild)
				if d, declined := declinedOf(got); !declined || d.Declined != "engine" {
					t.Fatalf("%s: an answer another build kept was not declined for the engine: %s", doc.path, clipped(string(got)))
				}
				anotherBuild.Add(1)
			})
		}
	})
	t.Logf("%d distinct JSON files, %d read as policies, %d pinning an owner, %d with a population of several owners; %d re-marks: %d AdmitsFor's bytes (%d moved a grant), %d declined for the owners; %d declined as another build's",
		len(docs), read, pinning, severalOwners, r.equal+r.declinedForOwners, r.equal, r.moved, r.declinedForOwners, anotherBuild.Load())
	if read == 0 || r.moved == 0 || r.declinedForOwners == 0 || severalOwners == 0 {
		t.Fatalf("read=%d moved=%d declinedForOwners=%d severalOwners=%d; every count must be positive, or the property examined nothing", read, r.moved, r.declinedForOwners, severalOwners)
	}
}

// oneOwnerOf is a declaration of one owner a document pins, or of one it
// does not when it pins none.
func oneOwnerOf(pinned []string) string {
	if len(pinned) == 0 {
		return everyKindOfOwner[0]
	}
	return pinned[0]
}

// TestRemarkWithTheOwnersKeptIsTheAnswerKept is the identity control: an
// answer re-marked with the owners it was kept with is the answer, placed
// again, byte for byte, over every document and every declaration within
// its bounds. It holds of a Remark that returns what it was given, with
// the mark, so it proves nothing about marking; it proves that decoding an
// answer and writing it again loses nothing, which every other test here
// relies on. It is also the control of
// TestRemarkDeclinesWhatItsFactsSettleOtherwise: every member a grant's
// facts settle, said again from them, is what the answer this build wrote
// keeps, so no answer the corpus gives is declined for it.
func TestRemarkWithTheOwnersKeptIsTheAnswerKept(t *testing.T) {
	compared := 0
	for _, doc := range everyCorpusDocument(t) {
		upload, now := ownerSets(doc, pinnedOwners(answerOf(t, Admits(doc.raw))))
		for _, owners := range append(upload, now...) {
			if pastABound(owners) {
				continue
			}
			kept := AdmitsFor(doc.raw, []byte(owners))
			if got, want := remarkNow(kept, owners), asPlacedAgain(kept); !bytes.Equal(got, want) {
				at := firstDifference(got, want)
				t.Fatalf("%s with %q: re-marked with the same owners\n...%s...\nkept, placed again\n...%s...", doc.path, clipped(owners), around(got, at), around(want, at))
			}
			compared++
		}
	}
	if compared == 0 {
		t.Fatal("no answer was compared")
	}
	t.Logf("%d answers re-marked with the owners they were kept with", compared)
}

// TestRemarkSaysEveryAnswerItGivesIsPlacedAgain: an answer a re-mark gives
// is not a read, and says so, once; a read never does. Over every document
// of the corpus, kept with each declaration at upload and re-marked with
// each now, no answer AdmitsFor gives writes placedAgain, and every answer
// Remark gives writes it true, as encoding/json writes the answer it
// decodes to. That answer re-marked again, with the owners now or with
// those at upload, is what re-marking the read gives wherever it is an
// answer: one mark, of the read placed again, never a chain of re-marks.
// remarks.hold holds the rest of it to AdmitsFor's answer.
func TestRemarkSaysEveryAnswerItGivesIsPlacedAgain(t *testing.T) {
	reads, placedAgain, again := 0, 0, 0
	for _, doc := range everyCorpusDocument(t) {
		upload, now := ownerSets(doc, pinnedOwners(answerOf(t, Admits(doc.raw))))
		policy := answersFor(doc.raw)
		for _, u := range upload {
			kept := policy.with(u)
			if mark, ok := jsonMembers(t, kept)["placedAgain"]; ok {
				t.Fatalf("%s read with %q writes placedAgain %s, which no read writes", doc.path, clipped(u), mark)
			}
			reads++
			for _, n := range now {
				got := remarkNow(kept, n)
				if _, declined := declinedOf(got); declined {
					continue
				}
				if mark, ok := jsonMembers(t, got)["placedAgain"]; !ok || string(mark) != "true" {
					t.Fatalf("%s kept with %q, re-marked with %q: placedAgain written %t, as %s, want true: %s", doc.path, clipped(u), clipped(n), ok, mark, clipped(string(got)))
				}
				if written, err := json.Marshal(answerOf(t, got)); err != nil || !bytes.Equal(written, got) {
					at := firstDifference(written, got)
					t.Fatalf("%s kept with %q, re-marked with %q: Remark\n...%s...\nencoding/json\n...%s...", doc.path, clipped(u), clipped(n), around(got, at), around(written, at))
				}
				placedAgain++
				for _, then := range []string{n, u} {
					twice := remarkNow(got, then)
					if _, declined := declinedOf(twice); declined {
						continue
					}
					if once := remarkNow(kept, then); !bytes.Equal(twice, once) {
						at := firstDifference(twice, once)
						t.Fatalf("%s kept with %q, re-marked with %q and then %q:\n...%s...\nre-marked with %q alone\n...%s...", doc.path, clipped(u), clipped(n), clipped(then), around(twice, at), clipped(then), around(once, at))
					}
					again++
				}
			}
		}
	}
	t.Logf("%d reads, none placed again; %d answers re-marked, each placed again once; %d of those re-marked again, each the read re-marked", reads, placedAgain, again)
	if reads == 0 || placedAgain == 0 || again == 0 {
		t.Fatalf("reads=%d placedAgain=%d again=%d; every count must be positive, or the property examined nothing", reads, placedAgain, again)
	}
}

// placementsOf is each grant's placement in a re-marked answer.
func placementsOf(t fataler, b []byte) [][]string {
	var out [][]string
	for _, g := range answerOf(t, b).Grants {
		out = append(out, g.Placement)
	}
	return out
}

// TestRemarkKeepsPinsApart: the answer lists a population's owners as one
// list, and that list does not say how they pin it. grants/03 has two pins,
// acme by its name in the subject and @123456 by its id; rings/41 has one,
// the union acme, beta, gamma. Declaring github:acme leaves each with one
// owner of several declared, and moves the first to the user's own
// pipelines, since one of its pins is declared whole, and not the second,
// since acme's pin also admits beta and gamma.
func TestRemarkKeepsPinsApart(t *testing.T) {
	union, _ := ringsCase(t, "41-union-of-owners")
	for _, c := range []struct {
		name   string
		policy []byte
		place  string
	}{
		{"grants/03-whole-organisation", grantCase(t, "03-whole-organisation"), "yours"},
		{"rings/41-union-of-owners", union, "outsider"},
	} {
		for _, upload := range []string{"", "github:beta\ngithub:gamma\ngithub:@123456"} {
			got := remarkNow(AdmitsFor(c.policy, []byte(upload)), "github:acme")
			if want := asPlacedAgain(AdmitsFor(c.policy, []byte("github:acme"))); !bytes.Equal(got, want) {
				at := firstDifference(got, want)
				t.Fatalf("%s kept with %q: Remark\n...%s...\nAdmitsFor\n...%s...", c.name, upload, around(got, at), around(want, at))
			}
			g := answerOf(t, got).Grants[0]
			if len(g.Populations) != 1 || len(g.Populations[0].Owners) < 2 {
				t.Fatalf("%s: one population of several owners was expected: %+v", c.name, g.Populations)
			}
			declared := 0
			for _, o := range g.Populations[0].Owners {
				if o.Declared {
					declared++
				}
			}
			if declared != 1 || !slices.Equal(g.Placement, []string{c.place}) {
				t.Fatalf("%s kept with %q: %d owners declared, placed %v; want 1 declared and %s", c.name, upload, declared, g.Placement, c.place)
			}
		}
	}
}

// TestRemarkMovesAPinMatchedIgnoringCase: a subject matched ignoring case
// admits the owner it names in every casing, and GitHub's census does not
// say whether names that differ only so are one owner, so the outsider it
// names, acme@1234567, is not known for certain. Declaring github:@1234567
// declares the owner id's pin whole, which moves the population to the
// user's own pipelines, for certain; declaring nobody moves it back. Both
// owners are pinned by id, not by name, and each re-mark is AdmitsFor's
// answer byte for byte.
func TestRemarkMovesAPinMatchedIgnoringCase(t *testing.T) {
	policy := policyOf(`{"Sid":"Deploy","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity",` +
		`"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:repository_owner_id":"1234567"},` +
		`"StringEqualsIgnoreCase":{"token.actions.githubusercontent.com:sub":"repo:acme@1234567/infra:ref:refs/heads/main"}}}`)
	for _, c := range []struct{ upload, now, place, state string }{
		{"", "github:@1234567", "yours", "exact"},
		{"github:@1234567", "", "outsider", "unknown"},
	} {
		got, want := remarkNow(AdmitsFor(policy, []byte(c.upload)), c.now), asPlacedAgain(AdmitsFor(policy, []byte(c.now)))
		if !bytes.Equal(got, want) {
			at := firstDifference(got, want)
			t.Fatalf("kept with %q, re-marked with %q: Remark\n...%s...\nAdmitsFor\n...%s...", c.upload, c.now, around(got, at), around(want, at))
		}
		p := answerOf(t, got).Grants[0].Populations
		if len(p) != 1 || p[0].Place != c.place || p[0].State != c.state {
			t.Fatalf("kept with %q, re-marked with %q: populations %+v; want one, %s and %s", c.upload, c.now, p, c.place, c.state)
		}
		for _, o := range p[0].Owners {
			if o.Kind != "id" {
				t.Fatalf("kept with %q, re-marked with %q: owner %s pinned by %s; want every owner pinned by id", c.upload, c.now, o.Label, o.Kind)
			}
		}
	}
}

// TestRemarkMovesAStateOnlyBesideANameDeclaredInAnotherCase is the law a
// re-mark holds a population's state to. A declaration may move the state
// of a population it does not name only where the declared name differs
// from that population's owner in letter case alone, while the census
// leaves GitHub's case rule unverified, and only from exact to unknown:
// the two names may be one owner or two, so the place is no longer known.
// Every other move is declined:
//   - unknown to exact, whatever is declared, since a re-mark cannot tell
//     the doubt it would settle from one a declaration still raises;
//   - exact to unknown beside a name that differs in more than letter case,
//     beside the owner's own name in its own case, or beside no name;
//   - exact to unknown while the case rule is settled, either way;
//   - any move from or to a state other than exact and unknown.
//
// A grant whose sub, by StringEquals, names the owner acme is kept with no
// owner as an exact outsider. Re-marked with github:ACME it is AdmitsFor's
// answer, unknown; kept with github:ACME and re-marked with no owner, or
// with github:acme, it is declined. The populations' other rules, a value
// matched ignoring case and a constraint left unread, play no part: the
// grant holds neither.
func TestRemarkMovesAStateOnlyBesideANameDeclaredInAnotherCase(t *testing.T) {
	policy := policyOf(`{"Sid":"Deploy","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity",` +
		`"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}`)
	kept := answerOf(t, AdmitsFor(policy, nil)).Grants
	if len(kept) != 1 || len(kept[0].Populations) != 1 || kept[0].Populations[0].Place != "outsider" || kept[0].Populations[0].State != "exact" {
		t.Fatalf("kept with no owner: grants %+v; want one population, an exact outsider", kept)
	}

	got, want := remarkNow(AdmitsFor(policy, nil), "github:ACME"), asPlacedAgain(AdmitsFor(policy, []byte("github:ACME")))
	if !bytes.Equal(got, want) {
		at := firstDifference(got, want)
		t.Errorf("kept with no owner, re-marked with github:ACME: Remark\n...%s...\nAdmitsFor\n...%s...", around(got, at), around(want, at))
	} else if p := answerOf(t, got).Grants[0].Populations; len(p) != 1 || p[0].Place != "outsider" || p[0].State != "unknown" {
		t.Errorf("kept with no owner, re-marked with github:ACME: populations %+v; want one, an outsider, unknown", p)
	}
	for _, now := range []string{"", "github:acme"} {
		got := remarkNow(AdmitsFor(policy, []byte("github:ACME")), now)
		if _, declined := declinedOf(got); !declined {
			t.Errorf("kept with github:ACME, re-marked with %q: %s; want it declined, since the population kept unknown is placed exact", now, clipped(string(got)))
		}
	}

	grant, ok := grantOf(&kept[0])
	if !ok {
		t.Fatalf("the grant kept is not one this build placed: %+v", kept[0])
	}
	unverified, _ := factsOf(grant, kept[0].Populations)
	if unverified.Tenancy == nil || unverified.Tenancy.NamesCaseKnown {
		t.Fatalf("GitHub's facts: tenancy %+v; want the case rule unverified", unverified.Tenancy)
	}
	settled := func(ignoreCase bool) ring.Facts {
		f, tenancy := unverified, *unverified.Tenancy
		tenancy.NamesCaseKnown, tenancy.NamesIgnoreCase = true, ignoreCase
		f.Tenancy = &tenancy
		return f
	}
	for _, c := range []struct {
		name     string
		from, to string
		declared string
		facts    ring.Facts
		moves    bool
	}{
		{"exact to unknown beside a name in another case", "exact", "unknown", "github:ACME", unverified, true},
		{"exact to unknown beside a name and id in another case", "exact", "unknown", "github:Acme@123456", unverified, true},
		{"no move beside a name in another case", "exact", "exact", "github:ACME", unverified, true},
		{"unknown to exact beside a name in another case", "unknown", "exact", "github:ACME", unverified, false},
		{"unknown to exact beside no name", "unknown", "exact", "", unverified, false},
		{"exact to unknown beside a name that differs in more than case", "exact", "unknown", "github:ACMX", unverified, false},
		{"exact to unknown beside another owner's name", "exact", "unknown", "github:beta", unverified, false},
		{"exact to unknown beside the owner's own name", "exact", "unknown", "github:acme", unverified, false},
		{"exact to unknown beside no name", "exact", "unknown", "", unverified, false},
		{"exact to unknown with the case rule settled as ignoring case", "exact", "unknown", "github:ACME", settled(true), false},
		{"exact to unknown with the case rule settled as exact", "exact", "unknown", "github:ACME", settled(false), false},
		{"another state to unknown", "certain", "unknown", "github:ACME", unverified, false},
		{"exact to another state", "exact", "certain", "github:ACME", unverified, false},
	} {
		from, to := slices.Clone(kept[0].Populations), slices.Clone(kept[0].Populations)
		from[0].State, to[0].State = c.from, c.to
		if got := movesOnlyOwners(from, to, grant, c.facts, declare(t, c.declared)); got != c.moves {
			t.Errorf("%s: kept %s, placed %s beside %q: the re-mark accepted it %v, want %v", c.name, c.from, c.to, c.declared, got, c.moves)
		}
	}
}

// TestRemarkMovesATerraformOrganizationDeclared: a grant whose sub, by
// StringEquals, names the HCP Terraform organization acme is kept with no
// owner as an exact outsider. Re-marked with terraform:acme it is
// AdmitsFor's answer, placed again, yours and exact; re-marked with
// terraform:ACME it is AdmitsFor's answer placed again too, an outsider
// not known, since no sentence read says how HashiCorp compares names that
// differ in case alone.
func TestRemarkMovesATerraformOrganizationDeclared(t *testing.T) {
	policy := policyOf(`{"Sid":"Workspace","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/app.terraform.io"},"Action":"sts:AssumeRoleWithWebIdentity",` +
		`"Condition":{"StringEquals":{"app.terraform.io:aud":"aws.workload.identity","app.terraform.io:sub":"organization:acme:project:Default Project:workspace:prod:run_phase:apply"}}}`)
	kept := AdmitsFor(policy, nil)
	if p := answerOf(t, kept).Grants; len(p) != 1 || len(p[0].Populations) != 1 || p[0].Populations[0].Place != "outsider" || p[0].Populations[0].State != "exact" {
		t.Fatalf("kept with no owner: grants %+v; want one population, an exact outsider", p)
	}
	for _, c := range []struct {
		owners, place, state string
	}{
		{"terraform:acme", "yours", "exact"},
		{"terraform:ACME", "outsider", "unknown"},
	} {
		got, want := remarkNow(kept, c.owners), asPlacedAgain(AdmitsFor(policy, []byte(c.owners)))
		if !bytes.Equal(got, want) {
			at := firstDifference(got, want)
			t.Errorf("kept with no owner, re-marked with %s: Remark\n...%s...\nAdmitsFor, placed again\n...%s...", c.owners, around(got, at), around(want, at))
			continue
		}
		if p := answerOf(t, got).Grants[0].Populations; len(p) != 1 || p[0].Place != c.place || p[0].State != c.state {
			t.Errorf("re-marked with %s: populations %+v; want one, %s and %s", c.owners, p, c.place, c.state)
		}
	}
}

// TestRemarkMovesAStateBesideAnIDDeclared: an owner's name pinned beside
// an owner declared by its id alone is an outsider not known, since the
// declaration does not say what that owner is called; and beside an owner
// declared by name and id, with an owner-id constraint that admits another
// id too, it is not yours and not known. Each is kept with one declaration
// and re-marked with another, each way, and the re-mark is AdmitsFor's
// answer with the owners now: the population's state moves with an owner
// declared by an id, kept or declared now, and with nothing else.
func TestRemarkMovesAStateBesideAnIDDeclared(t *testing.T) {
	alone := policyOf(onGitHub("Deploy", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:*"}`))
	twoIDs := policyOf(`{"Sid":"Deploy","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity",` +
		`"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:repository_owner_id":["123456","999999"]},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:*"}}}`)
	for _, c := range []struct {
		name         string
		policy       []byte
		upload, now  string
		place, state string
	}{
		{"a name beside an id declared alone", alone, "", "github:@123456", "outsider", "unknown"},
		{"a name once an id declared alone is not", alone, "github:@123456", "", "outsider", "exact"},
		{"a name beside an id declared alone, and its name beside it", alone, "github:@123456", "github:@123456\ngithub:beta@123456", "outsider", "exact"},
		{"a name beside two ids, one declared with it", twoIDs, "github:acme", "github:acme@123456", "outsider", "unknown"},
		{"a name beside two ids, once declared by name alone", twoIDs, "github:acme@123456", "github:acme", "yours", "exact"},
	} {
		got, want := remarkNow(AdmitsFor(c.policy, []byte(c.upload)), c.now), asPlacedAgain(AdmitsFor(c.policy, []byte(c.now)))
		if !bytes.Equal(got, want) {
			if _, declined := declinedOf(got); declined {
				t.Errorf("%s: kept with %q, re-marked with %q: declined, want AdmitsFor's answer", c.name, c.upload, c.now)
				continue
			}
			at := firstDifference(got, want)
			t.Errorf("%s: kept with %q, re-marked with %q: Remark\n...%s...\nAdmitsFor\n...%s...", c.name, c.upload, c.now, around(got, at), around(want, at))
			continue
		}
		if p := answerOf(t, got).Grants[0].Populations; len(p) != 1 || p[0].Place != c.place || p[0].State != c.state {
			t.Errorf("%s: kept with %q, re-marked with %q: populations %+v; want one, %s, %s", c.name, c.upload, c.now, p, c.place, c.state)
		}
	}
}

// TestRemarkMovesAStateBesideANameDeclared: an owner's id pinned beside an
// owner declared by its name alone is an outsider not known, since the
// declaration does not say what that owner's id is, whether
// repository_owner_id pins the id or a subject's repo:acme@123456/ does.
// Each is kept with one declaration and re-marked with another, each way,
// and the re-mark is AdmitsFor's answer with the owners now: the
// population's state moves with an owner declared by a name, kept or
// declared now, and with nothing else.
func TestRemarkMovesAStateBesideANameDeclared(t *testing.T) {
	ownerID := policyOf(`{"Sid":"Deploy","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity",` +
		`"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:repository_owner_id":"123456"}}}`)
	idForm := policyOf(onGitHub("Deploy", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme@123456/app@7:*"}`))
	for _, c := range []struct {
		name         string
		policy       []byte
		upload, now  string
		place, state string
	}{
		{"an owner id beside a name declared alone", ownerID, "", "github:acme", "outsider", "unknown"},
		{"an owner id once a name declared alone is not", ownerID, "github:acme", "", "outsider", "exact"},
		{"an owner id beside a name declared alone, and another id beside it", ownerID, "github:acme", "github:acme\ngithub:acme@999999", "outsider", "exact"},
		{"an owner id once declared with its name, now by the name alone", ownerID, "github:acme@123456", "github:acme", "outsider", "unknown"},
		{"an id-form subject beside a name declared alone", idForm, "", "github:acme", "outsider", "unknown"},
		{"an id-form subject once a name declared alone is not", idForm, "github:acme", "", "outsider", "exact"},
	} {
		got, want := remarkNow(AdmitsFor(c.policy, []byte(c.upload)), c.now), asPlacedAgain(AdmitsFor(c.policy, []byte(c.now)))
		if !bytes.Equal(got, want) {
			if _, declined := declinedOf(got); declined {
				t.Errorf("%s: kept with %q, re-marked with %q: declined, want AdmitsFor's answer", c.name, c.upload, c.now)
				continue
			}
			at := firstDifference(got, want)
			t.Errorf("%s: kept with %q, re-marked with %q: Remark\n...%s...\nAdmitsFor\n...%s...", c.name, c.upload, c.now, around(got, at), around(want, at))
			continue
		}
		if p := answerOf(t, got).Grants[0].Populations; len(p) != 1 || p[0].Place != c.place || p[0].State != c.state {
			t.Errorf("%s: kept with %q, re-marked with %q: populations %+v; want one, %s, %s", c.name, c.upload, c.now, p, c.place, c.state)
		}
	}
}

// movesOnlyOwners is the check a re-mark makes of one grant's populations,
// given the owners declared and recognised beside it.
func movesOnlyOwners(kept, placed []Population, grant trust.Grant, facts ring.Facts, declared []ring.Declaration) bool {
	return onlyOwnersMoved(kept, placed, grant, facts, declared, declared)
}

// declare is the owners text declares, which the parser must read whole.
func declare(t *testing.T, text string) []ring.Declaration {
	t.Helper()
	d := ring.ReadDeclarations(text)
	if d.Overrun != nil || len(d.Refused) != 0 {
		t.Fatalf("declaration %q: %+v %v", text, d.Overrun, d.Refused)
	}
	return d.Owners
}

// TestRemarkMarksNoNearMiss: every declaration one step from an owner leaves
// the owner a named outsider, and the declaration that names it moves it,
// each re-marked from an answer kept with no owner and from one kept with
// the other declaration, and each AdmitsFor's answer byte for byte. A name
// is not a prefix of a longer one; a name and an id are different owners
// even when they are the same digits; an account is not the organisation
// it is in, nor the organisation its accounts; and GitHub's names compare
// in their own case. A star in a declared name is no near miss: no GitHub
// owner's name holds one, so the line is refused. A name in another case
// leaves the owner's place not known, so an answer kept with it and
// re-marked with the owner's own name is declined: a re-mark moves a state
// only from exact to unknown. An AWS account or organisation declared is
// the reader's, and lets in principals whose callers are not read, so its
// grant lands with anyone, not known.
func TestRemarkMarksNoNearMiss(t *testing.T) {
	subject := func(pattern string) []byte {
		return policyOf(onGitHub("S", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":"`+pattern+`"}`))
	}
	evilSubject, octoSubject := subject("repo:octo-org-evil/*"), subject("repo:octo-org/*")
	// The owner's id pins only as an exact value: a pattern on it admits
	// every id it matches.
	ownerID := policyOf(`{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:repository_owner_id":"123456"}}}`)
	account, _ := ringsCase(t, "34-aws-account")
	organisation := policyOf(`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}}`)
	for _, c := range []struct {
		name        string
		policy      []byte
		miss, owner string
		// missDoubts is whether the miss leaves the owner's place unknown.
		missDoubts bool
		// owned is where the grant lands with the owner declared.
		owned string
	}{
		{"a shorter name that begins alike", evilSubject, "github:octo-org", "github:octo-org-evil", false, "yours"},
		{"a longer name that begins alike", octoSubject, "github:octo-org-evil", "github:octo-org", false, "yours"},
		{"the same name in another case", octoSubject, "github:Octo-Org", "github:octo-org", true, "yours"},
		{"an id written as a name", ownerID, "github:123456", "github:@123456", false, "yours"},
		{"an organisation for an account", account, "aws:o-a1b2c3d4e5", "aws:111122223333", false, "anyone"},
		{"an account for an organisation", organisation, "aws:111122223333", "aws:o-a1b2c3d4e5", false, "anyone"},
	} {
		for _, step := range []struct{ upload, now, place string }{
			{"", c.miss, "outsider"},
			{c.owner, c.miss, "outsider"},
			{"", c.owner, c.owned},
			{c.miss, c.owner, c.owned},
		} {
			got := remarkNow(AdmitsFor(c.policy, []byte(step.upload)), step.now)
			if c.missDoubts && step.upload == c.miss && step.now == c.owner {
				if d, declined := declinedOf(got); !declined || d.Declined != "answer" {
					t.Fatalf("%s, kept with %q, re-marked with %q: %s; want it declined, the place kept unknown placed exact", c.name, step.upload, step.now, clipped(string(got)))
				}
				continue
			}
			if want := asPlacedAgain(AdmitsFor(c.policy, []byte(step.now))); !bytes.Equal(got, want) {
				at := firstDifference(got, want)
				t.Fatalf("%s, kept with %q, re-marked with %q: Remark\n...%s...\nAdmitsFor\n...%s...", c.name, step.upload, step.now, around(got, at), around(want, at))
			}
			a := answerOf(t, got)
			// A principal of "*" is also every AWS service, a grant of its
			// own; the grant the owner pins is the one that moves.
			i := slices.IndexFunc(a.Grants, func(g Grant) bool {
				return slices.ContainsFunc(g.Populations, func(p Population) bool { return len(p.Owners) > 0 })
			})
			if p := a.Grants[max(i, 0)].Placement; i < 0 || !slices.Equal(p, []string{step.place}) {
				t.Fatalf("%s, kept with %q, re-marked with %q: placed %v, want %s", c.name, step.upload, step.now, p, step.place)
			}
			// The near miss moved nothing and is echoed as declaring no owner
			// the role admits; the owner is not.
			unmatched := len(a.Declarations.Unmatched) == 1 && a.Declarations.Unmatched[0].Declaration == step.now
			if unmatched != (step.now == c.miss) {
				t.Fatalf("%s, re-marked with %q: echoed %+v", c.name, step.now, a.Declarations)
			}
		}
	}
}

// TestRemarkDeclinesWhatItCannotSayExactly: the answers Remark declines
// though this engine's AdmitsFor wrote them, and what it declines as no
// answer this build writes. An answer another build kept is declined
// whatever it holds, since the facts and the words it was read with may not
// be this build's; an answer kept after the owners were refused whole kept
// no grant to place again, whichever bound they went past; and beside an
// answer that stopped at its document, owners past their bounds now would
// be refused or not as the document was read or not, which an error does
// not say. Owners past their bounds now are refused by the next upload, or
// never reached by it, whatever else declines the answer. Each decline is
// the whole result. Beside owners past their bounds it says the role keeps
// the answer it has; beside owners within them, that the role is read
// again with them at the next upload, and never that it is updated with
// them: Remark cannot tell an answer this build wrote from a forged one,
// nor which document either stood for, and that document may be one this
// build refuses.
func TestRemarkDeclinesWhatItCannotSayExactly(t *testing.T) {
	policy := grantCase(t, "03-whole-organisation")
	truncated := []byte(`{"Version":"2012-10-17","Statement":`)
	notAnAnswer := []byte("not an answer")
	neitherReadNorRefused := []byte(`{"v":` + strconv.Itoa(Version) + `,"grants":[]}`)
	type decline struct {
		name                  string
		kept                  []byte
		owners, wrote, engine string
		why                   string
	}
	cases := []decline{
		{"another build", Admits(policy), "github:acme", "cloudarq v0.2.0", "cloudarq v0.3.0", "engine"},
		{"a build that names no engine", Admits(policy), "github:acme", "", thisBuild, "engine"},
		{"another build, with the owners it was kept with", AdmitsFor(policy, []byte("github:acme")), "github:acme", "cloudarq v0.2.0-dirty", "cloudarq v0.2.0", "engine"},
		{"another build, for a document this build refuses", Admits(truncated), "github:acme", "cloudarq v0.2.0", "cloudarq v0.3.0", "engine"},
		{"not an answer", notAnAnswer, "github:acme", thisBuild, thisBuild, "answer"},
		{"an answer that read no document and refused none", neitherReadNorRefused, "github:acme", thisBuild, thisBuild, "answer"},
	}
	for _, o := range overruns {
		past := ", where " + overrunWords(*ring.ReadDeclarations(o).Overrun)
		cases = append(cases,
			decline{"owners refused whole at upload" + past, AdmitsFor(policy, []byte(o)), "github:acme", thisBuild, thisBuild, "owners"},
			decline{"owners refused whole at upload and now" + past, AdmitsFor(policy, []byte(o)), o, thisBuild, thisBuild, "owners"},
			decline{"owners refused whole now, beside a document refused" + past, Admits(truncated), o, thisBuild, thisBuild, "owners"},
			decline{"owners refused whole now, beside another build's answer" + past, Admits(policy), o, "cloudarq v0.2.0", "cloudarq v0.3.0", "owners"},
			decline{"owners refused whole now, beside what is not an answer" + past, notAnAnswer, o, thisBuild, thisBuild, "owners"},
			decline{"owners refused whole now, beside an answer that read no document and refused none" + past, neitherReadNorRefused, o, thisBuild, thisBuild, "owners"},
		)
	}
	// Each overrun goes past its own bound, so that the refusal of the owners
	// is recognised in each of the three sentences that say one.
	var bounds []ring.Bound
	for _, o := range overruns {
		bounds = append(bounds, ring.ReadDeclarations(o).Overrun.Bound)
	}
	if !slices.Equal(bounds, []ring.Bound{ring.DeclarationBytes, ring.DeclarationLines, ring.LineBytes}) {
		t.Fatalf("the overruns go past %v", bounds)
	}
	for _, c := range cases {
		got := Remark(c.kept, []byte(c.owners), c.wrote, c.engine)
		d, declined := declinedOf(got)
		if !declined || d.V != Version || d.Declined != c.why {
			t.Errorf("%s: want a decline for %q, got %s", c.name, c.why, got)
			continue
		}
		if plain(d.Spans) != d.Sentence {
			t.Errorf("%s: the decline says %q in spans %+v", c.name, d.Sentence, d.Spans)
		}
		ending := "this role is read again with the owners declared now at the next upload."
		if pastABound(c.owners) {
			ending = "this role keeps the answer it has."
		}
		if strings.Contains(d.Sentence, "updated with") || !strings.HasSuffix(d.Sentence, ending) {
			t.Errorf("%s: the decline says %q, where it promises no update and ends %q", c.name, d.Sentence, ending)
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal(got, &members); err != nil || len(members) != 4 {
			t.Errorf("%s: a decline carries v, declined, sentence and spans and nothing else: %s", c.name, got)
		}
	}
	t.Logf("%d declines examined", len(cases))
}

// TestRemarkWritesAnErrorAlone: an answer that stopped at an error holds
// the error alone, whatever stopped it, so a re-mark of one writes the
// error and nothing else, and declines one that keeps anything beside it
// as not an answer this build writes: what is kept beside an error was
// read from no document. An error kept with rings that place its grant
// your own, and an outsider's answer with an error added and every place
// in it made yours, are declined; so is every member the corpus's answers
// write, added alone to a document refused and to owners refused at
// upload.
func TestRemarkWritesAnErrorAlone(t *testing.T) {
	v := strconv.Itoa(Version)
	yoursBesideAnError := []byte(`{"v":` + v + `,"error":"x","grants":[],"headline":{"sentence":"Nobody outside your own can assume this role.","spans":[]},"rings":[{"place":"yours","label":"Yours","state":"exact","grantNumbers":[1],"sentence":"Only your own repositories can assume this role.","spans":[]}],"nobody":{"grantNumbers":[1],"sentence":"Grant 1 admits nobody.","spans":[]}}`)
	outsider := policyOf(onGitHub("S", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":"repo:evil/*"}`))
	var answer map[string]any
	if err := json.Unmarshal(AdmitsFor(outsider, nil), &answer); err != nil {
		t.Fatal(err)
	}
	answer["error"] = "x"
	madeYours := 0
	var yours func(v any)
	yours = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, m := range x {
				switch {
				case k == "place":
					x[k] = "yours"
					madeYours++
				case k == "placement":
					x[k] = []any{"yours"}
					madeYours++
				default:
					yours(m)
				}
			}
		case []any:
			for _, m := range x {
				yours(m)
			}
		}
	}
	yours(answer)
	outsiderMadeYours, err := json.Marshal(answer)
	if err != nil || madeYours == 0 {
		t.Fatalf("the outsider's answer made yours in %d places: %v", madeYours, err)
	}
	for name, kept := range map[string][]byte{
		"an error kept with rings placing its grant yours":               yoursBesideAnError,
		"an outsider's answer with an error added and every place yours": outsiderMadeYours,
	} {
		if got := remarkNow(kept, "github:acme"); !isDeclinedAs(got, "answer") {
			t.Errorf("%s, re-marked with github:acme: not declined as no answer this build writes: %s", name, clipped(string(got)))
		}
	}

	truncated := []byte(`{"Version":"2012-10-17","Statement":`)
	refused := Admits(truncated)
	if got, want := remarkNow(refused, "github:acme"), []byte(`{"v":`+v+`,"error":`+strconv.Quote(answerOf(t, refused).Error)+`,"grants":[],"placedAgain":true}`); !bytes.Equal(got, want) {
		t.Errorf("a document refused, re-marked:\n%s\nwant the error alone, placed again:\n%s", got, want)
	}
	errors := map[string][]byte{
		"a document refused":       refused,
		"owners refused at upload": AdmitsFor(grantCase(t, "03-whole-organisation"), []byte(overruns[1])),
	}
	examined, passed := map[string]int{}, map[string]int{}
	first := map[string]string{}
	beside := func(member string, value json.RawMessage) {
		for name, kept := range errors {
			members := jsonMembers(t, kept)
			members[member] = value
			b, err := json.Marshal(members)
			if err != nil {
				t.Fatal(err)
			}
			examined[member]++
			if got := remarkNow(b, ""); !isDeclinedAs(got, "answer") {
				passed[member]++
				if first[member] == "" {
					first[member] = name + ", given " + clipped(string(got))
				}
			}
		}
	}
	for _, doc := range everyCorpusDocument(t) {
		for member, value := range jsonMembers(t, AdmitsFor(doc.raw, []byte(doc.owners))) {
			if member != "v" && member != "error" && (member != "grants" || string(value) != "[]") {
				beside(member, value)
			}
		}
	}
	beside("rcpsDoNotApply", json.RawMessage(`"not-a-member"`))
	for _, member := range []string{"unwrapped", "document", "grants", "headline", "rings", "beside", "refused", "nobody", "declarations", "rcpsDoNotApply", "bounds", "remarks"} {
		if examined[member] == 0 {
			t.Errorf("%s: no answer of the corpus writes it, so nothing was examined", member)
		}
		if passed[member] > 0 {
			t.Errorf("%s: %d of %d errors kept with it beside them were not declined as no answer this build writes; the first: %s", member, passed[member], examined[member], first[member])
		}
	}
	t.Logf("errors kept with a member beside them, by member: %v", examined)
}

// isDeclinedAs reports whether what Remark returned is a decline for why.
func isDeclinedAs(got []byte, why string) bool {
	d, ok := declinedOf(got)
	return ok && d.Declined == why
}

// grantsEdited is an answer with every grant edited, as a caller that keeps a
// typed subset of the answer passes it back.
func grantsEdited(t fataler, kept []byte, edit func(grant map[string]any)) []byte {
	var answer map[string]any
	if err := json.Unmarshal(kept, &answer); err != nil {
		t.Fatalf("the answer kept is not JSON: %v", err)
	}
	grants, _ := answer["grants"].([]any)
	for _, g := range grants {
		edit(g.(map[string]any))
	}
	b, err := json.Marshal(answer)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return b
}

// TestRemarkDeclinesAnAnswerMissingWhatPlacedIt: a caller that keeps a typed
// subset of an answer may pass it back without a member of its grants. The
// populations carry two facts the parser read of the statement and the
// answer states nowhere else, whether it modelled the principal and whom a
// statement naming no issuer admits; without them a grant would be placed
// from its terms alone, as if the parser had read its principal. The notes
// carry the caveats; without them a set read in part is rebuilt as read in
// full, and a grant placed with the whole platform as unknown, because a
// constraint on it was not read, is placed there exactly. Every answer of
// the corpus that loses a member one of its grants states is declined as
// not an answer this build writes; first among them a principal the parser
// does not model, an S3 bucket, pinned to an account, which is anyone's and
// would otherwise land in the user's own ring.
func TestRemarkDeclinesAnAnswerMissingWhatPlacedIt(t *testing.T) {
	notModelled := corpusDocument{
		path: "a principal the parser does not model, pinned to an account",
		raw:  policyOf(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:s3:::deploy-bucket"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalAccount":"111122223333"}}}`),
	}
	docs := append([]corpusDocument{notModelled}, everyCorpusDocument(t)...)
	placed := func(g Grant) bool { return len(g.Populations) > 0 }
	caveated := func(g Grant) bool {
		return slices.ContainsFunc(g.Notes, func(n Note) bool { return n.Kind == "caveat" })
	}
	for _, missing := range []struct {
		name   string
		states func(Grant) bool
		edit   func(grant map[string]any)
	}{
		{"populations absent", placed, func(g map[string]any) { delete(g, "populations") }},
		{"populations empty", placed, func(g map[string]any) { g["populations"] = []any{} }},
		{"populations null", placed, func(g map[string]any) { g["populations"] = nil }},
		{"notes absent", caveated, func(g map[string]any) { delete(g, "notes") }},
		{"notes empty", caveated, func(g map[string]any) { g["notes"] = []any{} }},
	} {
		examined, declined := 0, 0
		var first string
		for _, doc := range docs {
			kept := Admits(doc.raw)
			a := answerOf(t, kept)
			if !slices.ContainsFunc(a.Grants, missing.states) {
				continue
			}
			examined++
			// Every owner the answer pins is declared, and one of each kind,
			// so that a grant placed from its terms alone moves if it can.
			owners := strings.Join(append(pinnedOwners(a), everyKindOfOwner...), "\n")
			got := remarkNow(grantsEdited(t, kept, missing.edit), owners)
			if d, ok := declinedOf(got); ok && d.Declined == "answer" {
				declined++
				continue
			}
			if first == "" {
				var headline string
				if h := answerOf(t, got).Headline; h != nil {
					headline = h.Sentence
				}
				first = fmt.Sprintf("%s, re-marked with %q: placed %v under %q", doc.path, owners, placementsOf(t, got), headline)
			}
		}
		t.Logf("%s: %d answers examined, %d declined as not an answer", missing.name, examined, declined)
		if examined == 0 {
			t.Errorf("%s: no answer states what was removed, so nothing was examined", missing.name)
		}
		if declined != examined {
			t.Errorf("%s: %d of %d answers were re-marked rather than declined; the first: %s", missing.name, examined-declined, examined, first)
		}
	}
}

// The universe the generated policies are written in. It is small on
// purpose, so that a declaration drawn from it often names an owner a
// policy drawn from it pins, and often nearly does.
var (
	remarkGitHubNames = []string{"acme", "Acme", "beta", "gamma", "octo-org", "octo-org-evil", "Octo-Org"}
	remarkGitHubIDs   = []string{"123456", "654321", "1234567"}
	remarkAccounts    = []string{"111122223333", "444455556666", "111122223334"}
	remarkOrgs        = []string{"o-a1b2c3d4e5", "o-f6g7h8i9j0"}
	remarkProviders   = []string{"arn:aws:iam::123456789012:saml-provider/CorpIdP", "arn:aws:iam::123456789012:saml-provider/CorpIdQ"}
	remarkEKS         = "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"

	// remarkOperators are the condition operators a generated condition is
	// written under: those that pin, those that read a set, those that
	// widen to whether a key exists, and those the parser does not
	// evaluate, so that a grant is rebuilt with Unknowns and caveats as well
	// as with exact values, patterns and unions.
	remarkOperators = []string{
		"StringEquals", "StringEquals", "StringEquals", "StringLike", "StringLike", "StringLike",
		"StringEqualsIfExists", "StringLikeIfExists", "ForAnyValue:StringEquals", "ForAllValues:StringLike",
		"StringNotEquals", "StringNotLike", "StringEqualsIgnoreCase", "ArnLike",
	}
)

// remarkGitHubValue draws a value for a GitHub claim: what pins an owner by
// name or by id, what nearly does, what pins nothing, and what the parser
// cannot read.
func remarkGitHubValue(t *rapid.T, claim string) string {
	name := rapid.SampledFrom(remarkGitHubNames).Draw(t, "name")
	id := rapid.SampledFrom(remarkGitHubIDs).Draw(t, "id")
	byClaim := map[string][]string{
		"sub": {
			"repo:" + name + "/*", "repo:" + name + "/infra:ref:refs/heads/main", "repo:" + name + "@" + id + "/*",
			"repo:" + name + "*", "repo:*", "repo:" + name + "/${aws:username}", "repo:" + name + "/${*}",
		},
		"repository_owner":    {name, name, name + "*", "octo-*"},
		"repository_owner_id": {id, id, id[:3] + "*"},
		"repository_id":       {"456789"},
		"job_workflow_ref":    {name + "/deploy/.github/workflows/release.yml@refs/heads/main"},
		"aud":                 {"sts.amazonaws.com", "https://github.com/" + name},
	}
	return rapid.SampledFrom(byClaim[claim]).Draw(t, "value")
}

// remarkConditions draws a statement's Condition: up to three conditions,
// most often two or three, each under an operator, on a key, with up to
// remarkValues values. Two values are a union, two conditions on one claim
// meet, and two claims that pin are two pins; so a population is pinned by
// several owners in both of the ways the answer flattens into one list.
func remarkConditions(t *rapid.T, keys []string, value func(*rapid.T, string) string) map[string]map[string][]string {
	conditions := map[string]map[string][]string{}
	for range rapid.SampledFrom([]int{0, 1, 2, 2, 3, 3}).Draw(t, "conditions") {
		operator := rapid.SampledFrom(remarkOperators).Draw(t, "operator")
		key := rapid.SampledFrom(keys).Draw(t, "key")
		n := rapid.IntRange(1, remarkValues).Draw(t, "values")
		var vs []string
		for range n {
			vs = append(vs, value(t, key))
		}
		if conditions[operator] == nil {
			conditions[operator] = map[string][]string{}
		}
		conditions[operator][key] = vs
	}
	return conditions
}

// remarkValues is how many values a generated condition may hold.
const remarkValues = 3

// remarkStatement is one statement of a generated policy, and the sets its
// grants are met with, in turn, once it is read: what further conditions on
// its claims would require, in eval's terms, since the reader writes no such
// set (admitsMeeting says why).
type remarkStatement struct {
	text string
	meet []eval.AdmittedSet
}

// meetable is a claim a statement's grants are met on, and the patterns
// drawn for it, each written so that it pins an owner, nearly does, or
// overlaps a pattern the statement's own conditions write.
type meetable struct {
	claim    string
	patterns []string
}

var (
	gitHubMeetable = []meetable{
		{"sub", []string{"repo:acme/*", "repo:beta/*", "repo:octo-org*", "*:ref:refs/heads/main", "repo:*/infra:*"}},
		{"repository_owner", []string{"ac*", "*me", "octo-*"}},
		{"job_workflow_ref", []string{"acme/*", "*@refs/heads/main"}},
	}
	awsMeetable = []meetable{
		{"aws:principalarn", []string{"arn:aws:iam::111122223333:*", "arn:aws:iam::*:role/deploy", "arn:aws:iam::1111*"}},
		{"aws:principalaccount", []string{"1111*", "*3333"}},
		{"aws:principalorgid", []string{"o-a1b2*", "o-*e5"}},
	}
	eksMeetable = []meetable{
		{"sub", []string{"system:serviceaccount:deploy:*", "system:serviceaccount:*:runner"}},
	}
)

// genRemarkMeet draws what a statement's grants are met with once it is
// read: nothing seven times in ten, since only a policy read as written
// counts toward the mixed re-marks; patterns on its claims twice, so that a
// claim holds an intersection, a union of intersections, or the grant
// several terms; or once, under an Allow, the two lists of termsToTheBound,
// past the bound three times in four, since an answer of 256 terms takes
// most of the run to render and decode. rapid shrinks a draw toward the
// bottom of its range, so a failure shrinks to the fewest statements met
// that show it.
func genRemarkMeet(t *rapid.T, effect string, claims []meetable) []eval.AdmittedSet {
	switch rapid.IntRange(0, 9).Draw(t, "met with") {
	case 7, 8:
		if len(claims) == 0 {
			return nil
		}
		var terms []eval.Term
		for range rapid.IntRange(1, 3).Draw(t, "met terms") {
			term := eval.Term{}
			for range rapid.IntRange(1, 2).Draw(t, "met claims") {
				m := rapid.SampledFrom(claims).Draw(t, "met claim")
				term[eval.ClaimKey(m.claim)] = genRemarkPatterns(t, m.patterns)
			}
			terms = append(terms, term)
		}
		return []eval.AdmittedSet{eval.NewAdmittedSet(terms...)}
	case 9:
		if effect == "Allow" {
			return termsToTheBound(rapid.SampledFrom([]int{17, 17, 17, 16}).Draw(t, "terms on actor"))
		}
	}
	return nil
}

// genRemarkPatterns draws a set of patterns on one claim: a pattern, either
// of two, both of two, or both of two or a third, which eval writes as a
// pattern, a union, an intersection, and a union holding an intersection.
func genRemarkPatterns(t *rapid.T, patterns []string) eval.StringSet {
	pattern := func(label string) eval.StringSet { return eval.Glob(rapid.SampledFrom(patterns).Draw(t, label)) }
	switch rapid.IntRange(0, 3).Draw(t, "patterns") {
	case 1:
		return pattern("pattern").Join(pattern("or"))
	case 2:
		return pattern("pattern").Meet(pattern("and"))
	case 3:
		return pattern("pattern").Meet(pattern("and")).Join(pattern("or"))
	}
	return pattern("pattern")
}

// termsAtTheBound is the most terms eval keeps in a set; one more widens it.
const termsAtTheBound = 256

// termsToTheBound is two lists of terms, each term a pattern on a claim no
// generated condition names, so that none dies when met with a grant's one
// term: first terms on actor, then 16 on workflow. Met in turn with such a
// grant they make first × 16 terms: 256 with 16, at eval's bound, which it
// keeps; 272 with 17, past it, which eval widens to everything, with a
// caveat saying so.
func termsToTheBound(first int) []eval.AdmittedSet {
	list := func(claim string, n int) eval.AdmittedSet {
		terms := make([]eval.Term, n)
		for i := range terms {
			terms[i] = eval.Term{eval.ClaimKey(claim): eval.Glob(claim + "-" + strconv.Itoa(i) + "-*")}
		}
		return eval.NewAdmittedSet(terms...)
	}
	return []eval.AdmittedSet{list("actor", first), list("workflow", 16)}
}

// admitsMeeting is the answer admits renders for a policy and owners, with
// the grants of each statement given met, after the policy is read and
// before any grant is placed, with that statement's sets in turn. The AWS
// reader writes only some of the sets Remark must rebuild all the same: of
// two conditions it reads on one claim, either one names a value under
// StringEquals, which decides the meeting, or they are StringLike and
// StringEqualsIgnoreCase on sub, which it reads as
// sub=(like:... & anycase:...), a claim of several patterns that meet, and
// as a union of such claims where either names several values; two
// StringLike patterns that meet on one claim need the StringLike block or
// the key written twice, which it reads as not known; and it reads a
// statement as one term, so no set it reads comes near eval's term bound.
// Met here, the sets are rendered and placed by admits' own functions and
// the one classifier. With nothing to meet it is AdmitsFor's answer, and
// the generated property holds it to that on every draw, so that the two
// cannot drift apart.
func admitsMeeting(t fataler, policy, owners []byte, met map[int][]eval.AdmittedSet) []byte {
	r, err := readPolicy(policy)
	declared := ring.ReadDeclarations(string(owners))
	if err != nil || declared.Overrun != nil {
		// No grant was read, so nothing is met.
		return AdmitsFor(policy, owners)
	}
	for i, s := range r.statements {
		for _, set := range met[s] {
			r.grants[i].Admits = r.grants[i].Admits.Meet(set)
		}
	}
	a := Answer{V: Version, Document: r.document(), Grants: []Grant{}}
	placed := r.place(declared, "")
	for i := range r.grants {
		grant, err := r.grant(i, &placed[i])
		if err != nil {
			t.Fatalf("grant %d of %s does not render once met: %v", i+1, policy, err)
		}
		grant.Placement, grant.PlacementState, grant.Populations = placed[i].stated(r.grants[i], deniesOf(r.grants))
		r.ways(i, &placed[i], &grant, a.Document)
		a.Grants = append(a.Grants, grant)
	}
	a.fixes(r, &placing{read: r, declared: declared, placed: placed})
	a.rings(placed, r.grants, declared)
	e := &encoder{}
	e.answer(a)
	return e.b
}

// genRemarkStatement draws one statement, of every kind of principal the
// classifier places: GitHub's issuer, most often, since its claims pin
// owners by name and by id; an AWS principal pinned by account or
// organisation; a SAML provider; a per-tenant issuer; and a service, anyone
// at all and a principal the parser does not model. Beside it, what its
// grants are met with once read.
func genRemarkStatement(t *rapid.T) remarkStatement {
	effect := rapid.SampledFrom([]string{"Allow", "Allow", "Allow", "Deny"}).Draw(t, "effect")
	var principal, action string
	var conditions map[string]map[string][]string
	var claims []meetable
	switch rapid.IntRange(0, 9).Draw(t, "principal kind") {
	case 0, 1, 2, 3, 4:
		principal, action = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`, `"sts:AssumeRoleWithWebIdentity"`
		var keys []string
		for _, claim := range []string{"sub", "sub", "repository_owner", "repository_owner_id", "repository_id", "job_workflow_ref", "aud"} {
			keys = append(keys, "token.actions.githubusercontent.com:"+claim)
		}
		conditions = remarkConditions(t, keys, func(t *rapid.T, key string) string {
			return remarkGitHubValue(t, strings.TrimPrefix(key, "token.actions.githubusercontent.com:"))
		})
		claims = gitHubMeetable
	case 5, 6:
		principal = rapid.SampledFrom([]string{`"*"`, `{"AWS":"*"}`, `{"AWS":"111122223333"}`, `{"AWS":"arn:aws:iam::444455556666:role/deploy"}`, `{"AWS":["111122223333","444455556666"]}`}).Draw(t, "aws principal")
		action = `"sts:AssumeRole"`
		conditions = remarkConditions(t, []string{"aws:PrincipalAccount", "aws:PrincipalOrgID", "aws:PrincipalArn", "aws:SourceAccount", "sts:ExternalId"}, func(t *rapid.T, key string) string {
			account := rapid.SampledFrom(remarkAccounts).Draw(t, "account")
			return rapid.SampledFrom(map[string][]string{
				"aws:PrincipalAccount": {account, account[:4] + "*"},
				"aws:PrincipalOrgID":   {rapid.SampledFrom(remarkOrgs).Draw(t, "organisation"), "o-a1b2*"},
				"aws:PrincipalArn":     {"arn:aws:iam::" + account + ":role/*", "arn:aws:iam::" + account + ":root", "arn:aws:iam::1111*"},
				"aws:SourceAccount":    {account},
				"sts:ExternalId":       {"vendor-abc"},
			}[key]).Draw(t, "value")
		})
		claims = awsMeetable
	case 7:
		principal = `{"Federated":"` + rapid.SampledFrom(remarkProviders).Draw(t, "provider") + `"}`
		action = rapid.SampledFrom([]string{`"sts:AssumeRoleWithSAML"`, `["sts:AssumeRoleWithSAML","sts:TagSession"]`}).Draw(t, "saml action")
		conditions = map[string]map[string][]string{"StringEquals": {"SAML:aud": {"https://signin.aws.amazon.com/saml"}}}
	case 8:
		principal, action = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/`+strings.TrimPrefix(remarkEKS, "https://")+`"}`, `"sts:AssumeRoleWithWebIdentity"`
		conditions = map[string]map[string][]string{"StringEquals": {strings.TrimPrefix(remarkEKS, "https://") + ":sub": {"system:serviceaccount:deploy:runner"}}}
		claims = eksMeetable
	default:
		principal = rapid.SampledFrom([]string{
			`"*"`, `{"Service":"sns.amazonaws.com"}`, `{"Service":"rolesanywhere.amazonaws.com"}`,
			`{"CanonicalUser":"79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"}`,
			`{"Federated":"accounts.google.com"}`,
		}).Draw(t, "other principal")
		action = rapid.SampledFrom([]string{`"sts:AssumeRole"`, `"sts:AssumeRoleWithSAML"`, `"sts:*"`, `["sts:AssumeRole","sts:AssumeRoleWithSAML"]`, `"sts:AssumeRoleWithWebIdentity"`}).Draw(t, "other action")
	}
	condition, err := json.Marshal(conditions)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return remarkStatement{
		text: `{"Effect":"` + effect + `","Principal":` + principal + `,"Action":` + action + `,"Condition":` + string(condition) + `}`,
		meet: genRemarkMeet(t, effect, claims),
	}
}

// remarkDeclarable is every line a generated declaration is drawn from:
// each owner the generated policies can pin, the near misses of each, and
// lines the grammar refuses.
var remarkDeclarable = []string{
	"github:acme", "github:Acme", "github:beta", "github:gamma", "github:octo-org", "github:Octo-Org", "github:octo-org-evil", "github:octo-*",
	"github:@123456", "github:123456", "github:acme@123456", "github:beta@654321", "github:@654321", "github:@1234567",
	"aws:111122223333", "aws:444455556666", "aws:111122223334", "aws:o-a1b2c3d4e5", "aws:o-f6g7h8i9j0",
	"saml:" + remarkProviders[0], "saml:" + remarkProviders[1], "issuer:" + remarkEKS,
	"gitlab:acme", "github:acme/infra", "acme",
}

// genRemarkOwners draws a declaration: each owner the policy pins with one
// chance in two, so that a population of several owners is often declared
// in part; each line of remarkDeclarable with one chance in four; and now
// and then one past a bound. rapid shrinks a draw toward the bottom of its
// range, so a line is declared, and a bound passed, only at the top of
// theirs: a failure shrinks to the fewest owners that show it.
func genRemarkOwners(t *rapid.T, label string, pinned []string) string {
	if rapid.IntRange(0, 24).Draw(t, label+" past a bound") == 24 {
		return rapid.SampledFrom(overruns).Draw(t, label+" overrun")
	}
	var lines []string
	for _, d := range pinned {
		if rapid.Bool().Draw(t, label+" pinned "+d) {
			lines = append(lines, d)
		}
	}
	for _, d := range remarkDeclarable {
		if rapid.IntRange(0, 3).Draw(t, label+" "+d) == 3 {
			lines = append(lines, d)
		}
	}
	return strings.Join(lines, "\n")
}

// mixed reports how a re-marked answer places a population pinned by
// several owners of which some, not all, are declared: in the user's own
// ring, when one pin of several is declared whole, and with a named
// outsider, when a pin of several owners is declared in part.
func mixed(a Answer) (yours, outsider bool) {
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			declared := 0
			for _, o := range p.Owners {
				if o.Declared {
					declared++
				}
			}
			if declared == 0 || declared == len(p.Owners) {
				continue
			}
			switch p.Place {
			case "yours", "people":
				yours = true
			case "outsider":
				outsider = true
			}
		}
	}
	return yours, outsider
}

// grantShapes counts the grants a property re-marked by what Remark had to
// rebuild them from, so that a run says which shapes it examined. The
// generated property requires three of the counts, for the shapes the sets
// it meets into its grants make: two of them the reader writes on sub
// alone, and the third nowhere; the others are logged, and a shape
// the generator does not reach shows as a zero to whoever reads the run.
type grantShapes struct {
	grants, unknown, severalReasons, union, intersection, unionOfIntersections int
	caveat, widened, severalTerms, atTheBound, beyond, notModelled, issuerless int
}

func (c *grantShapes) add(a Answer) {
	for _, g := range a.Grants {
		c.grants++
		has := func(row func(Claim) bool) bool {
			return slices.ContainsFunc(g.Terms, func(rows []Claim) bool { return slices.ContainsFunc(rows, row) })
		}
		basis := func(b ...string) bool {
			return slices.ContainsFunc(g.Populations, func(p Population) bool { return slices.Contains(b, p.Basis) })
		}
		caveat := func(n Note) bool { return n.Kind == "caveat" }
		for _, counted := range []struct {
			n  *int
			is bool
		}{
			{&c.unknown, has(func(r Claim) bool { return strings.HasPrefix(r.Rendered, "?(") })},
			{&c.severalReasons, has(func(r Claim) bool { return strings.HasPrefix(r.Rendered, "?(") && strings.Contains(r.Rendered, `", "`) })},
			{&c.union, has(func(r Claim) bool { return r.Constraint.Kind == kindUnion })},
			{&c.intersection, has(func(r Claim) bool { return strings.Contains(r.Rendered, " & ") })},
			{&c.unionOfIntersections, has(func(r Claim) bool { return listsDeep(r.Rendered) == 2 })},
			{&c.caveat, slices.ContainsFunc(g.Notes, caveat)},
			{&c.widened, slices.ContainsFunc(g.Notes, func(n Note) bool { return caveat(n) && strings.Contains(n.Message, "term count exceeded") })},
			{&c.severalTerms, len(g.Terms) > 1},
			{&c.atTheBound, len(g.Terms) == termsAtTheBound},
			{&c.beyond, g.Beyond},
			{&c.notModelled, basis(ring.PrincipalNotModelled.String())},
			{&c.issuerless, basis(ring.AnyService.String(), ring.AccountSAMLProviders.String(), ring.AnyIssuer.String())},
		} {
			if counted.is {
				*counted.n++
			}
		}
	}
}

// TestRemarkIsAdmitsForOnGeneratedPolicies is the property over trust
// policies the corpus does not hold: populations pinned through unions,
// through several claims and through conditions that meet, under every
// operator, re-marked from declarations drawn at upload and now. The
// corpus holds few populations of several owners, so the proof that pins
// are kept apart rests here, and it counts the re-marks that prove it: a
// population re-marked with some of its owners declared that lands in the
// user's ring, and one that stays with a named outsider. Either count at
// zero fails, since then the generator proved nothing about it.
//
// An answer AdmitsFor writes holds a claim of several patterns that meet,
// or a union holding such claims, only where StringLike and
// StringEqualsIgnoreCase are both on sub, and never a set eval widened past
// its term bound, since the reader writes no other (admitsMeeting says
// why); Remark rebuilds each from its rendering all the same, and must give
// the reader's answer on sub now and on any other claim the day the reader
// meets patterns there. So a drawn statement's grants
// may be met, once read, with patterns on its claims or with terms up to
// and past the bound, and the answer held to is admits' with those sets in
// place; a count of zero grants holding any of the three fails as well.
func TestRemarkIsAdmitsForOnGeneratedPolicies(t *testing.T) {
	var r remarks
	var shapes grantShapes
	mixedYours, mixedOutsider := 0, 0
	// Two thousand policies rather than rapid's hundred: a population
	// declared in part lands in the user's ring in about one draw in a
	// hundred, and the check below fails on a count of zero.
	for range 20 {
		rapid.Check(t, func(t *rapid.T) {
			statements := rapid.SliceOfN(rapid.Custom(genRemarkStatement), 1, 3).Draw(t, "statements")
			texts := make([]string, len(statements))
			met := map[int][]eval.AdmittedSet{}
			var metWith []string
			for i, s := range statements {
				texts[i] = s.text
				if len(s.meet) == 0 {
					continue
				}
				met[i] = s.meet
				var sets []string
				for _, set := range s.meet {
					sets = append(sets, set.String())
				}
				metWith = append(metWith, fmt.Sprintf("statement %d met with %s", i, strings.Join(sets, " and then ")))
			}
			raw := policyOf(texts...)
			policy := answersBy(raw, func(owners []byte) []byte { return admitsMeeting(t, raw, owners, met) })
			pinned := pinnedOwners(answerOf(t, policy.with("")))
			upload, now := genRemarkOwners(t, "upload", pinned), genRemarkOwners(t, "now", pinned)
			if read, want := admitsMeeting(t, raw, []byte(upload), nil), AdmitsFor(raw, []byte(upload)); !bytes.Equal(read, want) {
				at := firstDifference(read, want)
				t.Fatalf("met with nothing, the answer is not AdmitsFor's:\n...%s...\nAdmitsFor\n...%s...\npolicy: %s", around(read, at), around(want, at), raw)
			}
			form := rapid.SampledFrom(keptForms).Draw(t, "kept form")
			shapes.add(answerOf(t, policy.with("")))
			name := "generated (" + form.name + ")"
			if len(metWith) > 0 {
				name += ", " + strings.Join(metWith, "; ")
			}
			// Only a policy read as written counts toward the mixed re-marks:
			// a union of patterns met into a grant pins several owners of
			// its own, and would keep both counts above zero for a
			// generator whose policies pin no population by several.
			if !r.hold(t, name, policy, upload, now, form.form) || len(met) > 0 || bytes.Equal(policy.with(upload), policy.with(now)) {
				return
			}
			yours, outsider := mixed(answerOf(t, policy.with(now)))
			if yours {
				mixedYours++
			}
			if outsider {
				mixedOutsider++
			}
		})
	}
	t.Logf("%d re-marks: %d AdmitsFor's bytes (%d moved a grant), %d declined for the owners; mixed re-marks: %d in the user's ring, %d with a named outsider",
		r.equal+r.declinedForOwners, r.equal, r.moved, r.declinedForOwners, mixedYours, mixedOutsider)
	t.Logf("grants drawn %+v", shapes)
	if mixedYours == 0 || mixedOutsider == 0 {
		t.Fatalf("mixed re-marks: %d in the user's ring, %d with a named outsider; both must be positive, or no population of several owners was re-marked", mixedYours, mixedOutsider)
	}
	if shapes.intersection == 0 || shapes.unionOfIntersections == 0 || shapes.widened == 0 {
		t.Fatalf("grants drawn with an intersection: %d, with a union of intersections: %d, widened past the term bound: %d; each must be positive, or Remark's rebuild of that set was not examined", shapes.intersection, shapes.unionOfIntersections, shapes.widened)
	}
}

// recognisedAnswers are the answers a scan's findings keep for roles that
// trust the account the scan read, beside one or more other owners, and
// for roles that trust none of them, each with the policy it was read from
// and the owners declared at upload.
// configHeldTrust is AWS Config held to the account the scan reads, as
// Config's page tells a trust to hold it, which the findings place as
// acting for the account's own resources; configHeldElsewhere, held to
// another account, which they do not.
const (
	configHeldTrust     = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"AWS:SourceAccount":"` + bundleAccount + `"}}}]}`
	configHeldElsewhere = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"AWS:SourceAccount":"444455556666"}}}]}`
)

func recognisedAnswers(t *testing.T) (kept []struct {
	policy, upload string
	answer         []byte
}) {
	t.Helper()
	documents := []string{ownAccountTrust, ownAndManaging, managementTrust, githubTrust, orgTrust, configHeldTrust, configHeldElsewhere}
	var roles []testRole
	for i, d := range documents {
		roles = append(roles, testRole{"role" + strconv.Itoa(i), d})
	}
	bundle := bundleOf(t, organizationMember(management, nil), roles...)
	for _, upload := range []string{"", "aws:" + management, "aws:" + bundleAccount} {
		for i, role := range findingsOf(t, bundle, upload).Roles {
			kept = append(kept, struct {
				policy, upload string
				answer         []byte
			}{documents[i], upload, role.Answer})
		}
	}
	return kept
}

// TestRemarkKeepsTheAccountRecognised: an answer a scan kept, re-marked
// with the owners declared now, is the answer the findings give its policy
// with those owners and the account the scan read recognised still, in
// every form a caller keeps it in, placed with the memberships the scan
// read, the account read and the account that manages its Organization,
// which the answer keeps. The account is the reader's whatever they
// declare, so no declaration made later drops it. Where the role is, an
// account its Organization's management account manages, its findings say
// as the answer kept it (located), and as the memberships it kept say it,
// where it kept no finding. A finding's keys are the ones the answer kept
// it with, if any: the findings give its policy none, as they name no
// role.
func TestRemarkKeepsTheAccountRecognised(t *testing.T) {
	member, _ := ring.HeldMember(bundleAccount, orgID)
	manager, _ := ring.HeldMember(management, orgID)
	recognised := append(Bundle{Account: bundleAccount}.recognised(), member, manager)
	marked := 0
	for _, k := range recognisedAnswers(t) {
		for _, now := range []string{"", "aws:" + management, "aws:" + bundleAccount, "github:acme", "aws:" + orgID} {
			want := located(admitsWith(nil, []byte(k.policy), []byte(now), bundleAccount, recognised), "no")
			for _, kf := range keptForms {
				got := remarkNow(kf.form(t, k.answer), now)
				if !bytes.Equal(unkeyed(got), asPlacedAgain(want)) {
					t.Fatalf("%s, kept with %+q, re-marked %s with %+q:\n got %s\nwant %s", k.policy, k.upload, kf.name, now, got, want)
				}
				for _, f := range keyedFindings(t, got) {
					if f.id != "" && !slices.Contains(keyedFindings(t, k.answer), f) {
						t.Fatalf("%s, kept with %+q, re-marked %s with %+q: the finding %+v is keyed as none kept was", k.policy, k.upload, kf.name, now, f)
					}
				}
			}
			if a := answerOf(t, want); a.Declarations != nil && len(a.Declarations.Recognitions) > 0 {
				marked++
			}
		}
	}
	if marked == 0 {
		t.Fatal("no answer re-marked recognised an owner; the property examined nothing")
	}
}

// TestRemarkDeclinesARecognitionItWouldNotWrite: the owners recognised are
// the account a scan read and nothing else, so an answer that recognises
// anything this build would not, or whose owners and echo disagree on what
// is recognised, is declined, never re-marked as though it were the reader's.
func TestRemarkDeclinesARecognitionItWouldNotWrite(t *testing.T) {
	var own, managed []byte
	for _, k := range recognisedAnswers(t) {
		switch {
		case k.policy == ownAccountTrust && k.upload == "":
			own = k.answer
		case k.policy == managementTrust && k.upload == "":
			managed = k.answer
		}
	}
	echo := func(answer []byte, recognitions any) []byte {
		var v map[string]any
		if err := json.Unmarshal(answer, &v); err != nil {
			t.Fatal(err)
		}
		d := v["declarations"].(map[string]any)
		if recognitions == nil {
			delete(d, "recognitions")
		} else {
			d["recognitions"] = recognitions
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	one := func(declaration, sentence string) []any {
		return []any{map[string]any{"declaration": declaration, "sentence": sentence}}
	}
	const why = "recognised: the account this scan read"
	for _, c := range []struct {
		name   string
		answer []byte
	}{
		{"the recognitions dropped", echo(own, nil)},
		{"a GitHub owner recognised", echo(own, one("github:acme", why))},
		{"the Organization recognised", echo(own, one("aws:"+orgID, why))},
		{"another account recognised beside a pin to it", echo(managed, one("aws:"+management, why))},
		{"a second account recognised", echo(own, append(one("aws:"+bundleAccount, why), one("aws:444455556666", why)...))},
		{"an account recognised for another reason", echo(own, one("aws:"+bundleAccount, "declared as yours"))},
		{"an account recognised in a form no declaration writes", echo(own, one(" aws:"+bundleAccount, why))},
		{"two lines recognised", echo(own, one("aws:"+bundleAccount+"\naws:"+management, why))},
	} {
		for _, now := range []string{"", "aws:" + management} {
			if d, ok := declinedOf(remarkNow(c.answer, now)); !ok || d.Declined != "answer" {
				t.Errorf("%s, re-marked with %+q: %s", c.name, now, remarkNow(c.answer, now))
			}
		}
	}
}

// hasRecognition reports whether an answer echoes an owner recognised.
func hasRecognition(t fataler, b []byte) bool {
	a := answerOf(t, b)
	return a.Declarations != nil && len(a.Declarations.Recognitions) > 0
}

// recognisedRemarks counts what the property that Remark keeps the account
// recognised examined, beside what remarks counts: re-marks of an answer
// that recognised the account into one that recognises it still, and those
// in which recognising it moved a grant from where the owners alone place
// it.
type recognisedRemarks struct {
	kept, mattered atomic.Int64
}

// holdRecognised holds Remark to the findings for one policy read from one
// account: the answer the findings give with the owners at upload,
// re-marked with the owners now, is the answer they give with the owners
// now, the account recognised still, as remarks.hold holds it to AdmitsFor.
func (n *recognisedRemarks) hold(t fataler, r *remarks, name string, policy, plain *answers, upload, now string, form func(fataler, []byte) []byte) {
	if !r.hold(t, name, policy, upload, now, form) {
		return
	}
	if hasRecognition(t, policy.with(upload)) && hasRecognition(t, policy.with(now)) {
		n.kept.Add(1)
	}
	if !slices.EqualFunc(policy.placements(t, now), plain.placements(t, now), slices.Equal) {
		n.mattered.Add(1)
	}
}

// recognising are the findings' answers for a policy read from account, by
// the declaration they are given: of a role on the account's own path, since
// a scan that reads an account reads each role's path.
func recognising(policy []byte, account string) *answers {
	return answersBy(policy, func(owners []byte) []byte { return listedOn(ring.AccountsPath, policy, owners, account, "") })
}

// TestRemarkKeepsTheAccountRecognisedOverTheCorpus is the property that a
// re-marked answer keeps the account its scan read as the reader's, over
// every JSON file under testdata and over generated policies: each answer
// the findings give a document read from each AWS account it pins, and from
// one it does not, kept with the owners at upload and re-marked with the
// owners now, is the answer the findings give with the owners now, the
// account recognised still, whatever is declared, the account itself
// included; or a decline for the owners where remarks.hold allows one. A
// count of zero re-marks that kept a recognition, or in which it moved a
// grant, fails.
func TestRemarkKeepsTheAccountRecognisedOverTheCorpus(t *testing.T) {
	var r remarks
	var n recognisedRemarks
	docs := everyCorpusDocument(t)
	t.Run("document", func(t *testing.T) {
		for i, doc := range docs {
			name, _ := filepath.Rel(testdata, doc.path)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				a := answerOf(t, Admits(doc.raw))
				pinned := pinnedOwners(a)
				accounts, _ := awsOwnersPinned(a)
				if !slices.Contains(accounts, bundleAccount) {
					accounts = append(accounts, bundleAccount)
				}
				upload, now := ownerSets(doc, pinned)
				plain := answersFor(doc.raw)
				for _, account := range accounts {
					policy := recognising(doc.raw, account)
					for j, u := range slices.Concat(upload, []string{"aws:" + account}) {
						for k, w := range slices.Concat(now, []string{"aws:" + account}) {
							form := keptForms[(i+j+k)%len(keptForms)]
							n.hold(t, &r, doc.path+" read from "+account+" ("+form.name+")", policy, plain, u, w, form.form)
						}
					}
				}
			})
		}
	})
	t.Logf("corpus: %d documents; %d re-marks: %d the findings' bytes (%d moved a grant), %d declined for the owners; %d kept the account recognised, %d in which it moved a grant",
		len(docs), r.equal+r.declinedForOwners, r.equal, r.moved, r.declinedForOwners, n.kept.Load(), n.mattered.Load())
	if r.moved == 0 || r.declinedForOwners == 0 || n.kept.Load() == 0 || n.mattered.Load() == 0 {
		t.Fatalf("over the corpus: moved=%d declinedForOwners=%d kept=%d mattered=%d; each must be positive", r.moved, r.declinedForOwners, n.kept.Load(), n.mattered.Load())
	}

	var g remarks
	var m recognisedRemarks
	// a subtest of its own: rapid panics on a test that a failed corpus
	// subtest has already marked failed, and the panic ends the package's run
	t.Run("drawn", func(t *testing.T) {
		for range 20 {
			rapid.Check(t, func(t *rapid.T) {
				statements := rapid.SliceOfN(rapid.Custom(genRemarkStatement), 1, 3).Draw(t, "statements")
				var texts []string
				for _, s := range statements {
					texts = append(texts, s.text)
				}
				raw := policyOf(texts...)
				account := rapid.SampledFrom(append(slices.Clone(remarkAccounts), bundleAccount)).Draw(t, "account read")
				pinned := pinnedOwners(answerOf(t, Admits(raw)))
				upload, now := genRemarkOwners(t, "upload", pinned), genRemarkOwners(t, "now", pinned)
				form := rapid.SampledFrom(keptForms).Draw(t, "kept form")
				m.hold(t, &g, "drawn, read from "+account+" ("+form.name+")", recognising(raw, account), answersFor(raw), upload, now, form.form)
			})
		}
	})
	t.Logf("generated: %d re-marks: %d the findings' bytes (%d moved a grant), %d declined for the owners; %d kept the account recognised, %d in which it moved a grant",
		g.equal+g.declinedForOwners, g.equal, g.moved, g.declinedForOwners, m.kept.Load(), m.mattered.Load())
	if g.moved == 0 || m.kept.Load() == 0 || m.mattered.Load() == 0 {
		t.Fatalf("over generated policies: moved=%d kept=%d mattered=%d; each must be positive", g.moved, m.kept.Load(), m.mattered.Load())
	}
}

// TestRemarkDeclinesAHeldBasisItDidNotRead: a kept answer whose population
// says a held service acts for the account's own resources is re-marked
// only where the grant's own conditions, as the answer keeps them, hold it
// to the account recognised; a basis edited in, on a service held to
// another account or to none, or an answer recognising another account,
// is declined, never re-marked as the account's own.
func TestRemarkDeclinesAHeldBasisItDidNotRead(t *testing.T) {
	noCondition := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	documents := []string{configHeldTrust, configHeldElsewhere, noCondition}
	var roles []testRole
	for i, d := range documents {
		roles = append(roles, testRole{"role" + strconv.Itoa(i), d})
	}
	answers := findingsOf(t, bundleOf(t, nil, roles...), "").Roles
	const own, plain = `"basis":"service-account-workload"`, `"basis":"service-principal"`
	if !bytes.Contains(answers[0].Answer, []byte(own)) || !bytes.Contains(answers[1].Answer, []byte(plain)) || !bytes.Contains(answers[2].Answer, []byte(plain)) {
		t.Fatalf("the scan placed the three trusts otherwise:\n%s\n%s\n%s", answers[0].Answer, answers[1].Answer, answers[2].Answer)
	}
	for _, c := range []struct {
		name string
		kept []byte
	}{
		{"held to another account, its basis edited", bytes.ReplaceAll(answers[1].Answer, []byte(plain), []byte(own))},
		{"held to none, its basis edited", bytes.ReplaceAll(answers[2].Answer, []byte(plain), []byte(own))},
		{"held to the account, recognising another", bytes.ReplaceAll(answers[0].Answer, []byte(`"aws:`+bundleAccount+`"`), []byte(`"aws:999988887777"`))},
	} {
		for _, now := range []string{"", "aws:" + bundleAccount} {
			if d, ok := declinedOf(remarkNow(c.kept, now)); !ok || d.Declined != "answer" {
				t.Errorf("%s, re-marked with %q: not declined as no answer this build writes", c.name, now)
			}
		}
	}
	// the answer the scan kept, unedited, is re-marked as it was placed
	for i := range answers {
		if _, declined := declinedOf(remarkNow(answers[i].Answer, "")); declined {
			t.Errorf("%s: the scan's own answer is declined", documents[i])
		}
	}
}

// configHeldByArn is AWS Config held to the account the scan reads by
// aws:SourceArn, as Config's page says the service sets it; and
// configArnElsewhere, held to another account.
const (
	configHeldByArn    = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"ArnLike":{"aws:SourceArn":"arn:aws:config:*:` + bundleAccount + `:*"}}}]}`
	configArnElsewhere = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{"ArnLike":{"aws:SourceArn":"arn:aws:config:*:444455556666:*"}}}]}`
)

// takenFrom is an answer kept with the members named taken from another
// answer's first grant into its own: "basis", each population's; "how" and
// "fix", each population's way's; and "unread" and "notes", the grant's.
func takenFrom(t *testing.T, into, from []byte, members []string) []byte {
	t.Helper()
	var other map[string]any
	if err := json.Unmarshal(from, &other); err != nil {
		t.Fatalf("the answer taken from is not JSON: %v", err)
	}
	source := other["grants"].([]any)[0].(map[string]any)
	return grantsEdited(t, into, func(g map[string]any) {
		populations, theirs := g["populations"].([]any), source["populations"].([]any)
		if len(populations) != len(theirs) {
			t.Fatalf("%d populations kept beside %d taken", len(populations), len(theirs))
		}
		for _, m := range members {
			switch m {
			case "unread", "notes":
				g[m] = source[m]
			case "basis":
				for j := range populations {
					populations[j].(map[string]any)[m] = theirs[j].(map[string]any)[m]
				}
			default:
				for j := range populations {
					populations[j].(map[string]any)["way"].(map[string]any)[m] = theirs[j].(map[string]any)["way"].(map[string]any)[m]
				}
			}
		}
	})
}

// TestRemarkDeclinesHeldWordsItDidNotPlace: a held service's basis and the
// conditions its answer keeps unread, edited together, place the grant
// again as the answer now says; the how line, the fix and the notes on
// aws:SourceAccount and aws:SourceArn, which a re-mark keeps, still say
// what was read. A re-mark whose who line says the service acts for the
// account's own resources beside any of them saying no condition holds it
// to the account, or the other way, is no answer this build writes, so it
// is declined. Each of the three words is tried apart: any one left as it
// was read declines the answer.
func TestRemarkDeclinesHeldWordsItDidNotPlace(t *testing.T) {
	const own, plain = `"basis":"service-account-workload"`, `"basis":"service-principal"`
	words := []string{"how", "fix", "notes"}
	for _, pair := range []struct{ held, elsewhere string }{{configHeldTrust, configHeldElsewhere}, {configHeldByArn, configArnElsewhere}} {
		answers := findingsOf(t, bundleOf(t, nil, testRole{"held", pair.held}, testRole{"elsewhere", pair.elsewhere}), "").Roles
		held, elsewhere := answers[0].Answer, answers[1].Answer
		if !bytes.Contains(held, []byte(own)) || !bytes.Contains(elsewhere, []byte(plain)) {
			t.Fatalf("the scan placed the two trusts otherwise:\n%s\n%s", held, elsewhere)
		}
		for _, c := range []struct {
			name       string
			into, from []byte
		}{{"held to another account, read as the account's own", elsewhere, held}, {"held to the account, read as another's", held, elsewhere}} {
			// every set of the three words taken but all of them
			for set := 0; set < 1<<len(words)-1; set++ {
				members := []string{"basis", "unread"}
				for i, w := range words {
					if set&(1<<i) != 0 {
						members = append(members, w)
					}
				}
				kept := takenFrom(t, c.into, c.from, members)
				for _, now := range []string{"", "aws:" + bundleAccount} {
					if d, ok := declinedOf(remarkNow(kept, now)); !ok || d.Declined != "answer" {
						t.Errorf("%s, %s: %v taken, re-marked with %q: not declined as no answer this build writes", pair.elsewhere, c.name, members, now)
					}
				}
			}
		}
		// the how line kept half edited: the held clause written in beside
		// the words that say whose resources are not known, or taken out
		// leaving the words that follow it; or an account written there
		// that the conditions kept do not name
		halves := []struct {
			name string
			kept []byte
		}{
			{"the held clause written into a how line that says it is not known", howEdited(t, takenFrom(t, elsewhere, held, []string{"basis", "unread", "fix", "notes"}), func(spans []any) []any {
				at := slices.IndexFunc(spans, func(s any) bool { return s.(map[string]any)["text"] == ", and " })
				return slices.Insert(spans, at, heldClause(t, held)...)
			})},
			{"another account written into a how line than its conditions name", howEdited(t, elsewhere, func(spans []any) []any {
				at := slices.IndexFunc(spans, func(s any) bool { return s.(map[string]any)["text"] == "444455556666" })
				return slices.Concat(spans[:at], []any{map[string]any{"text": "777788889999", "mark": "exact"}}, spans[at+1:])
			})},
			{"the held clause taken out of a how line, the words after it left", howEdited(t, takenFrom(t, held, elsewhere, []string{"basis", "unread", "fix", "notes"}), func(spans []any) []any {
				clause := heldClause(t, held)
				at := slices.IndexFunc(spans, func(s any) bool { return s.(map[string]any)["text"] == clause[0].(map[string]any)["text"] })
				return slices.Delete(spans, at, at+len(clause))
			})},
		}
		for _, h := range halves {
			for _, now := range []string{"", "aws:" + bundleAccount} {
				if d, ok := declinedOf(remarkNow(h.kept, now)); !ok || d.Declined != "answer" {
					t.Errorf("%s, %s, re-marked with %q: not declined as no answer this build writes", pair.elsewhere, h.name, now)
				}
			}
		}
		// the answers the scan kept, unedited, are re-marked as placed
		for _, a := range [][]byte{held, elsewhere} {
			for _, now := range []string{"", "aws:" + bundleAccount} {
				if _, declined := declinedOf(remarkNow(a, now)); declined {
					t.Errorf("the scan's own answer, re-marked with %q, is declined:\n%s", now, a)
				}
			}
		}
	}
}

// heldClause is the run of the held answer's how line that says its
// condition on aws:SourceAccount or aws:SourceArn holds the service: from
// ", and its condition on " to "is read as holding it to this account's own
// resources", five spans.
func heldClause(t *testing.T, held []byte) []any {
	t.Helper()
	var answer map[string]any
	if err := json.Unmarshal(held, &answer); err != nil {
		t.Fatalf("the held answer is not JSON: %v", err)
	}
	spans := answer["grants"].([]any)[0].(map[string]any)["populations"].([]any)[0].(map[string]any)["way"].(map[string]any)["how"].(map[string]any)["spans"].([]any)
	at := slices.IndexFunc(spans, func(s any) bool { return s.(map[string]any)["text"] == ", and its condition on " })
	if at < 0 || at+5 > len(spans) || spans[at+4].(map[string]any)["text"] != " is read as holding it to this account's own resources" {
		t.Fatalf("the held answer's how line says no held clause: %v", spans)
	}
	return slices.Clone(spans[at : at+5])
}

// howEdited is an answer with each population's how line edited, its
// sentence written again from its spans.
func howEdited(t *testing.T, kept []byte, edit func(spans []any) []any) []byte {
	t.Helper()
	return grantsEdited(t, kept, func(g map[string]any) {
		for _, p := range g["populations"].([]any) {
			how := p.(map[string]any)["way"].(map[string]any)["how"].(map[string]any)
			spans := edit(slices.Clone(how["spans"].([]any)))
			var sentence strings.Builder
			for _, s := range spans {
				sentence.WriteString(s.(map[string]any)["text"].(string))
			}
			how["spans"], how["sentence"] = spans, sentence.String()
		}
	})
}

// TestRemarkKeepsAHeldAnswerWhoseOtherConditionTheScanDidNotRead: a trust
// held to the account by one condition beside another on aws:SourceAccount
// or aws:SourceArn that the scan reads as pinning nothing, because its
// operator is not written as AWS writes it, a value is not a string, or
// its key or operator block is written twice, is placed as acting for the
// account's own resources, and the notes on the other key keep the
// parser's words. The answer keeps that condition unread lower-cased and
// as strings, once, where it pins the account; a re-mark reads it as the
// scan did from the notes on its key, so it is the answer the findings
// give the policy, never declined.
func TestRemarkKeepsAHeldAnswerWhoseOtherConditionTheScanDidNotRead(t *testing.T) {
	account, configArn := `"`+bundleAccount+`"`, `"arn:aws:config:*:`+bundleAccount+`:*"`
	trust := func(service, condition string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"` + service + `"},"Action":"sts:AssumeRole","Condition":` + condition + `}]}`
	}
	config, bedrock := "config.amazonaws.com", "bedrock.amazonaws.com"
	policies := []string{
		trust(config, `{"StringEquals":{"aws:SourceAccount":`+account+`},"arnlike":{"aws:SourceArn":`+configArn+`}}`),
		trust(config, `{"StringEquals":{"aws:SourceAccount":`+account+`},"ARNLIKE":{"aws:SourceArn":`+configArn+`}}`),
		trust(config, `{"StringEquals":{"aws:SourceAccount":`+account+`},"stringlike":{"aws:SourceArn":"arn:aws:config:us-east-1:`+bundleAccount+`:*"}}`),
		trust(config, `{"ArnLike":{"aws:SourceArn":`+configArn+`},"stringequals":{"aws:SourceAccount":`+account+`}}`),
		trust(config, `{"ArnLike":{"aws:SourceArn":`+configArn+`},"StringEquals":{"aws:SourceAccount":`+bundleAccount+`}}`),
		trust(config, `{"ArnLike":{"aws:SourceArn":`+configArn+`},"StringEquals":{"aws:SourceAccount":[`+account+`,`+bundleAccount+`]}}`),
		trust(config, `{"ArnLike":{"aws:SourceArn":`+configArn+`},"StringEquals":{"aws:SourceAccount":`+account+`,"AWS:SourceAccount":`+account+`}}`),
		trust(bedrock, `{"StringEquals":{"aws:SourceAccount":`+account+`},"arnlike":{"aws:SourceArn":"arn:aws:bedrock:us-east-1:`+bundleAccount+`:model-customization-job/*"}}`),
		trust(bedrock, `{"ArnEquals":{"aws:SourceArn":"arn:aws:bedrock:us-east-1:`+bundleAccount+`:model-customization-job/a"},"StringEquals":{"aws:SourceAccount":`+bundleAccount+`}}`),
		trust(config, `{"ArnLike":{"aws:SourceArn":`+configArn+`},"stringEquals":{"aws:SourceAccount":`+account+`}}`),
		trust(config, `{"StringEquals":{"aws:SourceAccount":`+account+`},"stringequals":{"aws:SourceAccount":`+account+`}}`),
		trust(bedrock, `{"StringEquals":{"aws:SourceAccount":`+account+`},"ArnLike":{"aws:SourceArn":"arn:aws:bedrock:us-east-1:`+bundleAccount+`:model-customization-job/*"},"arnLike":{"aws:SourceArn":"arn:aws:bedrock:us-east-1:`+bundleAccount+`:model-customization-job/*"}}`),
		trust(config, `{"StringEquals":{"aws:SourceAccount":`+account+`},"StringLike":{"aws:SourceAccount x":"1"}}`),
		trust(config, `{"StringEquals":{"aws:SourceAccount":`+account+`},"StringLike":{"aws:SourceAccount ":"1"}}`),
		trust(config, `{"ArnLike":{"aws:SourceArn":`+configArn+`},"Foo aws:SourceArn":{"bar":"1"}}`),
		trust(config, `{"StringEquals":{"aws:SourceAccount":`+account+`},"Bool":{"aws:SourceAccount x":"true"}}`),
		trust(config, `{"ArnLike":{"aws:SourceArn":`+configArn+`},"StringEquals":{"aws:SourceAccount":`+account+`,"aws:SourceAccount x":"1"}}`),
		trust(config, `{"StringEquals":{"aws:SourceAccount":`+account+`,"aws:SourceAccount x":"1"}}`),
		trust(config, `{"StringEquals":{"aws:SourceAccount":`+account+`},"ArnLike":{"aws:SourceArn":`+configArn+`,"aws:SourceArn y":"z"}}`),
	}
	var roles []testRole
	for i, p := range policies {
		roles = append(roles, testRole{"role" + strconv.Itoa(i), p})
	}
	recognised := Bundle{Account: bundleAccount}.recognised()
	for _, upload := range []string{"", "aws:" + bundleAccount} {
		for i, role := range findingsOf(t, bundleOf(t, nil, roles...), upload).Roles {
			if !bytes.Contains(role.Answer, []byte(`"basis":"service-account-workload"`)) {
				t.Fatalf("%s: the scan did not place it as acting for the account's own resources:\n%s", policies[i], role.Answer)
			}
			for _, now := range []string{"", "aws:" + bundleAccount, "github:acme"} {
				want := admitsWith(nil, []byte(policies[i]), []byte(now), bundleAccount, recognised)
				if len(inputsOf(t, role.Answer)) > 0 {
					want = located(want, "no")
				}
				if got := remarkNow(role.Answer, now); !bytes.Equal(unkeyed(got), asPlacedAgain(want)) {
					t.Errorf("%s, kept with %q, re-marked with %q:\n got %s\nwant %s", policies[i], upload, now, got, want)
				}
			}
		}
	}
}

// TestRemarkDeclinesNotesThatDoNotSayTheConditionsAdmitNone: a held
// service's grant whose conditions on aws:SourceAccount and aws:SourceArn
// name no account in common admits nobody, and each note on either key
// ends saying so. A kept answer whose notes on those keys keep the
// parser's words alone, or say the condition holds the service to the
// account's own resources, is not one this build writes, nor is an
// answer held to the account whose notes say no request satisfies it; each
// is declined, read in a bundle or alone. That holds of the notes on a key
// beside an IfExists, and beside a negated operator, which pins nothing,
// too: no request satisfies the statement whatever such a condition says.
// One note whose ending is taken away is enough, whichever it is.
// The answers the scan kept are re-marked as placed.
func TestRemarkDeclinesNotesThatDoNotSayTheConditionsAdmitNone(t *testing.T) {
	trustOf := func(condition string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"config.amazonaws.com"},"Action":"sts:AssumeRole","Condition":{` + condition + `}}]}`
	}
	const other = "444455556666"
	recorder := `"aws:SourceArn":"arn:aws:config:*:` + other + `:*"`
	apart := trustOf(`"StringEquals":{"aws:SourceAccount":"` + bundleAccount + `"},"ArnLike":{` + recorder + `}`)
	beside := trustOf(`"StringEquals":{"aws:SourceAccount":"` + bundleAccount + `"},"StringEqualsIfExists":{"aws:SourceAccount":"` + other + `"},"ArnLike":{` + recorder + `}`)
	refused := trustOf(`"StringEquals":{"aws:SourceAccount":"` + bundleAccount + `"},"ArnLike":{` + recorder + `},"StringNotEquals":{"aws:SourceArn":"arn:aws:config:us-east-1:` + other + `:x"}`)
	const heldEnding = ", so the set shown does not evaluate it; the engine reads it apart, as holding config.amazonaws.com to this account's own resources"
	answers := findingsOf(t, bundleOf(t, nil, testRole{"apart", apart}, testRole{"beside", beside}, testRole{"held", configHeldTrust}, testRole{"refused", refused}), "").Roles
	none, besideKept, held, refusedKept := answers[0].Answer, answers[1].Answer, answers[2].Answer, answers[3].Answer
	besideAlone, refusedAlone := AdmitsFor([]byte(beside), nil), AdmitsFor([]byte(refused), nil)
	// endingAs is an answer whose notes on claim, or on any where claim is
	// "", ending as from ends end as to.
	endingAs := func(kept []byte, claim, from, to string) []byte {
		edited := 0
		out := grantsEdited(t, kept, func(g map[string]any) {
			for _, n := range g["notes"].([]any) {
				note := n.(map[string]any)
				if claim != "" && note["claim"] != claim {
					continue
				}
				if said, ok := strings.CutSuffix(note["message"].(string), from); ok {
					note["message"] = said + to
					edited++
				}
			}
		})
		if edited < 2 {
			t.Fatalf("%d notes of the scan's answer end with %q, want one on each key at least:\n%s", edited, from, kept)
		}
		return out
	}
	for _, c := range []struct {
		name string
		kept []byte
	}{
		{"notes on conditions admitting none keeping the parser's words alone", endingAs(none, "", admittingNoneEnding, "")},
		{"notes on conditions admitting none saying they hold the service", endingAs(none, "", admittingNoneEnding, heldEnding)},
		{"notes on conditions holding the service saying they admit none", endingAs(held, "", heldEnding, admittingNoneEnding)},
		{"notes on a key beside an IfExists keeping the parser's words alone", endingAs(besideKept, "aws:sourceaccount", admittingNoneEnding, "")},
		{"notes on a key beside an IfExists, read alone, keeping the parser's words alone", endingAs(besideAlone, "aws:sourceaccount", admittingNoneEnding, "")},
		{"notes on a key beside a negated operator keeping the parser's words alone", endingAs(refusedKept, "aws:sourcearn", admittingNoneEnding, "")},
		{"notes on a key beside a negated operator, read alone, keeping the parser's words alone", endingAs(refusedAlone, "aws:sourcearn", admittingNoneEnding, "")},
	} {
		for _, now := range []string{"", "aws:" + bundleAccount} {
			if d, ok := declinedOf(remarkNow(c.kept, now)); !ok || d.Declined != "answer" {
				t.Errorf("%s, re-marked with %q: not declined as no answer this build writes", c.name, now)
			}
		}
	}
	// one note at a time: each note ending so, with its ending taken away
	// and every other note left as the scan wrote it
	for _, kept := range [][]byte{none, besideKept, refusedKept, besideAlone, refusedAlone} {
		var notes []int
		for i, n := range answerOf(t, kept).Grants[0].Notes {
			if strings.HasSuffix(n.Message, admittingNoneEnding) {
				notes = append(notes, i)
			}
		}
		if len(notes) < 2 {
			t.Fatalf("%d notes of the scan's answer end with %q, want one on each key at least:\n%s", len(notes), admittingNoneEnding, kept)
		}
		for _, i := range notes {
			one := grantsEdited(t, kept, func(g map[string]any) {
				note := g["notes"].([]any)[i].(map[string]any)
				note["message"] = strings.TrimSuffix(note["message"].(string), admittingNoneEnding)
			})
			for _, now := range []string{"", "aws:" + bundleAccount} {
				if d, ok := declinedOf(remarkNow(one, now)); !ok || d.Declined != "answer" {
					t.Errorf("note %d alone keeping the parser's words, re-marked with %q: not declined as no answer this build writes:\n%s", i+1, now, one)
				}
			}
		}
	}
	for _, a := range [][]byte{none, held, besideKept, refusedKept, besideAlone, refusedAlone} {
		for _, now := range []string{"", "aws:" + bundleAccount} {
			if _, declined := declinedOf(remarkNow(a, now)); declined {
				t.Errorf("the scan's own answer, re-marked with %q, is declined:\n%s", now, a)
			}
		}
	}
}

// TestRemarkDeclinesAHeldNoteUnderAnotherClaim: an answer held to the
// account, its basis, conditions, how line and fix taken from one held to
// another account, keeps notes that end as a held key's do; written under
// the key in another case, or under no claim, they still say the engine
// reads the condition as holding the service, so the answer is declined.
func TestRemarkDeclinesAHeldNoteUnderAnotherClaim(t *testing.T) {
	for _, pair := range []struct{ held, elsewhere, claim string }{{configHeldTrust, configHeldElsewhere, "AWS:SourceAccount"}, {configHeldByArn, configArnElsewhere, "aws:SourceArn"}} {
		answers := findingsOf(t, bundleOf(t, nil, testRole{"held", pair.held}, testRole{"elsewhere", pair.elsewhere}), "").Roles
		moved := takenFrom(t, answers[0].Answer, answers[1].Answer, []string{"basis", "unread", "how", "fix"})
		for _, claim := range []any{pair.claim, nil} {
			kept := grantsEdited(t, moved, func(g map[string]any) {
				for _, n := range g["notes"].([]any) {
					note := n.(map[string]any)
					if !strings.Contains(note["message"].(string), "the engine reads it apart") {
						continue
					}
					if claim == nil {
						delete(note, "claim")
					} else {
						note["claim"] = claim
					}
				}
			})
			for _, now := range []string{"", "aws:" + bundleAccount} {
				if d, ok := declinedOf(remarkNow(kept, now)); !ok || d.Declined != "answer" {
					t.Errorf("%s, its held notes under claim %v, re-marked with %q: not declined as no answer this build writes", pair.held, claim, now)
				}
			}
		}
	}
}

// settledMembers are the members of a grant its own facts settle, each by
// its path in the grant with the indices dropped: its effect, as one this
// build writes (an effect swapped for another it writes is
// TestRemarkHoldsAnEffectToWhatItsAnswerKept's), its set and what is true of
// it, every row of its terms but where the document writes the claim, the
// caption, and the witness with the words over it. The members of a
// constraint nested in another's are named as the outer one's.
var settledMembers = []string{
	"effect", "admits", "exact", "beyond", "empty", "top",
	"terms.claim", "terms.constraint.kind", "terms.constraint.value", "terms.constraint.reason",
	"terms.constraint.members.kind", "terms.constraint.members.value",
	"terms.rendered", "terms.words", "terms.mark", "terms.note",
	"caption", "witness", "witnessHeading", "witnessCaption",
}

// memberEdit is one member of an answer decoded as JSON, by its path with
// the indices dropped, with an edit of its value and the undoing of it.
type memberEdit struct {
	path       string
	edit, undo func()
}

// editsOf lists an edit of every string, bool and number under v, in the
// order of the keys: a string gains a word, a bool is turned over, a number
// is one more. Each edit is of one member, and is undone before the next.
func editsOf(v any, path string, set func(any), out *[]memberEdit) {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			editsOf(x[k], strings.TrimPrefix(path+"."+k, "."), func(n any) { x[k] = n }, out)
		}
	case []any:
		for i, c := range x {
			editsOf(c, path, func(n any) { x[i] = n }, out)
		}
	case string:
		*out = append(*out, memberEdit{path, func() { set(x + " edited") }, func() { set(x) }})
	case bool:
		*out = append(*out, memberEdit{path, func() { set(!x) }, func() { set(x) }})
	case float64:
		*out = append(*out, memberEdit{path, func() { set(x + 1) }, func() { set(x) }})
	}
}

// settledMember is the name settledMembers gives a member's path, and
// whether it is one of them.
func settledMember(path string) (string, bool) {
	for strings.Contains(path, "members.members.") {
		path = strings.ReplaceAll(path, "members.members.", "members.")
	}
	return path, slices.Contains(settledMembers, path)
}

// TestRemarkDeclinesWhatItsFactsSettleOtherwise: a re-mark has no policy,
// so what the answer keeps of a grant is all it has, and a grant's words
// may have been edited where it was kept. Every member the grant's own
// facts settle is said again from those facts, by the functions that said
// it when the policy was read, and an answer that keeps another is
// declined, never passed on as true: over every answer of the corpus that
// re-marks to itself, placed again, each such member edited alone, a word
// added to a string, a bool turned over or a number one more, is declined
// as not an answer this build writes. Each answer is passed back
// re-serialised, which alone re-marks to the answer, so that every decline
// is the edit's.
func TestRemarkDeclinesWhatItsFactsSettleOtherwise(t *testing.T) {
	examined, declined := map[string]int{}, map[string]int{}
	first := map[string]string{}
	answers := 0
	for _, doc := range everyCorpusDocument(t) {
		for _, owners := range slices.Compact([]string{"", doc.owners}) {
			kept := AdmitsFor(doc.raw, []byte(owners))
			if !bytes.Equal(remarkNow(kept, owners), asPlacedAgain(kept)) {
				continue
			}
			var answer map[string]any
			if err := json.Unmarshal(kept, &answer); err != nil {
				t.Fatalf("%s: the answer kept is not JSON: %v", doc.path, err)
			}
			grants, _ := answer["grants"].([]any)
			if len(grants) == 0 {
				continue
			}
			unedited, err := json.Marshal(answer)
			if err != nil {
				t.Fatal(err)
			}
			if got := remarkNow(unedited, owners); !bytes.Equal(got, asPlacedAgain(kept)) {
				t.Fatalf("%s with %q: the answer re-serialised does not re-mark to itself: %s", doc.path, owners, clipped(string(got)))
			}
			answers++
			var edits []memberEdit
			for _, g := range grants {
				editsOf(g, "", nil, &edits)
			}
			for _, e := range edits {
				member, settled := settledMember(e.path)
				if !settled {
					continue
				}
				e.edit()
				edited, err := json.Marshal(answer)
				e.undo()
				if err != nil {
					t.Fatal(err)
				}
				examined[member]++
				if d, ok := declinedOf(remarkNow(edited, owners)); ok && d.Declined == "answer" {
					declined[member]++
					continue
				}
				if first[member] == "" {
					first[member] = fmt.Sprintf("%s with %q", doc.path, owners)
				}
			}
		}
	}
	t.Logf("%d answers of the corpus that re-mark to themselves", answers)
	for _, m := range settledMembers {
		t.Logf("%s: %d edited, %d declined", m, examined[m], declined[m])
		if examined[m] == 0 {
			t.Errorf("%s: no answer of the corpus writes it, so nothing was examined", m)
		}
		if declined[m] != examined[m] {
			t.Errorf("%s: %d of %d answers with it edited were re-marked as if true; the first: %s", m, examined[m]-declined[m], examined[m], first[m])
		}
	}
}

// TestRemarkReadsAnEffectItDoesNotWriteAsUnknown: the parser reads any
// effect but Allow and Deny as Unknown, which may allow, and an answer
// states the grant's effect as it read it. A re-mark reads the effect kept
// the same way, so an effect edited where the answer was kept is said
// again as Unknown, and the answer is declined as one this build does not
// write; and the answer to a policy whose Effect is written "allow", whose
// grant the parser read as Unknown, re-marks to itself, placed again.
func TestRemarkReadsAnEffectItDoesNotWriteAsUnknown(t *testing.T) {
	lowerCase, err := os.ReadFile(filepath.Join(testdata, "policies", "02-effect-case.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, owners := range []string{"", "github:acme"} {
		kept := AdmitsFor(lowerCase, []byte(owners))
		if g := answerOf(t, kept).Grants; len(g) != 1 || g[0].Effect != string(trust.EffectUnknown) {
			t.Fatalf("the policy whose Effect is \"allow\", read with %q, is not one grant of effect Unknown: %s", owners, clipped(string(kept)))
		}
		if got, want := remarkNow(kept, owners), asPlacedAgain(kept); !bytes.Equal(got, want) {
			at := firstDifference(got, want)
			t.Errorf("the policy whose Effect is \"allow\", kept and re-marked with %q:\n...%s...\nkept, placed again\n...%s...", owners, around(got, at), around(want, at))
		}
	}
	// Grants that admit everyone but a partner, and a Deny of tagging
	// sessions beside the partner's Allow: no witness and nothing true of
	// their sets turns on their effects, so only the effect itself is said
	// again otherwise.
	allowButThePartner := policyOf(`{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}`)
	denyTagging := policyOf(`{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}`, `{"Effect":"Deny","Principal":{"AWS":"111122223333"},"Action":"sts:TagSession"}`)
	for _, c := range []struct {
		effect string
		policy []byte
	}{{"Allow", allowButThePartner}, {"Deny", denyTagging}} {
		for _, edited := range []string{c.effect + " edited", strings.ToLower(c.effect), "Permit", ""} {
			kept := grantsEdited(t, AdmitsFor(c.policy, nil), func(g map[string]any) {
				if g["effect"] == c.effect {
					g["effect"] = edited
				}
			})
			for _, now := range []string{"", "aws:111122223333"} {
				if d, ok := declinedOf(remarkNow(kept, now)); !ok || d.Declined != "answer" {
					t.Errorf("%s, its %s kept as %q, re-marked with %q: not declined as no answer this build writes", c.policy, c.effect, edited, now)
				}
			}
		}
	}
}

// TestRemarkHoldsAnEffectToWhatItsAnswerKept: a Deny is refused whoever the
// owners are, and no other grant is, so a grant kept refused settles that
// its effect is Deny, and one kept otherwise that it is not, though nothing
// else of a grant that admits nobody may turn on its effect. The parser
// reads an effect as Unknown exactly where it notes that it read none from
// the statement, so the notes a grant kept of its own statement settle
// whether it is Unknown, though nothing else of a grant read as an upper
// bound may turn on it. Over every answer of the corpus that re-marks to
// itself, each grant's effect swapped for another is declined as not an
// answer this build writes: first among them the Deny of
// fixes/09-unreadable-span, which kept as an Allow or an Unknown would be
// placed again as admitting nobody, and the Allow of fixes/06-notprincipal,
// which kept as an Unknown was placed again with the effect as kept, since
// nothing else of a grant that admits everyone, declared, turns on it.
func TestRemarkHoldsAnEffectToWhatItsAnswerKept(t *testing.T) {
	unreadableSpan, err := os.ReadFile(filepath.Join(testdata, "fixes", "09-unreadable-span", "aws.json"))
	if err != nil {
		t.Fatal(err)
	}
	if g := answerOf(t, Admits(unreadableSpan)).Grants; len(g) < 3 || g[2].Effect != "Deny" || !slices.Equal(g[2].Placement, []string{"refused"}) {
		t.Fatalf("fixes/09-unreadable-span: grant 3 is not a Deny, refused: %+v", g)
	}
	for _, effect := range []string{"Allow", "Unknown"} {
		kept := grantsEdited(t, Admits(unreadableSpan), func(g map[string]any) {
			if g["number"] == 3.0 {
				g["effect"] = effect
			}
		})
		if got := remarkNow(kept, ""); !isDeclinedAs(got, "answer") {
			t.Errorf("fixes/09-unreadable-span, its Deny kept as %s: re-marked, placed %v, where a grant kept refused is a Deny", effect, placementsOf(t, got)[2])
		}
	}

	// swapped and declined count the swaps into Deny or out of it, and
	// between Allow and Unknown, each way
	type swap struct{ was, now string }
	swapped, declined, first := map[swap]int{}, map[swap]int{}, map[swap]string{}
	for _, doc := range everyCorpusDocument(t) {
		for _, owners := range slices.Compact([]string{"", doc.owners}) {
			kept := AdmitsFor(doc.raw, []byte(owners))
			if !bytes.Equal(remarkNow(kept, owners), asPlacedAgain(kept)) {
				continue
			}
			var answer map[string]any
			if err := json.Unmarshal(kept, &answer); err != nil {
				t.Fatalf("%s: the answer kept is not JSON: %v", doc.path, err)
			}
			grants, _ := answer["grants"].([]any)
			for i, g := range grants {
				grant := g.(map[string]any)
				was := grant["effect"].(string)
				for _, effect := range []string{"Allow", "Deny", "Unknown"} {
					if effect == was {
						continue
					}
					grant["effect"] = effect
					edited, err := json.Marshal(answer)
					grant["effect"] = was
					if err != nil {
						t.Fatal(err)
					}
					s := swap{was, effect}
					if was == "Deny" || effect == "Deny" {
						s = swap{"Deny", ""}
					}
					swapped[s]++
					got := remarkNow(edited, owners)
					if isDeclinedAs(got, "answer") {
						declined[s]++
					} else if first[s] == "" {
						first[s] = fmt.Sprintf("%s with %q, grant %d's %s kept as %s, re-marked as %s, placed again %v", doc.path, owners, i+1, was, effect, answerOf(t, got).Grants[i].Effect, placementsOf(t, got)[i])
					}
				}
			}
		}
	}
	ways := []struct {
		s    swap
		says string
	}{
		{swap{"Deny", ""}, "effects swapped into Deny or out of it"},
		{swap{"Allow", "Unknown"}, "Allows kept as Unknown"},
		{swap{"Unknown", "Allow"}, "Unknowns kept as Allow"},
	}
	for _, w := range ways {
		t.Logf("%d %s, %d declined", swapped[w.s], w.says, declined[w.s])
	}
	for _, w := range ways {
		if swapped[w.s] == 0 {
			t.Fatalf("no %s; every count must be positive, or the property examined nothing", w.says)
		}
		if declined[w.s] != swapped[w.s] {
			t.Errorf("%d of %d %s were re-marked as if true; the first: %s", swapped[w.s]-declined[w.s], swapped[w.s], w.says, first[w.s])
		}
	}
}

// TestRemarkReadsAnUnknownEffectInItsOwnStatementsNotes: the parser reads
// an effect as Unknown where it notes that it read none from the statement:
// a note on the statement's Effect member, missing or written twice here,
// or on the statement itself, which it did not read as one, as a value
// that is not an object or a member of the document outside the grammar.
// A grant's notes are its own statement's alone, each saying where in it
// it was read, so a clean Allow beside a statement with no Effect is not
// read as an Unknown, nor is an Allow whose condition operator or principal
// kind is written "Effect", whose note names that construct elsewhere in
// the statement; and the grant of a statement not read as one is an Unknown
// though no note of it is on an Effect. Each answer re-marks to itself, and
// each grant's effect swapped between Allow and Unknown is declined; one
// swapped with the note that says it is carried as kept, as the notes are.
func TestRemarkReadsAnUnknownEffectInItsOwnStatementsNotes(t *testing.T) {
	const (
		federated = `"Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"`
		onMain    = `"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/app:ref:refs/heads/main"}}`
	)
	allow := `{"Effect":"Allow",` + federated + `,` + onMain + `}`
	for _, c := range []struct {
		name   string
		policy []byte
		// effects is each statement's grants' effect
		effects map[int]string
		// effectNote is whether a note of the Allow names the construct
		// "Effect"
		effectNote bool
	}{
		{"a clean Allow beside a statement with no Effect", policyOf(allow, `{`+federated+`,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/app:ref:refs/heads/dev"}}}`), map[int]string{0: "Allow", 1: "Unknown"}, false},
		{"an Effect written twice", policyOf(`{"Effect":"Allow","Effect":"Allow",` + federated + `,` + onMain + `}`), map[int]string{0: "Unknown"}, false},
		{"an Allow with a condition operator written Effect", policyOf(`{"Effect":"Allow",` + federated + `,"Condition":{"Effect":1,"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/app:ref:refs/heads/main"}}}`), map[int]string{0: "Allow"}, true},
		{"an Allow with a principal kind written Effect", policyOf(`{"Effect":"Allow","Principal":{"Effect":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}`), map[int]string{0: "Allow"}, true},
		{"a statement that is not an object", policyOf(allow, `7`), map[int]string{0: "Allow", 1: "Unknown"}, false},
		{"a document member outside the grammar", []byte(`{"Version":"2012-10-17","Statement":[` + allow + `],"Grants":1}`), map[int]string{0: "Allow", 1: "Unknown"}, false},
		{"a document member written Effect", []byte(`{"Version":"2012-10-17","Statement":[` + allow + `],"Effect":"Allow"}`), map[int]string{0: "Allow", 1: "Unknown"}, false},
	} {
		for _, owners := range []string{"", "github:acme"} {
			kept := AdmitsFor(c.policy, []byte(owners))
			examined := 0
			for _, g := range answerOf(t, kept).Grants {
				want, ok := c.effects[g.Statement]
				if !ok || g.Effect != want {
					t.Fatalf("%s, read with %q: statement %d's grant %d is %s, want %q: %s", c.name, owners, g.Statement, g.Number, g.Effect, want, clipped(string(kept)))
				}
				if g.Effect == "Allow" && c.effectNote != slices.ContainsFunc(g.Notes, func(n Note) bool { return n.Construct == "Effect" }) {
					t.Fatalf("%s, read with %q: grant %d has a note on a construct written Effect: %v, want %v", c.name, owners, g.Number, !c.effectNote, c.effectNote)
				}
				examined++
			}
			if examined == 0 {
				t.Fatalf("%s, read with %q: no grant", c.name, owners)
			}
			if got, want := remarkNow(kept, owners), asPlacedAgain(kept); !bytes.Equal(got, want) {
				at := firstDifference(got, want)
				t.Errorf("%s, kept and re-marked with %q:\n...%s...\nkept, placed again\n...%s...", c.name, owners, around(got, at), around(want, at))
			}
			for i, g := range answerOf(t, kept).Grants {
				now := map[string]string{"Allow": "Unknown", "Unknown": "Allow"}[g.Effect]
				edited := grantsEdited(t, kept, func(e map[string]any) {
					if e["number"] == float64(i+1) {
						e["effect"] = now
					}
				})
				if got := remarkNow(edited, owners); !isDeclinedAs(got, "answer") {
					t.Errorf("%s with %q, grant %d's %s kept as %s: re-marked, placed again %v", c.name, owners, i+1, g.Effect, now, placementsOf(t, got)[i])
				}
			}
		}
	}
	// What the notes say is quoted, and carried as the last read wrote it,
	// so an Allow kept as an Unknown with a note on its statement's Effect
	// beside it is carried as kept, where nothing else of the grant turns on
	// its effect: the Allow of fixes/06-notprincipal, which admits everyone,
	// declared.
	notPrincipal, err := os.ReadFile(filepath.Join(testdata, "fixes", "06-notprincipal", "aws.json"))
	if err != nil {
		t.Fatal(err)
	}
	kept := grantsEdited(t, Admits(notPrincipal), func(g map[string]any) {
		if g["number"] == 1.0 && g["effect"] == "Allow" {
			g["effect"] = "Unknown"
			notes, _ := g["notes"].([]any)
			g["notes"] = append(notes, map[string]any{"number": float64(len(notes) + 1), "kind": "anomaly", "anomaly": "malformed", "construct": "Effect", "message": "the statement has no Effect member, so the effect is not known and is read as possibly Allow", "source": "statement[0].Effect"})
		}
	})
	if got := remarkNow(kept, ""); isDeclinedAs(got, "answer") || answerOf(t, got).Grants[0].Effect != "Unknown" {
		t.Errorf("fixes/06-notprincipal, its Allow kept as an Unknown with a note on its Effect: %s, where the notes and the effect they say are carried as kept", clipped(string(got)))
	}
}

// TestRemarkReadsARenamedAnswerByItsWords: a re-mark reads an answer by
// what it states, so an answer whose every word naming an owner was
// renamed, consistently, is the answer to the policy renamed alike, and a
// re-mark cannot tell it from one that was not: a GitHub subject naming
// evil, kept, with evil renamed acme wherever the answer writes it,
// re-marks as a fresh read of the policy naming acme in every member but
// two. The digests of the document and its statements are of the bytes
// last read and cannot be taken again without them; and the re-mark says
// it is placed again, which no read says, so that what it carries of the
// answer kept is not taken for a read. It places by the words renamed:
// declaring acme makes the grant the user's own, and declaring evil, or no
// one, leaves it a named outsider's.
func TestRemarkReadsARenamedAnswerByItsWords(t *testing.T) {
	policies := [][]byte{
		policyOf(`{"Sid":"S","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:evil/infra:ref:refs/heads/main"}}}`),
		policyOf(onGitHub("S", "Allow", `,"StringLike":{"token.actions.githubusercontent.com:sub":"repo:evil/*"}`)),
	}
	nows := []struct{ owners, place string }{{"github:acme", "yours"}, {"github:evil", "outsider"}, {"", "outsider"}}
	digests := func(a map[string]any) []any {
		d := a["document"].(map[string]any)
		out := []any{d["sha256"]}
		delete(d, "sha256")
		for _, s := range d["statements"].([]any) {
			out = append(out, s.(map[string]any)["sha256"])
			delete(s.(map[string]any), "sha256")
		}
		return out
	}
	compared := 0
	for _, policy := range policies {
		renamedPolicy := bytes.ReplaceAll(policy, []byte("evil"), []byte("acme"))
		for _, upload := range []string{"", "github:evil"} {
			kept := bytes.ReplaceAll(AdmitsFor(policy, []byte(upload)), []byte("evil"), []byte("acme"))
			for _, now := range nows {
				got := remarkNow(kept, now.owners)
				fresh := AdmitsFor(renamedPolicy, []byte(now.owners))
				if _, ok := declinedOf(got); ok {
					t.Fatalf("%s kept with %q, renamed, re-marked with %q: declined: %s", policy, upload, now.owners, got)
				}
				var g, f map[string]any
				if json.Unmarshal(got, &g) != nil || json.Unmarshal(fresh, &f) != nil {
					t.Fatalf("not JSON: %s\n%s", got, fresh)
				}
				if g["placedAgain"] != true {
					t.Errorf("%s kept with %q, renamed, re-marked with %q: placedAgain is %v, where every answer a re-mark gives says it is placed again", policy, upload, now.owners, g["placedAgain"])
				}
				if _, ok := f["placedAgain"]; ok {
					t.Errorf("%s read with %q writes placedAgain, which no read writes", renamedPolicy, now.owners)
				}
				delete(g, "placedAgain")
				gd, fd := digests(g), digests(f)
				for i := range gd {
					if gd[i] == fd[i] {
						t.Errorf("%s re-marked with %q: digest %d is %v, the renamed policy's, which no answer kept holds", policy, now.owners, i, gd[i])
					}
				}
				gb, _ := json.Marshal(g)
				fb, _ := json.Marshal(f)
				if !bytes.Equal(gb, fb) {
					at := firstDifference(gb, fb)
					t.Errorf("%s kept with %q, renamed, re-marked with %q: but for the digests and the mark\n...%s...\na fresh read of the renamed policy\n...%s...", policy, upload, now.owners, around(gb, at), around(fb, at))
				}
				if p := placementsOf(t, got); len(p) != 1 || !slices.Equal(p[0], []string{now.place}) {
					t.Errorf("%s kept with %q, renamed, re-marked with %q: placed %v, where the words renamed place it %s", policy, upload, now.owners, p, now.place)
				}
				compared++
			}
		}
	}
	t.Logf("%d renamed answers re-marked", compared)
}

// TestRemarkCarriesWhatQuotesTheDocument pins the limit Remark's doc
// comment states: what an answer quotes of its document cannot be said
// again without the policy, so a re-mark carries it as the last read wrote
// it, edited or not. A note's message and a grant's sentence, edited, come
// back as kept; a change to that limit is a change to this test.
func TestRemarkCarriesWhatQuotesTheDocument(t *testing.T) {
	policy := policyOf(onGitHub("S", "Allow", `,"ForAllValues:StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}`))
	const edited = "words the policy never gave"
	for _, member := range []struct {
		name string
		edit func(g map[string]any)
		said func(g Grant) string
	}{
		{"a note's message", func(g map[string]any) { g["notes"].([]any)[0].(map[string]any)["message"] = edited }, func(g Grant) string { return g.Notes[0].Message }},
		{"the grant's sentence", func(g map[string]any) { g["sentence"] = edited }, func(g Grant) string { return g.Sentence }},
	} {
		for _, now := range []string{"", "github:acme"} {
			kept := grantsEdited(t, AdmitsFor(policy, []byte(now)), member.edit)
			got := remarkNow(kept, now)
			if _, ok := declinedOf(got); ok {
				t.Fatalf("%s edited, re-marked with %q: declined: %s", member.name, now, got)
			}
			if said := member.said(answerOf(t, got).Grants[0]); said != edited {
				t.Errorf("%s edited, re-marked with %q: says %q, where the re-mark carries what was kept", member.name, now, said)
			}
		}
	}
}
