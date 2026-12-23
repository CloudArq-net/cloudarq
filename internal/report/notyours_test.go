package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// vendor is the account strangerTrust names, which no bundle here reads and
// no membership holds: a vendor's, which only the reader can say is not
// theirs.
const vendor = "444455556666"

// saidShape is what these tests read of an answer about the owners the
// reader answered: each population's place, state and owners, each ring's
// sentence and questions, each way's, and the echo of what was declared.
type saidShape struct {
	Grants []struct {
		Populations []struct {
			Place, State string
			Owners       []struct {
				Declaration          string
				Declared, Recognised bool
				NotYours             bool `json:"notYours"`
			}
			Finding *struct{ Rule string }
			Way     *struct {
				Who       struct{ Sentence string }
				Questions []struct{ Declaration string }
			}
		}
	}
	Rings, Beside []struct {
		Place, State, Sentence string
		Questions              []struct{ Declaration string }
	}
	Declarations struct {
		Normalised   []string
		AnsweredNo   []string `json:"answeredNo"`
		RefusedLines []struct {
			Line   int
			Text   string
			Reason string
		} `json:"refusedLines"`
	}
}

func saidOf(t *testing.T, raw []byte) saidShape {
	t.Helper()
	var s saidShape
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%s", err, raw)
	}
	if len(s.Grants) != 1 || len(s.Grants[0].Populations) != 1 || len(s.Grants[0].Populations[0].Owners) != 1 || len(s.Rings) != 5 {
		t.Fatalf("the answer is not of one population pinned to one owner, beside the five rings:\n%s", raw)
	}
	return s
}

// ring is the row of the rings, or the line beside them, at place.
func (s saidShape) ring(place string) (state, sentence string, questions []string) {
	for _, r := range slices.Concat(s.Rings, s.Beside) {
		if r.Place == place {
			for _, q := range r.Questions {
				questions = append(questions, q.Declaration)
			}
			return r.State, r.Sentence, questions
		}
	}
	return "", "", nil
}

// TestAVendorAnsweredNoIsAnotherCompanysWithTheOrganizationDeclared: a role
// trusts an account no membership the bundle read holds, beside the
// reader's Organization, declared. The Organization may hold the account,
// so it is a named outsider not known, asked about. The reader answers
// that it is not theirs: it is then a named outsider exactly, marked as
// answered, the row and the way citing the answer and asking nothing, and
// the echo says which owner the No is about.
func TestAVendorAnsweredNoIsAnotherCompanysWithTheOrganizationDeclared(t *testing.T) {
	bundle := oneRoleBundle(t, []byte(strangerTrust), bundleAccount, management, orgID)
	before := saidOf(t, oneRoleFindings(t, bundle, "aws:"+orgID).Roles[0].Answer)
	if p := before.Grants[0].Populations[0]; p.Place != "outsider" || p.State != "unknown" {
		t.Fatalf("with %s declared, the vendor lands %s %s, want outsider unknown", orgID, p.Place, p.State)
	}
	if _, _, asked := before.ring("outsider"); !slices.Equal(asked, []string{"aws:" + vendor}) {
		t.Fatalf("with %s declared, the outsider's row asks %q, want aws:%s", orgID, asked, vendor)
	}

	owners := "aws:" + orgID + "\nnot:aws:" + vendor
	a := saidOf(t, oneRoleFindings(t, bundle, owners).Roles[0].Answer)
	p := a.Grants[0].Populations[0]
	if p.Place != "outsider" || p.State != "exact" {
		t.Errorf("answered no, the vendor lands %s %s, want outsider exact", p.Place, p.State)
	}
	if o := p.Owners[0]; o.Declaration != "aws:"+vendor || o.Declared || o.Recognised || !o.NotYours {
		t.Errorf("answered no, the owner is %+v, want aws:%s, not yours, neither declared nor recognised", o, vendor)
	}
	const cited = "aws:" + vendor + " can assume this role and is not yours, as you answered."
	if state, sentence, asked := a.ring("outsider"); state != "exact" || sentence != cited || len(asked) != 0 {
		t.Errorf("the outsider's row is %s, %q, asking %q; want exact, %q, asking nothing", state, sentence, asked, cited)
	}
	if w := p.Way; w == nil || w.Who.Sentence != cited || len(w.Questions) != 0 {
		t.Errorf("the way in is %+v, want its who %q, asking nothing", w, cited)
	}
	if p.Finding == nil || p.Finding.Rule != RuleNoExternalID {
		t.Errorf("the vendor, another company's exactly, meets %+v, want %s", p.Finding, RuleNoExternalID)
	}
	if d := a.Declarations; !slices.Equal(d.Normalised, []string{"aws:" + orgID}) || !slices.Equal(d.AnsweredNo, []string{"aws:" + vendor}) || len(d.RefusedLines) != 0 {
		t.Errorf("the echo is %+v, want %s declared and aws:%s not yours, nothing refused", d, orgID, vendor)
	}
}

// TestANoAboutTheManagementAccountBesideItsOrganizationIsRefused: bundle 04
// read the account that manages its Organization whole, in the answer
// DescribeOrganization gave, and the management account owns the
// Organization. Declaring the Organization, which is the reader's with
// every account in it, and saying that account is not theirs disagree:
// both lines are refused, answered-both, the refusal naming both, and every
// role is placed as with neither line. Answered no alone, the management
// account is a named outsider exactly, since a reseller or a managed
// service provider may run it; and a No about the Organization of the
// account the scan read is read, since that Organization may be a
// reseller's or a parent company's holding the reader's account.
func TestANoAboutTheManagementAccountBesideItsOrganizationIsRefused(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "bundles", "04-member-account", "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	access := func(f findingsShape) Answer {
		for i, r := range f.Roles {
			if r.Name == "OrganizationAccountAccessRole" {
				return roleAnswer(t, f, i)
			}
		}
		t.Fatal("bundle 04 has no OrganizationAccountAccessRole")
		return Answer{}
	}
	neither := access(findingsOf(t, raw, "github:acme"))
	both := access(findingsOf(t, raw, "aws:"+orgID+"\ngithub:acme\nnot:aws:"+management))
	if !slices.Equal(placesOf(both), placesOf(neither)) || slices.ContainsFunc(ownersIn(both), func(o Owner) bool { return o.NotYours || o.Declared }) {
		t.Errorf("the Organization declared and its management account answered no: lands %q, owners %+v; want %q, as with neither line", placesOf(both), ownersIn(both), placesOf(neither))
	}
	const says = "one line declares the Organization " + orgID + " as yours, with every account in it, and another says the account " + management + " is not yours, though AWS read that account in that Organization; answers that disagree are no answer, so no line of either is read"
	var refused []string
	if d := both.Declarations; d != nil {
		for _, r := range d.RefusedLines {
			refused = append(refused, r.Text+" "+r.Reason)
			if r.Sentence != says {
				t.Errorf("line %d is refused saying %q, want %q", r.Line, r.Sentence, says)
			}
		}
		if !slices.Equal(d.Normalised, []string{"github:acme"}) || len(d.AnsweredNo) != 0 {
			t.Errorf("the echo is %+v, want github:acme alone read", d)
		}
	}
	if want := []string{"aws:" + orgID + " answered-both", "not:aws:" + management + " answered-both"}; !slices.Equal(refused, want) {
		t.Errorf("refused %q, want %q", refused, want)
	}
	var alone saidShape
	for _, r := range findingsOf(t, raw, "not:aws:"+management).Roles {
		if r.Name == "OrganizationAccountAccessRole" {
			alone = saidOf(t, r.Answer)
		}
	}
	if p := alone.Grants[0].Populations[0]; p.Place != "outsider" || p.State != "exact" || !p.Owners[0].NotYours {
		t.Errorf("answered no alone, the management account lands %s %s as %+v, want outsider exact, not yours", p.Place, p.State, p.Owners[0])
	}
	if d := access(findingsOf(t, raw, "not:aws:"+orgID)).Declarations; d == nil || !slices.Equal(d.AnsweredNo, []string{"aws:" + orgID}) || len(d.RefusedLines) != 0 {
		t.Errorf("a No about the Organization of the account read echoes %+v, want it read", d)
	}
}

// TestAnOwnerAnsweredBothWaysIsNoAnswer: a declaration that says an owner is
// the reader's and that it is not answers nothing of it. Every line of
// either is refused, as written and with why, and the owner is placed as
// one nobody answered: a named outsider exactly, its question asked.
func TestAnOwnerAnsweredBothWaysIsNoAnswer(t *testing.T) {
	owners := "aws:" + vendor + "\nnot:aws:" + vendor + "\ngithub:acme\nAWS:" + vendor
	a := saidOf(t, AdmitsFor([]byte(strangerTrust), []byte(owners)))
	p := a.Grants[0].Populations[0]
	if o := p.Owners[0]; p.Place != "outsider" || p.State != "exact" || o.Declared || o.NotYours {
		t.Errorf("answered both ways, the account lands %s %s as %+v, want outsider exact, neither declared nor not yours", p.Place, p.State, o)
	}
	if _, _, asked := a.ring("outsider"); !slices.Equal(asked, []string{"aws:" + vendor}) {
		t.Errorf("answered both ways, the row asks %q, want aws:%s", asked, vendor)
	}
	var refused []string
	for _, r := range a.Declarations.RefusedLines {
		refused = append(refused, r.Text+" "+r.Reason)
	}
	want := []string{"aws:" + vendor + " answered-both", "not:aws:" + vendor + " answered-both", "AWS:" + vendor + " answered-both"}
	if !slices.Equal(refused, want) || !slices.Equal(a.Declarations.Normalised, []string{"github:acme"}) || len(a.Declarations.AnsweredNo) != 0 {
		t.Errorf("the echo is %+v; want %q refused and github:acme alone read", a.Declarations, want)
	}
}

// TestAReMarkPlacesANoAgain: an answer kept before the No is placed again
// with it as the policy read with it is answered, and one kept with it is
// placed again without it as the policy read without it is: a No moves
// where the population lands and whether that is known, and nothing else.
func TestAReMarkPlacesANoAgain(t *testing.T) {
	without, with := "aws:"+orgID, "aws:"+orgID+"\nnot:aws:"+vendor
	readWithout, readWith := AdmitsFor([]byte(strangerTrust), []byte(without)), AdmitsFor([]byte(strangerTrust), []byte(with))
	if string(readWithout) == string(readWith) {
		t.Fatal("the No changes nothing of the answer read, so placing it again would prove nothing")
	}
	for _, c := range []struct {
		kept  []byte
		now   string
		equal []byte
	}{{readWithout, with, readWith}, {readWith, without, readWithout}, {readWith, with, readWith}} {
		if got, want := remarkNow(c.kept, c.now), asPlacedAgain(c.equal); string(got) != string(want) {
			t.Errorf("re-marked with %q:\n got %s\nwant %s", c.now, got, want)
		}
	}
}

// TestANoAboutWhatTheScanRecognisesIsRefused: the account a scan read is
// the reader's, since their credentials read it, and so is a provider its
// IAM Identity Center roles trust. A No is about another owner, so a No
// about either is refused, as written and with why, and every role is
// placed as with no such line; a No about another owner beside it is read.
// A re-mark refuses it as the upload does.
func TestANoAboutWhatTheScanRecognisesIsRefused(t *testing.T) {
	const path = "aws-reserved/sso.amazonaws.com/eu-west-2/AWSReservedSSO_Admin_0123456789abcdef"
	bundle := bundleOf(t, nil, testRole{"break-glass", ownAccountTrust}, testRole{path, samlTrust(`{"Federated":"` + identityCenterProvider + `"}`)})
	unanswered := findingsOf(t, bundle, "not:aws:"+vendor)
	for _, c := range []struct{ no, says string }{
		{"not:aws:" + bundleAccount, "this is the account the scan read"},
		{"not:saml:" + identityCenterProvider, "the scan recognises this provider as yours"},
	} {
		f := findingsOf(t, bundle, c.no+"\nnot:aws:"+vendor)
		for i := range f.Roles {
			got, want := roleAnswer(t, f, i), roleAnswer(t, unanswered, i)
			if !slices.Equal(placesOf(got), placesOf(want)) || slices.ContainsFunc(ownersIn(got), func(o Owner) bool { return o.NotYours }) {
				t.Errorf("%s: role %d lands %q, owners %+v; want %q, as with no such line", c.no, i, placesOf(got), ownersIn(got), placesOf(want))
			}
			d := got.Declarations
			if d == nil || !slices.Equal(d.AnsweredNo, []string{"aws:" + vendor}) || len(d.RefusedLines) != 1 {
				t.Fatalf("%s: role %d echoes %+v, want aws:%s answered no and one line refused", c.no, i, d, vendor)
			}
			if r := d.RefusedLines[0]; r.Line != 1 || r.Text != c.no || r.Reason != "recognised-as-yours" || !strings.HasPrefix(r.Sentence, c.says) {
				t.Errorf("%s: role %d refuses %+v, want line 1 as written, recognised-as-yours, saying %q", c.no, i, r, c.says)
			}
			kept := f.Roles[i].Answer
			if again := remarkNow(unanswered.Roles[i].Answer, c.no+"\nnot:aws:"+vendor); string(again) != string(asPlacedAgain(kept)) {
				t.Errorf("%s: role %d re-marked is\n%s\nwant\n%s", c.no, i, again, asPlacedAgain(kept))
			}
		}
	}
}

// TestANoNoGrantIsPinnedToIsSaid: a No about an owner no grant that admits
// is pinned to moves nothing, and is echoed with the owners declared that
// no grant is pinned to, so that a No mistyped is not passed in silence; a
// No a grant is pinned to is not.
func TestANoNoGrantIsPinnedToIsSaid(t *testing.T) {
	var unmatched struct {
		Declarations struct {
			Unmatched []UnmatchedOwner
		}
	}
	for _, c := range []struct {
		owners string
		want   []UnmatchedOwner
	}{
		{"not:aws:" + vendor, []UnmatchedOwner{}},
		{"not:aws:999988887777", []UnmatchedOwner{{"not:aws:999988887777", "no grant that admits is pinned to it, so answering that it is not yours moves nothing"}}},
	} {
		if err := json.Unmarshal(AdmitsFor([]byte(strangerTrust), []byte(c.owners)), &unmatched); err != nil {
			t.Fatal(err)
		}
		if got := unmatched.Declarations.Unmatched; !slices.Equal(got, c.want) {
			t.Errorf("%s: unmatched %+v, want %+v", c.owners, got, c.want)
		}
	}
}

// TestASAMLProviderAnsweredNoIsAnotherCompanys: a role trusts a SAML
// provider of the account read that its IAM Identity Center roles do not,
// so the scan does not recognise it and asks about it. Answered no, its
// sign-ins are another company's: a named outsider, not known, since who
// the provider signs in is set in its metadata, the owner marked as
// answered, the row and the way citing the answer and saying why the place
// is not known, asking nothing, the line of SAML sign-ins holding nothing,
// and the ring of anyone not ruled out, since the No says whose the
// provider is, not whom it signs in. The fix is the fix of the
// provider nobody answered, and a re-mark places the No again as the read
// with it does.
func TestASAMLProviderAnsweredNoIsAnotherCompanys(t *testing.T) {
	const provider = "arn:aws:iam::" + bundleAccount + ":saml-provider/Okta"
	bundle := bundleOf(t, nil, testRole{"okta-admins", samlTrust(`{"Federated":"` + provider + `"}`)})
	unanswered := findingsOf(t, bundle, "")
	before := saidOf(t, unanswered.Roles[0].Answer)
	if _, _, asked := before.ring("saml"); before.Grants[0].Populations[0].Place != "saml" || !slices.Equal(asked, []string{"saml:" + provider}) {
		t.Fatalf("unanswered, the provider lands %s, asked %q; want on the line of SAML sign-ins, asked about", before.Grants[0].Populations[0].Place, asked)
	}
	f := findingsOf(t, bundle, "not:saml:"+provider)
	a := saidOf(t, f.Roles[0].Answer)
	p := a.Grants[0].Populations[0]
	if p.Place != "outsider" || p.State != "unknown" {
		t.Errorf("answered no, the provider lands %s %s, want outsider unknown", p.Place, p.State)
	}
	if o := p.Owners[0]; o.Declaration != "saml:"+provider || o.Declared || o.Recognised || !o.NotYours {
		t.Errorf("answered no, the owner is %+v, want saml:%s, not yours, neither declared nor recognised", o, provider)
	}
	// the row says why the place is not known, as the line of SAML
	// sign-ins said it of the provider unanswered
	const cited = "saml:" + provider + " could assume this role and is not yours, as you answered; who signs in through Okta is set in its metadata."
	if state, sentence, asked := a.ring("outsider"); state != "unknown" || sentence != cited || len(asked) != 0 {
		t.Errorf("the outsider's row is %s, %q, asking %q; want unknown, %q, asking nothing", state, sentence, asked, cited)
	}
	if w := p.Way; w == nil || w.Who.Sentence != cited || len(w.Questions) != 0 {
		t.Errorf("the way in is %+v, want its who %q, asking nothing", w, cited)
	}
	if _, sentence, asked := a.ring("saml"); strings.Contains(sentence, "Okta") || len(asked) != 0 {
		t.Errorf("the line of SAML sign-ins says %q, asking %q, of a provider answered", sentence, asked)
	}
	// the No says whose the provider is, not whom it signs in, so the ring
	// of anyone is not ruled out, as it was not with the provider
	// unanswered, and the gate reads the sign-ins as anyone
	if state, sentence, _ := a.ring("anyone"); state != "unknown" || sentence != anyoneUnreadWords {
		t.Errorf("answered no, the ring of anyone is %s, %q; want unknown, %q", state, sentence, anyoneUnreadWords)
	}
	if v := roleAnswer(t, f, 0).Verdict(); !v.Reaches || v.Outermost != ring.Anyone || !v.NotExact {
		t.Errorf("answered no, the verdict is %+v, want anyone reached, not exact", v)
	}
	fixOf := func(raw []byte) string {
		var fix struct {
			Grants []struct {
				Populations []struct {
					Way struct {
						Fix struct{ Check, Sentence string }
					}
				}
			}
		}
		if err := json.Unmarshal(raw, &fix); err != nil || len(fix.Grants) != 1 || len(fix.Grants[0].Populations) != 1 {
			t.Fatalf("%v: %s", err, raw)
		}
		return fix.Grants[0].Populations[0].Way.Fix.Check + " " + fix.Grants[0].Populations[0].Way.Fix.Sentence
	}
	if got, want := fixOf(f.Roles[0].Answer), fixOf(unanswered.Roles[0].Answer); got != want {
		t.Errorf("answered no, the fix is %q, want %q, the fix of the provider nobody answered", got, want)
	}
	if again, want := remarkNow(unanswered.Roles[0].Answer, "not:saml:"+provider), asPlacedAgain(f.Roles[0].Answer); string(again) != string(want) {
		t.Errorf("re-marked with the No:\n got %s\nwant %s", again, want)
	}
}

// TestAReMarkOfARoleNoGrantAdmitsRefusesANoAsTheUploadDoes: a role whose
// trust only refuses, or holds no statement that grants anything, is
// placed again with a No about the account the scan read as the upload
// with it is: refused where the upload refuses it, beside a No about
// another account, read.
func TestAReMarkOfARoleNoGrantAdmitsRefusesANoAsTheUploadDoes(t *testing.T) {
	const owners = "not:aws:" + bundleAccount + "\nnot:aws:" + vendor
	for _, policy := range []string{
		`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalAccount":"` + vendor + `"}}}]}`,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"s3:GetObject"}]}`,
		`{"Version":"2012-10-17","Statement":[]}`,
	} {
		bundle := bundleOf(t, nil, testRole{"refuses", policy})
		kept, read := findingsOf(t, bundle, ""), findingsOf(t, bundle, owners)
		if again, want := remarkNow(kept.Roles[0].Answer, owners), asPlacedAgain(read.Roles[0].Answer); string(again) != string(want) {
			t.Errorf("%s re-marked with %q:\n got %s\nwant %s", policy, owners, again, want)
		}
	}
}

// TestAYesRefusedBesideANoWouldMoveNothing: a role confined to the
// Organization the bundle reads, whose management account the reader
// answered is not theirs. A yes to the Organization beside that No would be
// refused with it, answered-both, so the role does not say what declaring
// the Organization would move; with no No, it does.
func TestAYesRefusedBesideANoWouldMoveNothing(t *testing.T) {
	policy := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"` + orgID + `"}}}]}`)
	bundle := oneRoleBundle(t, policy, bundleAccount, management, orgID)
	moved := func(owners string) []string {
		var said []string
		for _, m := range oneRoleFindings(t, bundle, owners).Roles[0].WouldMove {
			said = append(said, m.Declaration)
		}
		return said
	}
	if got := moved(""); !slices.Contains(got, "aws:"+orgID) {
		t.Fatalf("with nothing answered, the role would move %q, want aws:%s among them", got, orgID)
	}
	if got := moved("not:aws:" + management); slices.Contains(got, "aws:"+orgID) {
		t.Errorf("with the management account answered no, the role says declaring aws:%s would move it: %q", orgID, got)
	}
}

// TestANoNeverNarrowsTheGate: over every case of the rings corpus, a No
// about any owner a grant is placed with, beside what the case declares,
// leaves the gate reading as far out as before: the verdict reaches a ring
// as far out or further, and a ring of anyone not ruled out stays so. A No
// says whose an owner is, never whom it lets in. A No the case's
// declaration refuses beside its yes answers nothing and is skipped.
func TestANoNeverNarrowsTheGate(t *testing.T) {
	answered := 0
	for _, name := range ringsCases(t) {
		doc, owners := ringsCase(t, name)
		before := AnswerFor(doc, owners)
		if len(before.Rings) == 0 {
			continue
		}
		was := before.Verdict()
		asked := map[string]bool{}
		for _, o := range ownersIn(before) {
			if o.NotYours || o.Declaration == "" || asked[o.Declaration] {
				continue
			}
			asked[o.Declaration] = true
			after := AnswerFor(doc, []byte(string(owners)+"\nnot:"+o.Declaration))
			if d := after.Declarations; d == nil || len(d.RefusedLines) != 0 || len(d.AnsweredNo) == 0 {
				continue
			}
			answered++
			now := after.Verdict()
			if len(after.Rings) == 0 {
				t.Errorf("%s: answered no about %s, the answer holds no rings", name, o.Declaration)
				continue
			}
			if was.Reaches && (!now.Reaches || now.Outermost > was.Outermost) {
				t.Errorf("%s: answered no about %s, the verdict is %+v, was %+v", name, o.Declaration, now, was)
			}
			if before.Rings[ring.Anyone].State != "exact" && after.Rings[ring.Anyone].State == "exact" {
				t.Errorf("%s: answered no about %s, the ring of anyone is ruled out: %q", name, o.Declaration, after.Rings[ring.Anyone].Sentence)
			}
		}
	}
	if answered == 0 {
		t.Fatal("no owner of the corpus was answered no, so nothing was held to the property")
	}
	t.Logf("%d owners answered no", answered)
}

// TestANoAboutTheOrganizationOfTheAccountReadIsAnotherCompanys: the account
// a scan read may sit in a reseller's, a managed service provider's or a
// parent company's Organization, so a No about that Organization is read.
// It moves a door pinned to the Organization alone, which the findings ask
// about, to another company's, cited to the answer and asking nothing; it
// moves nothing else. A door the account read is let in through stays
// pinned to the reader's, since a No about an Organization answers for
// none of its accounts and the account is theirs by the scan; through the
// account's root, whose callers are not read, it is not known, and
// reads as it did unanswered. No door comes to admit nobody, and the ring
// of anyone and the gate read as far out as before.
func TestANoAboutTheOrganizationOfTheAccountReadIsAnotherCompanys(t *testing.T) {
	inOrganization := func(principal string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"` + orgID + `"}}}]}`
	}
	bundle := bundleOf(t, organizationMember(management, nil),
		testRole{"organization-wide", inOrganization("*")},
		testRole{"own-account-in-organization", inOrganization("arn:aws:iam::" + bundleAccount + ":root")},
		testRole{"vendor-in-organization", inOrganization("arn:aws:iam::" + vendor + ":root")})
	before, after := findingsOf(t, bundle, ""), findingsOf(t, bundle, "not:aws:"+orgID)
	for i, r := range after.Roles {
		was, now := roleAnswer(t, before, i), roleAnswer(t, after, i)
		if d := now.Declarations; d == nil || len(d.RefusedLines) != 0 || !slices.Equal(d.AnsweredNo, []string{"aws:" + orgID}) {
			t.Errorf("%s: the No about the Organization of the account read echoes %+v, want it read", r.Name, now.Declarations)
		}
		v, w := now.Verdict(), was.Verdict()
		if !v.Reaches || v.Outermost > w.Outermost || w.NotExact && !v.NotExact {
			t.Errorf("%s: answered no, the verdict is %+v, was %+v", r.Name, v, w)
		}
		if was.Rings[ring.Anyone].State != "exact" && now.Rings[ring.Anyone].State == "exact" {
			t.Errorf("%s: answered no, the ring of anyone is ruled out: %q", r.Name, now.Rings[ring.Anyone].Sentence)
		}
	}
	// the door pinned to the Organization alone is another company's
	asked := func(r Row) (out []string) {
		for _, q := range r.Questions {
			out = append(out, q.Declaration)
		}
		return out
	}
	if q := asked(roleAnswer(t, before, 0).Rings[ring.Outsider]); !slices.Equal(q, []string{"aws:" + orgID}) {
		t.Fatalf("unanswered, the door the Organization is pinned to asks %q; this test pins nothing", q)
	}
	const cited = "aws:" + orgID + " can assume this role and is not yours, as you answered."
	if r := roleAnswer(t, after, 0).Rings[ring.Outsider]; r.State != "exact" || r.Sentence != cited || len(asked(r)) != 0 {
		t.Errorf("answered no, the outsider's row is %s, %q, asking %q; want exact, %q, asking nothing", r.State, r.Sentence, asked(r), cited)
	}
	// the door the account read is let in through stays pinned to the
	// reader's, its callers not followed
	own, ownBefore := roleAnswer(t, after, 1), roleAnswer(t, before, 1)
	if got, want := placesOf(own), placesOf(ownBefore); !slices.Equal(got, want) || !slices.Equal(want, []string{"anyone callers-not-followed aws:" + bundleAccount + " recognised=true aws:" + orgID + " recognised=false"}) {
		t.Errorf("answered no about the Organization, the account read's own door lands %q, want %q, as unanswered, with the account's callers", got, want)
	}
	if r := own.Rings[ring.Anyone]; r.State != "unknown" || r.Sentence != ownBefore.Rings[ring.Anyone].Sentence || !strings.Contains(r.Sentence, "aws:"+bundleAccount+", recognised: the account this scan read") {
		t.Errorf("answered no about the Organization, the ring of anyone is %s, %q; want unknown, %q, as unanswered", r.State, r.Sentence, ownBefore.Rings[ring.Anyone].Sentence)
	}
}

// TestAReMarkPlacesAnOrganisationPinnedBesideANoAboutAnAccountAsTheScanDoes:
// a role trusts an account outside the Organization and every principal of
// it, under aws:PrincipalOrgID. The scan read the account that manages the
// Organization, so declaring the Organization beside a No about that
// account is no answer: both lines are refused, answered-both, and the
// doors pinned to the Organization are a named outsider's. Beside a No
// about another account both lines are read and those doors are pinned
// to yours, and so not known, since who can act as the principals of the
// Organization is not read. The answer keeps the memberships the scan
// read, so a re-mark of the answer the scan kept, with no owners or with
// the pair itself, tells the two Nos apart as the scan does, and says what
// the scan says: it never places a door pinned to the Organization as
// yours where the scan places it with a named outsider. The same policy
// read alone, beside which no membership is read, is re-marked as it is
// read.
func TestAReMarkPlacesAnOrganisationPinnedBesideANoAboutAnAccountAsTheScanDoes(t *testing.T) {
	policy := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::555566667777:root","*"]},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"` + orgID + `"}}}]}`)
	bundle := oneRoleBundle(t, policy, bundleAccount, management, orgID)
	for _, c := range []struct{ no, place string }{{management, "outsider exact"}, {vendor, "anyone unknown"}} {
		owners := "aws:" + orgID + "\nnot:aws:" + c.no
		scan := oneRoleFindings(t, bundle, owners).Roles[0].Answer
		if _, doors, ok := organisationDoors(t, scan); !ok || slices.ContainsFunc(doors, func(d string) bool { return d != c.place }) {
			t.Fatalf("owners %+q: the scan places the doors pinned to the Organization %q; this test holds the re-mark beside %q", owners, doors, c.place)
		}
		for _, upload := range []string{"", owners} {
			if why := remarkedOtherwise(t, remarkNow(oneRoleFindings(t, bundle, upload).Roles[0].Answer, owners), scan); why != "" {
				t.Errorf("owners %+q, kept with %+q: %s", owners, upload, why)
			}
		}
		if got, want := remarkNow(AdmitsFor(policy, nil), owners), asPlacedAgain(AdmitsFor(policy, []byte(owners))); string(got) != string(want) {
			t.Errorf("owners %+q, the policy read alone: re-marked otherwise than it is read\n got %s\nwant %s", owners, got, want)
		}
	}
}

// TestAReMarkPlacesAnOrganisationPinnedBesideANoRefusedForAnotherLineAsTheScanDoes:
// the scan pairs the Organization declared with a No about the account
// that manages it before refusing any line as answering its owner both
// ways, so the membership it read refuses one of the two even where
// another line refuses the other. Beside a yes about that account too, the
// No is refused with the yes, and the Organization through the membership,
// so the doors pinned to it are a named outsider's; beside a yes and a No
// about another account the Organization is read and they are pinned to
// yours, and so not known.
// Beside a No about the Organization too, the Organization is refused with
// that No, and the No about the account through the membership; about
// another account, the No is read. The answer keeps the memberships the
// scan read, so a re-mark of the answer the scan kept, with no owners or
// with these, tells the two accounts apart as the scan does and says what
// it says, never placing a door pinned to the Organization as yours where
// the scan places it with a named outsider. Where other lines refuse both
// of the two, a membership refuses nothing more: the re-mark is not
// declined, and echoes the owners as the scan does.
func TestAReMarkPlacesAnOrganisationPinnedBesideANoRefusedForAnotherLineAsTheScanDoes(t *testing.T) {
	policy := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::555566667777:root","*"]},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"` + orgID + `"}}}]}`)
	bundle := oneRoleBundle(t, policy, bundleAccount, management, orgID)
	for _, c := range []struct {
		owners                   func(account string) string
		byTheMembers, besideThem string
	}{
		{func(a string) string { return "aws:" + orgID + "\nnot:aws:" + a + "\naws:" + a }, "outsider exact", "anyone unknown"},
		{func(a string) string { return "aws:" + orgID + "\nnot:aws:" + orgID + "\nnot:aws:" + a }, "outsider exact", "outsider exact"},
	} {
		refused := map[string]int{}
		for _, a := range []struct{ account, place string }{{management, c.byTheMembers}, {vendor, c.besideThem}} {
			owners := c.owners(a.account)
			scan := oneRoleFindings(t, bundle, owners).Roles[0].Answer
			if _, doors, ok := organisationDoors(t, scan); !ok || slices.ContainsFunc(doors, func(d string) bool { return d != a.place }) {
				t.Fatalf("owners %+q: the scan places the doors pinned to the Organization %q; this test holds the re-mark beside %q", owners, doors, a.place)
			}
			refused[a.account] = len(answerOf(t, scan).Declarations.RefusedLines)
			for _, upload := range []string{"", owners} {
				if why := remarkedOtherwise(t, remarkNow(oneRoleFindings(t, bundle, upload).Roles[0].Answer, owners), scan); why != "" {
					t.Errorf("owners %+q, kept with %+q: %s", owners, upload, why)
				}
			}
		}
		if refused[management] != refused[vendor]+1 {
			t.Fatalf("owners %+q: the scan refuses %d lines beside the management account and %d beside another; this test holds the membership to refuse one more", c.owners(management), refused[management], refused[vendor])
		}
	}
	for _, a := range []string{management, vendor} {
		owners := "aws:" + orgID + "\nnot:aws:" + orgID + "\nnot:aws:" + a + "\naws:" + a
		echo, err := json.Marshal(answerOf(t, oneRoleFindings(t, bundle, owners).Roles[0].Answer).Declarations)
		if err != nil {
			t.Fatal(err)
		}
		for _, upload := range []string{"", owners} {
			again := remarkNow(oneRoleFindings(t, bundle, upload).Roles[0].Answer, owners)
			if d, declined := declinedOf(again); declined {
				t.Errorf("owners %+q, kept with %+q: declined for the %s, %q, where every line of the two is refused whatever the members", owners, upload, d.Declined, d.Sentence)
				continue
			}
			if got, err := json.Marshal(answerOf(t, again).Declarations); err != nil || !bytes.Equal(got, echo) {
				t.Errorf("owners %+q, kept with %+q: re-marked echoing the owners\n%s\nwhere the scan echoes\n%s", owners, upload, got, echo)
			}
		}
	}
}
