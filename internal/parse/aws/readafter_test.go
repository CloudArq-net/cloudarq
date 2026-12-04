package aws

import (
	"maps"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// readAfterPolicy is a policy under version of one statement for GitHub's
// provider with condition; where nth is 1, that statement is the second,
// after one for an AWS account.
func readAfterPolicy(version, condition string, nth int) string {
	federated := `{"Effect": "Allow", "Principal": {"Federated": "` + githubProvider + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": ` + condition + `}`
	statements := federated
	if nth == 1 {
		statements = `{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::444455556666:root"}, "Action": "sts:AssumeRole"}, ` + federated
	}
	return `{"Version": "` + version + `", "Statement": [` + statements + `]}`
}

// readAfterList is the list readAfterPolicy writes on sub.
const readAfterList = `["repo:acme/app:*", "repo:acme/lib:*"]`

// sameReading reports where after, a reading of d, is not Read's of d: its
// grants, what each is written as, and what of each it left unread.
func sameReading(t *testing.T, name string, d Document, after Reading) {
	t.Helper()
	read := d.Read(role, vocabulary)
	if !reflect.DeepEqual(after.Grants, read.Grants) || !reflect.DeepEqual(after.Written, read.Written) {
		t.Errorf("%s: read after, the grants are\n%+v\nwritten %+v; Read gives\n%+v\nwritten %+v", name, after.Grants, after.Written, read.Grants, read.Written)
		return
	}
	for i, g := range read.Grants {
		for s := range d.Statements {
			u, r, ok := after.Unread(s, read.Written[i], g.Issuer)
			wantU, wantR, wantOK := read.Unread(s, read.Written[i], g.Issuer)
			if !reflect.DeepEqual(u, wantU) || !reflect.DeepEqual(r, wantR) || ok != wantOK {
				t.Errorf("%s: grant %d, statement %d: read after, unread %v, request %v, found %v; Read gives %v, %v, %v", name, i+1, s, u, r, ok, wantU, wantR, wantOK)
			}
		}
	}
}

// ReadAfter reads a document as Read does, whatever reading it follows:
// the policy narrowed by AddCondition, a list of it narrowed to one value,
// the narrowing of the second of two statements written alike, the policy
// read after itself, and a document read after the zero Reading, which
// read no list. Its grants, what each is written as and what each leaves
// unread are Read's of the same bytes.
func TestReadAfterReadsAsRead(t *testing.T) {
	sub := `{"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com"}, "StringLike": {"` + gh("sub") + `": ` + readAfterList + `}}`
	policy := readAfterPolicy("2012-10-17", sub, 0)
	federated := `{"Effect": "Allow", "Principal": {"Federated": "` + githubProvider + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": ` + sub + `}`
	twice := `{"Version": "2012-10-17", "Statement": [` + federated + `, ` + federated + `]}`
	listed := readAfterPolicy("2012-10-17", `{"StringEquals": {"`+gh("aud")+`": "sts.amazonaws.com", "`+gh("environment")+`": ["staging", "prod"]}, "StringLike": {"`+gh("sub")+`": `+readAfterList+`}}`, 0)
	for _, c := range []struct {
		name, policy string
		nth          int
		key, want    string
	}{
		{"an environment added to the statement", policy, 0, gh("environment"), "prod"},
		{"a ref added to the second of two statements written alike", twice, 1, gh("ref"), "refs/heads/main"},
		{"a list of environments narrowed to one", listed, 0, gh("environment"), "prod"},
	} {
		start, end := statementSpan(t, c.policy, c.nth)
		edited, _, err := AddCondition([]byte(c.policy), start, end, c.key, c.want)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		prior := mustParse(t, c.policy).Read(role, vocabulary)
		d := mustParse(t, string(edited))
		after := d.ReadAfter(prior, role, vocabulary)
		if len(after.Grants) == 0 {
			t.Fatalf("%s: read after, no grant", c.name)
		}
		sameReading(t, c.name, d, after)
		if reflect.DeepEqual(after.Grants, prior.Grants) {
			t.Errorf("%s: read after, the grants are the prior reading's, not the narrowed policy's", c.name)
		}
	}
	d := mustParse(t, policy)
	sameReading(t, "the policy read after itself", d, d.ReadAfter(d.Read(role, vocabulary), role, vocabulary))
	sameReading(t, "the policy read after the zero Reading", d, d.ReadAfter(Reading{}, role, vocabulary))
}

// A list the document writes as the prior reading's did, under the same
// operator, on the same claim, in a statement of the same index and under
// the same Version, is the set the prior reading made of it, not read
// again: given a prior reading whose set for the list is another, the
// grant admits that other set. A list differing from it in any one of
// those, or in its values (one fewer, or another last one), is read from
// the document, as Read reads it.
func TestReadAfterTakesTheListWrittenAlikeFromPrior(t *testing.T) {
	const sentinel = "repo:acme/prior:ref:refs/heads/main"
	like := `{"StringLike": {"` + gh("sub") + `": ` + readAfterList + `}}`
	policy := readAfterPolicy("2012-10-17", like, 0)
	prior := mustParse(t, policy).Read(role, vocabulary)
	if len(prior.lists) != 1 {
		t.Fatalf("the prior reading read %d lists, want the one on sub", len(prior.lists))
	}
	// the same reading, its one list's set replaced by one the document
	// does not write
	other := prior
	other.lists = maps.Clone(prior.lists)
	for k, l := range other.lists {
		l.set = eval.Exact(sentinel)
		other.lists[k] = l
	}
	start, end := statementSpan(t, policy, 0)
	narrowed, _, err := AddCondition([]byte(policy), start, end, gh("environment"), "prod")
	if err != nil {
		t.Fatal(err)
	}
	d := mustParse(t, string(narrowed))
	after := d.ReadAfter(other, role, vocabulary)
	read := d.Read(role, vocabulary)
	if len(after.Grants) != 1 || len(read.Grants) != 1 {
		t.Fatalf("%d grants read after, %d read; want 1", len(after.Grants), len(read.Grants))
	}
	if got := after.Grants[0].Admits.String(); !strings.Contains(got, "sub="+strconv.Quote(sentinel)) || strings.Contains(got, "repo:acme/app") {
		t.Errorf("the list written alike beside the condition added: read after, the grant admits %s; want sub the prior reading's set, %q", got, sentinel)
	}
	if got := read.Grants[0].Admits.String(); strings.Contains(got, sentinel) || !strings.Contains(got, "repo:acme/app") {
		t.Errorf("the list written alike beside the condition added: Read admits %s; want sub the list the document writes", got)
	}

	for _, c := range []struct{ name, policy string }{
		{"the list under another operator", readAfterPolicy("2012-10-17", `{"StringEquals": {"`+gh("sub")+`": `+readAfterList+`}}`, 0)},
		{"the list on another claim", readAfterPolicy("2012-10-17", `{"StringLike": {"`+gh("environment")+`": `+readAfterList+`}}`, 0)},
		{"the list in a statement of another index", readAfterPolicy("2012-10-17", like, 1)},
		{"the list under another Version", readAfterPolicy("2008-10-17", like, 0)},
		{"the list with one value fewer", readAfterPolicy("2012-10-17", `{"StringLike": {"`+gh("sub")+`": ["repo:acme/app:*"]}}`, 0)},
		{"the list with its last value another", readAfterPolicy("2012-10-17", `{"StringLike": {"`+gh("sub")+`": ["repo:acme/app:*", "repo:acme/web:*"]}}`, 0)},
	} {
		d := mustParse(t, c.policy)
		after := d.ReadAfter(other, role, vocabulary)
		for _, g := range after.Grants {
			if strings.Contains(g.Admits.String(), sentinel) {
				t.Errorf("%s: read after, a grant admits %s, the prior reading's set for a list the document does not write", c.name, g.Admits.String())
			}
		}
		sameReading(t, c.name, d, after)
	}
}

// ReadAfter spends a budget of its own, all of the document's and not what
// is left of the prior reading's, and no more: a meet on sub of 100
// patterns and 300 values, 30,000 pairs, the whole budget, is read exact
// with no condition unread, by Read and read after the reading that spent
// all of it; one of 19 patterns and 1,579 values, 30,001 pairs, is left
// unread by both, sub read without it, an upper bound.
func TestReadAfterSpendsABudgetOfItsOwn(t *testing.T) {
	for _, c := range []struct {
		patterns, values int
		read             bool
	}{
		{100, 300, true},
		{19, 1_579, false},
	} {
		patternsWritten, patterns := writtenList("*a%d", c.patterns)
		valuesWritten, values := writtenList("b%d", c.values)
		if pairs := len(patterns) * len(values); pairs != documentBudget && pairs != documentBudget+1 || (pairs == documentBudget) != c.read {
			t.Fatalf("the meet is %d pairs; want the budget of %d where it is read, one more where it is not", pairs, documentBudget)
		}
		admitted := joinedOf(patterns, eval.Glob)
		if c.read {
			admitted = admitted.Meet(joinedOf(values, eval.IgnoringCase))
		}
		want := `{aud="sts.amazonaws.com", sub=` + admitted.String() + `}`
		d := mustParse(t, likeBesideAnyCase(githubProvider, patternsWritten, valuesWritten))
		prior := d.Read(role, vocabulary)
		for name, r := range map[string]Reading{"Read": prior, "read after": d.ReadAfter(prior, role, vocabulary)} {
			if len(r.Grants) != 1 {
				t.Fatalf("%d x %d, %s: %d grants, want 1", c.patterns, c.values, name, len(r.Grants))
			}
			g := r.Grants[0]
			unread, _, found := r.Unread(0, r.Written[0], g.Issuer)
			_, noted := findAnomaly(g, trust.Unmodelled, "StringEqualsIgnoreCase")
			if g.Admits.String() != want || g.Exact() != c.read || noted == c.read || !found || (len(unread) == 0) != c.read {
				t.Errorf("%d x %d pairs, %s: exact %v, noted %v, %d unread (found %v); want read %v", c.patterns, c.values, name, g.Exact(), noted, len(unread), found, c.read)
			}
		}
	}
}
