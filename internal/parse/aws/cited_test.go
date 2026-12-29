package aws

import (
	"bytes"
	"cmp"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

var update = flag.Bool("update", false, "write testdata/aws-services/cited.json from the tables as they stand")

// besideTheTables are the sentences of AWS's a reading of its services
// rests on and no table holds: that API Gateway sends neither key of the
// source (notSent).
var besideTheTables = []Citation{{
	Quote:  "API Gateway doesn't provide the aws:SourceArn or aws:SourceAccount condition keys when it assumes an IAM role that you create in order to deliver logs to CloudWatch, call an integration, or invoke a Lambda authorizer.",
	Source: "https://docs.aws.amazon.com/apigateway/latest/developerguide/cross-service-confused-deputy-prevention.html",
}}

// TestEverySentenceTheTablesRestOnIsWrittenForTheCheck: what the engine
// says of AWS's services rests on sentences of AWS's own, and
// scripts/aws-services/check.py holds each to its page as it stands. It
// reads them from testdata/aws-services/cited.json, which is written here
// from the tables themselves (go test ./internal/parse/aws -run Cited
// -update), so that none is left out for how a table is written: each
// sentence once with its page, and the services a role is handed to, whose
// readings handed.json holds.
func TestEverySentenceTheTablesRestOnIsWrittenForTheCheck(t *testing.T) {
	cited := slices.Concat(besideTheTables, sourceOrganisationIAM)
	for _, i := range Intermediaries() {
		cited = append(cited, i.Citations()...)
	}
	for _, table := range [][]Workload{Workloads(), HeldWorkloads(), HandedWorkloads(), LinkedWorkloads(), OrganisationWorkloads(), OrganisationRoles(), StandaloneWorkloads()} {
		if len(table) == 0 {
			t.Fatal("a table holds no service")
		}
		for _, w := range table {
			cited = append(cited, w.Citations()...)
			if w.Passing != nil {
				cited = append(cited, w.PassedCitations()...)
			}
		}
	}
	for _, w := range outsideWays {
		cited = append(cited, w.Sentence)
	}
	type sentence struct {
		Quote  string `json:"quote"`
		Source string `json:"source"`
	}
	var written struct {
		Handed    []string   `json:"handed"`
		Sentences []sentence `json:"sentences"`
	}
	for _, c := range cited {
		written.Sentences = append(written.Sentences, sentence{c.Quote, c.Source})
	}
	slices.SortFunc(written.Sentences, func(a, b sentence) int { return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Quote, b.Quote)) })
	written.Sentences = slices.Compact(written.Sentences)
	for _, w := range HandedWorkloads() {
		written.Handed = append(written.Handed, w.Service)
	}
	slices.Sort(written.Handed)

	var doc bytes.Buffer
	e := json.NewEncoder(&doc)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	if err := e.Encode(written); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("..", "..", "..", "testdata", "aws-services", "cited.json")
	if *update {
		if err := os.WriteFile(golden, doc.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	held, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(held, doc.Bytes()) {
		t.Errorf("%s does not hold the %d sentences the tables rest on; run with -update and read what moved", golden, len(written.Sentences))
	}
}
