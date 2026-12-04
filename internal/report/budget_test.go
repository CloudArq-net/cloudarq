package report

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// TestAPolicyOfManyPrincipalsIsAnsweredInTime: a statement is read once for
// every principal it names, so twenty GitHub providers beside a StringLike
// of 191 patterns and a StringEqualsIgnoreCase of 191 values on sub, 4,093
// characters, are twenty meets of 36,481 pairs, each read and rendered for
// its own grant: 18 seconds of CPU and 3.6 GB at 5f53edc, whose bound was
// on each meet alone. The document's meets share one budget, so the answer
// is made in a second or so. It is made in a goroutine so that a slow one
// fails here in five seconds rather than hanging the run.
func TestAPolicyOfManyPrincipalsIsAnsweredInTime(t *testing.T) {
	const providers, n = 20, 191
	federated := make([]string, providers)
	for i := range federated {
		federated[i] = fmt.Sprintf("arn:aws:iam::%012d:oidc-provider/token.actions.githubusercontent.com", i)
	}
	patterns, values := make([]string, n), make([]string, n)
	for i := range n {
		patterns[i], values[i] = fmt.Sprintf("*%d", i), fmt.Sprint(i)
	}
	sub := "token.actions.githubusercontent.com:sub"
	policy, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
		"Effect":    "Allow",
		"Principal": map[string]any{"Federated": federated},
		"Action":    "sts:AssumeRoleWithWebIdentity",
		"Condition": map[string]any{"StringLike": map[string]any{sub: patterns}, "StringEqualsIgnoreCase": map[string]any{sub: values}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(policy) > 4096 {
		t.Fatalf("the policy is %d characters, more than the 4,096 it is meant to fit in", len(policy))
	}
	done := make(chan []byte, 1)
	start := time.Now()
	go func() { done <- AdmitsFor(policy, nil) }()
	select {
	case answer := <-done:
		t.Logf("%d providers, %d patterns and %d values, %d characters: answered in %v, %d bytes", providers, n, n, len(policy), time.Since(start), len(answer))
	case <-time.After(5 * time.Second):
		t.Fatalf("%d providers, %d patterns and %d values, %d characters: not answered in five seconds", providers, n, n, len(policy))
	}
}
