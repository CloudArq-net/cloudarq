package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/report"
)

// The inputs of testdata/given, through the command, as the engine's own
// tests read them through the WebAssembly engine's path
// (internal/report/given_test.go): the same words, and the same JSON.
var givenOnTheCommand = []struct {
	file      string
	unwrapped string
	refused   string
}{
	{file: "01-get-role.json", unwrapped: "read from Role.AssumeRolePolicyDocument in the output of aws iam get-role"},
	{file: "02-get-role-url-encoded.json", unwrapped: "was URL-encoded"},
	{file: "03-list-roles-one.json", unwrapped: "in the output of aws iam list-roles"},
	{file: "04-url-encoded.txt", unwrapped: "was URL-encoded"},
	{file: "05-list-roles-several.json", refused: "aws iam list-roles, with 2 roles"},
	{file: "06-get-policy-version.json", refused: "a permissions policy. It says what the role can do, not who can get in."},
	{file: "07-get-role-policy.json", refused: "aws iam get-role-policy: a permissions policy"},
	{file: "08-collector-bundle.json", refused: "cloudarq admits --bundle"},
	{file: "09-terraform.tf", refused: "This is Terraform"},
	{file: "10-cloudformation.yaml", refused: "This is a CloudFormation template"},
	{file: "11-cloudformation.json", refused: "This is a CloudFormation template"},
	{file: "12-yaml.yaml", refused: "This looks like YAML"},
	{file: "13-not-a-policy.json", refused: "it is not an IAM trust policy"},
	{file: "14-version-only.json", refused: `it is not an IAM trust policy; its top-level members are "Version"`},
	{file: "15-empty-object.json", refused: "it is not an IAM trust policy; it writes no member at all"},
	{file: "16-two-policies.json", refused: "This is more than one JSON value, one after another."},
	{file: "17-get-role-and-more.json", refused: "This is a JSON object with more text after it."},
	{file: "18-role-twice.json", refused: `This writes "Role" twice`},
	{file: "19-role-beside-a-policy.json", refused: `This writes "Role" and "AssumeRolePolicyDocument"`},
	{file: "20-role-policy-twice.json", refused: `it writes "AssumeRolePolicyDocument" twice`},
	{file: "21-roles-twice.json", refused: `This writes "Roles" twice`},
	{file: "22-list-roles-policy-twice.json", refused: `its one role writes "AssumeRolePolicyDocument" twice`},
	{file: "23-url-encoded-two-policies.txt", refused: "This is more than one JSON value, one after another."},
	{file: "24-url-encoded-version-only.txt", refused: `it is not an IAM trust policy; its top-level members are "Version"`},
	{file: "25-url-encoded-not-a-policy.txt", refused: `it is not an IAM trust policy; its top-level members are "name", "enabled"`},
	{file: "26-get-role-no-statement.json", refused: `Role.AssumeRolePolicyDocument, in the output of aws iam get-role, has no Statement member`},
	{file: "27-get-role-version-only.json", refused: `Role.AssumeRolePolicyDocument, in the output of aws iam get-role, has no Statement member`},
	{file: "28-get-role-in-get-role.json", refused: `its top-level members are "Role"`},
	{file: "29-get-role-string-no-statement.json", refused: `Role.AssumeRolePolicyDocument, in the output of aws iam get-role, has no Statement member`},
	{file: "30-get-role-url-encoded-no-statement.json", refused: `Role.AssumeRolePolicyDocument, in the output of aws iam get-role, has no Statement member`},
	{file: "31-list-roles-one-no-statement.json", refused: `Roles[0].AssumeRolePolicyDocument (role "r"), in the output of aws iam list-roles, has no Statement member`},
	{file: "32-get-role-string-two-policies.json", refused: "Role.AssumeRolePolicyDocument, in the output of aws iam get-role, is more than one JSON value"},
	{file: "33-get-role-url-encoded-two-policies.json", refused: "Role.AssumeRolePolicyDocument, in the output of aws iam get-role, is more than one JSON value"},
	{file: "34-role-in-two-cases.json", refused: `This writes "Role" and "role"`},
	{file: "35-role-policy-in-two-cases.json", refused: `it writes "AssumeRolePolicyDocument" and "assumeRolePolicyDocument"`},
	{file: "36-url-encoded-then-json.txt", refused: "but is not URL-encoded throughout"},
	{file: "37-s3-bucket-policy.json", refused: "a resource policy, written as text in its Policy member"},
	{file: "38-kms-key-policy.json", refused: "a resource policy, written as text in its Policy member"},
	{file: "40-permissions-policy.json", refused: "This is a permissions policy. It says what the role can do, not who can get in."},
	{file: "41-permissions-policy-one-statement.json", refused: "This is a permissions policy. It says what the role can do, not who can get in."},
	{file: "42-url-encoded-permissions-policy.txt", refused: "This is a permissions policy. It says what the role can do, not who can get in."},
}

// A policy the command unwraps is answered as the policy, under one line
// saying what was unwrapped; a document that is not one trust policy is
// named on standard error, with what to paste instead, and nothing about
// who can get in is printed. The JSON is the engine's, byte for byte.
func TestTheCommandSaysWhatItWasGiven(t *testing.T) {
	dir := filepath.Join(testdata, "given")
	for _, c := range givenOnTheCommand {
		t.Run(c.file, func(t *testing.T) {
			path := filepath.Join(dir, c.file)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got := ask(t, path)
			out := got.stdout + got.stderr
			if strings.Contains(out, "Anyone could assume") || strings.Contains(out, "Not ruled out: anyone") {
				t.Errorf("the command says anyone could get in:\n%s", out)
			}
			if c.unwrapped != "" {
				if got.code != exitAnswered || !strings.Contains(firstLine(got.stdout), c.unwrapped) {
					t.Errorf("exit %d, first line %q, want exit %d and a first line saying %q\n%s", got.code, firstLine(got.stdout), exitAnswered, c.unwrapped, out)
				}
				if !strings.Contains(got.stdout, "lambda.amazonaws.com") {
					t.Errorf("the answer does not name the policy's one principal:\n%s", got.stdout)
				}
			} else {
				if got.code != exitUnread || !strings.Contains(got.stderr, c.refused) || !strings.Contains(got.stderr, "aws iam get-role --role-name <name>") {
					t.Errorf("exit %d, stderr %q, want exit %d and %q with what to paste", got.code, got.stderr, exitUnread, c.refused)
				}
				if strings.Contains(out, "can assume this role") {
					t.Errorf("the command gives a verdict:\n%s", out)
				}
				if strings.Contains(got.stderr, "after the document") || strings.Contains(got.stderr, "invalid character") {
					t.Errorf("the command refuses in the JSON reader's words:\n%s", got.stderr)
				}
			}
			asJSON := ask(t, "--json", path)
			if strings.TrimSuffix(asJSON.stdout, "\n") != string(report.Admits(raw)) {
				t.Errorf("--json is not the engine's answer:\n got %s\nwant %s", asJSON.stdout, report.Admits(raw))
			}
		})
	}
}
