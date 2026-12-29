package aws

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/smithy-go"
)

// Where each system keeps people's folders, and Windows's as an error quotes it.
const (
	onLinux   = "/home/"
	onMac     = "/Users/"
	onWindows = `C:\Users`
	quoted    = `C:\\Users`
)

// alice is a caller of whom everything is known, and stranger one of whom
// nothing is but the account.
var (
	alice = Caller{
		Account: account, UserID: "AROAEXAMPLEID:alice.smith@example.com",
		ARN:  "arn:aws:sts::" + account + ":assumed-role/Admin/alice.smith@example.com",
		Home: onMac + "alice.smith", Machine: "Alices-Air.example.net", Names: []string{`EXAMPLE\asmith`, "alice-prod"},
	}
	stranger = Caller{Account: account}
)

// saidOf is what a run by the caller says of a call that came back with this
// error: the line's code and message, the layer's reason, and the limits.
func saidOf(t *testing.T, by Caller, with error) (code, message, reason string) {
	t.Helper()
	s := deployRole()
	s.inlineNames = func(int, string) (*iam.ListRolePoliciesOutput, error) { return nil, with }
	got := policiesRead(NewPolicyReader(s, nil, nil, nil, nil, nil, by, nil), []Role{deploy}, nil).Roles[0]
	if len(got.Refused) != 1 || len(got.Limits) != 0 {
		t.Fatalf("refused %+v, limits %+q", got.Refused, got.Limits)
	}
	return got.Refused[0].Code, got.Refused[0].Message, got.Identity.Reason()
}

func refusedWith(message string) error {
	return &smithy.GenericAPIError{Code: "AccessDenied", Message: message}
}

// What a message says of the person who runs the collector, and what is left
// of it: the call refused, the account, the role and the resource stay.
func TestARefusalIsWrittenWithoutThePersonHoweverTheyAreSpelled(t *testing.T) {
	const (
		perform  = " is not authorized to perform: kms:GetKeyPolicy on resource: " + keyARNRead + " because no resource-based policy allows the kms:GetKeyPolicy action"
		admin    = "arn:aws:sts::" + account + ":assumed-role/Admin/"
		noFile   = ": no such file or directory"
		cache    = ".aws/sso/cache/a0f1.json"
		winCache = `.aws\sso\cache\a0f1.json`
	)
	for _, c := range []struct{ name, said, want string }{
		{"the session in its ARN", "User: " + admin + "alice.smith@example.com" + perform, "User: " + admin + removed + perform},
		{"another person's ARN", "User: arn:aws:iam::" + account + ":user/ops/bob" + perform, "User: arn:aws:iam::" + account + ":user/" + removed + perform},
		{"the caller's id", "User: AROAEXAMPLEID:alice.smith@example.com" + perform, "User: AROAEXAMPLEID:" + removed + perform},
		{"another session's id", "User: AROAOTHERID123:bob" + perform, "User: AROAOTHERID123:" + removed + perform},
		{"an ARN with a region", "User: arn:aws:iam:us-east-1:" + account + ":user/alice.smith" + perform, "User: arn:aws:iam:us-east-1:" + account + ":user/" + removed + perform},
		{"the name alone", "User: alice.smith" + perform, "User: " + removed + perform},
		{"another's name alone", "User: bob" + perform, "User: " + removed + perform},
		{"another's name of two words", "User: Bob Jones" + perform, "User: " + removed + perform},
		{"in capitals", "ALICE.SMITH may not", removed + " may not"},
		{"at the end of a sentence", "not for alice.smith.", "not for " + removed + "."},
		{"beside a letter", "alice.smiths", removed + "s"},
		{"the name they sign in with", `EXAMPLE\asmith or asmith may not`, removed + " or " + removed + " may not"},
		{"an address of another", "ask bob.jones@example.com for it", "ask " + removed + " for it"},

		{"an ARN encoded", "arn%3Aaws%3Asts%3A%3A" + account + "%3Aassumed-role%2FAdmin%2Falice.smith%40example.com%20may%20not", "arn%3Aaws%3Asts%3A%3A" + account + "%3Aassumed-role%2FAdmin%2F" + removed + "%20may%20not"},
		{"another's ARN encoded", "arn%3aaws%3aiam%3a%3a" + account + "%3auser%2fbob%20may%20not", "arn%3aaws%3aiam%3a%3a" + account + "%3auser%2f" + removed + "%20may%20not"},
		{"an ARN encoded twice", "arn%253Aaws%253Aiam%253A%253A" + account + "%253Auser%252Fbob may not", "arn%253Aaws%253Aiam%253A%253A" + account + "%253Auser%252F" + removed + " may not"},
		{"an id encoded", "AROAEXAMPLEID%3Aalice.smith%40example.com may not", "AROAEXAMPLEID%3A" + removed + " may not"},
		{"JSON's escapes", `{"user":"alice.smith\u0040example.com","action":"kms:ListGrants"}`, `{"user":"` + removed + `","action":"kms:ListGrants"}`},
		{"a byte's escape", `alice\x2esmith may not`, removed + " may not"},

		{"the home", "open " + onMac + "alice.smith/" + cache + noFile, "open ~/" + cache + noFile},
		{"the home, as a URL", "file://" + onMac + "alice%2Esmith/" + cache + noFile, "file://~/" + cache + noFile},
		{"the home, encoded", "path=%2FUsers%2Falice.smith%2F.aws", "path=~%2F.aws"},
		{"the home, in JSON", `"\/Users\/alice.smith\/.aws"`, `"\~\/.aws"`},
		{"a home on macOS", "open " + onMac + "bob/" + cache + noFile, "open " + onMac + removed + "/" + cache + noFile},
		{"a home on Linux", "open " + onLinux + "bob/" + cache + noFile, "open " + onLinux + removed + "/" + cache + noFile},
		{"a home on Windows", "open " + onWindows + `\bob\` + winCache + noFile, "open " + onWindows + `\` + removed + `\` + winCache + noFile},
		{"a home on Windows, quoted", `open "` + quoted + `\\bob\\.aws": denied`, `open "` + quoted + `\\` + removed + `\\.aws": denied`},
		{"a home on Windows, with slashes", "open c:/users/bob/" + cache + noFile, "open c:/users/" + removed + "/" + cache + noFile},
		{"a home on an old Windows", `open C:\Documents and Settings\bob\.aws` + noFile, `open C:\Documents and Settings\` + removed + `\.aws` + noFile},
		{"a home of two words", "open " + onWindows + `\Bob Jones\` + winCache + noFile, "open " + onWindows + `\` + removed + `\` + winCache + noFile},
		{"a home of two words, encoded", "open " + onMac + "Bob%20Jones/.aws" + noFile, "open " + onMac + removed + "/.aws" + noFile},
		{"a home that ends the path", "stat " + onLinux + "bob" + noFile, "stat " + onLinux + removed + noFile},
		{"a home of two words that ends the path", "stat " + onWindows + `\Bob Jones` + noFile, "stat " + onWindows + `\` + removed + noFile},
		{"a home with the call after it", onLinux + "bob may not call iam:GetRole", onLinux + removed + " iam:GetRole"},
		{"the name in another folder", "open /mnt/data/alice.smith/.aws" + noFile, "open /mnt/data/" + removed + "/.aws" + noFile},

		{"the machine", "lookup alices-air.example.net" + noFile, "lookup " + removed + noFile},
		{"the machine's short name", "Alices-Air: cannot connect", removed + ": cannot connect"},
		{"the profile", "the profile alice-prod has no region", "the profile " + removed + " has no region"},
		{"another's profile", `profile "bob" is configured to use SSO`, `profile "` + removed + `" is configured to use SSO`},
		{"a proxy's user", `Get "http://bob:x@proxy.example.com:8080": refused`, `Get "http://` + removed + `@proxy.example.com:8080": refused`},

		{"the request's id", "https response error StatusCode: 403, RequestID: 8c7e1816-99f0-11e1-a4c3-27EXAMPLE804, HostID: aB+/9=, denied", "https response error StatusCode: 403, RequestID: " + removed + ", HostID: " + removed + ", denied"},
		{"the request's id, in words", "Access Denied (Service: S3; Status Code: 403; Request ID: 4442587FB7D0A2F9; Extended Request ID: aB+/9=)", "Access Denied (Service: S3; Status Code: 403; Request ID: " + removed + "; Extended Request ID: " + removed + ")"},
		{"the request's id, in XML", "<RequestId>8c7e1816</RequestId>", "<RequestId>" + removed + "</RequestId>"},
	} {
		for how, with := range map[string]error{"refused": refusedWith(c.said), "unanswered": errors.New(c.said)} {
			code, message, reason := saidOf(t, alice, with)
			if message != c.want {
				t.Errorf("%s, %s: %+q reads\n%+q, want\n%+q", c.name, how, c.said, message, c.want)
			}
			if withoutPeople(message) != message {
				t.Errorf("%s, %s: a reader of the bundle changes %+q", c.name, how, message)
			}
			if _, again, _ := saidOf(t, alice, refusedWith(message)); again != message {
				t.Errorf("%s, %s: %+q reads %+q the second time", c.name, how, message, again)
			}
			if want := map[string]string{"refused": "AccessDenied", "unanswered": unanswered}[how]; code != want || !strings.Contains(reason, `the role "deploy"`) {
				t.Errorf("%s, %s: the code %+q and the reason %+q", c.name, how, code, reason)
			}
		}
	}
}

// Two names that share letters are taken out as one.
func TestNoPartOfANameIsLeftWhereAnotherOverlapsIt(t *testing.T) {
	by := Caller{Account: account, Machine: "smith-laptop", Names: []string{"alice.smith"}}
	if _, message, _ := saidOf(t, by, refusedWith("lookup alice.smith-laptop failed")); message != "lookup "+removed+" failed" {
		t.Errorf("it reads %+q", message)
	}
}

// Where a name of the caller's is also a word of AWS's, what was refused and
// what it was refused on are kept all the same.
func TestTheActionAndTheResourceOfARefusalStay(t *testing.T) {
	role := "arn:aws:iam::" + account + ":role/"
	for _, c := range []struct {
		by   Caller
		said string
	}{
		{stranger, "Rate exceeded"},
		{stranger, "100%25 of it, or 50%2"},
		{stranger, "operation error S3: GetBucketPolicy, https response error StatusCode: 0, RequestID: , HostID: , request send failed, dial tcp: no route to host"},
		{stranger, `Get "https://orders.s3.eu-central-1.amazonaws.com/?policy": dial tcp 192.0.2.1:443: connect: connection refused`},
		{stranger, "The role with name deploy cannot be found."},
		{stranger, "User: anonymous is not authorized to perform: s3:GetBucketPolicy"},
		{stranger, "User: " + account + " is not authorized, nor is AIDACKCEVSQ6C2EXAMPLE: \u00e9 100% of %zz"},
		{stranger, "The security token included in the request is invalid"},
		{stranger, "User: " + role + "HR is not authorized to perform: iam:GetPolicy on resource: policy " + logsARN},
		{Caller{Account: account, UserID: "AROAEXAMPLEID:deploy"}, "not authorized to perform: iam:GetRole on resource: " + role + "home/deploy because of " + logsARN},
		{Caller{Account: account, UserID: "AROAEXAMPLEID:GetRole"}, "not authorized to perform: iam:GetRole or iam:GetRolePolicy"},
		{Caller{Account: account, UserID: "AROAEXAMPLEID:orders"}, `"` + strings.Replace(secretRead, ":secret:", ":secret:"+onLinux+"bob/", 1) + `"`},
		{Caller{Account: account, UserID: "AROAEXAMPLEID:is"}, "this list exists"},
		{Caller{Account: account, UserID: "AIDACKCEVSQ6C2EXAMPLE", ARN: "arn:aws:iam::" + account + ":root", Home: "/", Machine: "localhost", Names: []string{"root", "default", "", "x"}},
			"the default version, on the root / of localhost, x"},
	} {
		if _, message, _ := saidOf(t, c.by, refusedWith(c.said)); message != c.said {
			t.Errorf("%+q reads\n%+q", c.said, message)
		}
	}
}

// An error's code comes from the wire too.
func TestACodeThatIsNotAWordNamesNobody(t *testing.T) {
	for said, want := range map[string]string{
		"Access.Denied_1": "Access.Denied_1",
		"Denied to arn:aws:iam::" + account + ":user/bob and alice.smith": "Denied to arn:aws:iam::" + account + ":user/" + removed + " and " + removed,
	} {
		code, _, reason := saidOf(t, alice, &smithy.GenericAPIError{Code: said, Message: "m"})
		if code != want || !strings.HasSuffix(reason, "was refused: "+want) {
			t.Errorf("the code is %+q and the reason %+q, want %+q", code, reason, want)
		}
	}
}

// A limit quotes what was asked for, and a person can be named there.
func TestALimitNamesNobodyAndKeepsWhatWasAskedFor(t *testing.T) {
	ask := func(bucket Bucket, key, secret string) []string {
		got := everyResource().by(alice).Read(context.Background(), nil, nil, []Bucket{bucket}, []string{key}, []string{secret})
		limits := slices.Concat(got.Buckets[0].Limits, got.Keys[0].Limits, got.Secrets[0].Limits)
		if reasons := []string{got.Buckets[0].Policy.Reason(), got.Keys[0].Policy.Reason(), got.Secrets[0].Policy.Reason()}; !slices.Equal(limits, reasons) || got.Keys[0].Grants.Reason() != reasons[1] {
			t.Errorf("the limits are %+q, and the reasons %+q", limits, reasons)
		}
		return limits
	}
	got := ask(Bucket{Name: "arn:aws:iam::" + account + ":user/bob", Account: account, Region: "r"}, onMac+"alice.smith/key.pem", "C:"+onMac+"bob/secret")
	want := []string{
		`the bucket "arn:aws:iam::` + account + `:user/` + removed + ` was not asked about: that is not the name of a general purpose bucket`,
		`the KMS key "~/key.pem" was not asked about: that is not a key's ARN`,
		`the secret "C:` + onMac + removed + `/secret" was not asked about: that is not a secret's ARN`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("the limits are\n%+q, want\n%+q", got, want)
	}
	got = ask(Bucket{Name: "alice.smith-s3alias", Account: account, Region: "r"}, "alice.smith@example.com", "User: alice.smith")
	for i, kept := range []string{"alice.smith-s3alias", "alice.smith@example.com", "User: alice.smith"} {
		if !strings.Contains(got[i], `"`+kept+`"`) {
			t.Errorf("the limit is %+q and does not say %+q", got[i], kept)
		}
	}
}

// planted is a caller of whom each thing known has a mark, and no mark is a
// part of another.
var planted = Caller{
	Account: account, UserID: "AROAEXAMPLEID:mark.session+a@markdomain.example",
	ARN:  "arn:aws:sts::" + account + ":assumed-role/Admin/mark.session+a@markdomain.example",
	Home: `C:\Profiles\markhome`, Machine: "markbook.example.net", Names: []string{`CORP\marklogin`, "markprofile"},
}

// marks are never in anything said, in capitals or not.
var marks = []string{"mark.session", "markhome", "markbook", "marklogin", "markprofile", "markother"}

func markIn(text string) string {
	plain := text
	for range 3 {
		if once, err := url.PathUnescape(plain); err == nil {
			plain = once
		}
	}
	for _, said := range []string{text, plain} {
		for _, mark := range marks {
			if strings.Contains(strings.ToLower(said), mark) {
				return mark
			}
		}
	}
	return ""
}

// sayings are a name put where errors have one. The first are of a name that
// is known, and stand anywhere; the others tell by where it stands that it is
// one, and hold for a person nobody knows.
var known = []string{
	"%s", "open /srv/%s/.aws/config", "(%s)", "session=%s&", "[%s]", "'%s'", "role session %s has expired", `\\files\%s$\.aws`, "~%s/.aws",
}

var anybody = []string{
	"User: arn:aws:sts::" + account + ":assumed-role/Admin/%s is not authorized to perform: iam:GetRole",
	"arn:aws:iam::" + account + ":user/dept/%s", "arn:aws-cn:sts::" + account + ":federated-user/%s", "arn:aws:iam::" + account + ":mfa/%s",
	"AROAEXAMPLEID:%s may not", "User: %s is not authorized to perform: iam:GetRole", `{"principalId":"%s"}`, "user name: %s",
	"open " + onLinux + "%s/.aws/sso/cache/a0f1.json: no such file or directory", "open " + onMac + "%s/.aws/config: permission denied",
	"open " + onWindows + `\%s\.aws\config: Access is denied.`, `CreateFile "` + quoted + `\\%s\\.aws\\config": denied`, `C:\Documents and Settings\%s`,
	`profile "%s" is configured to use SSO`, "http://%s:x@proxy.example.com/", "RequestID: %s, HostID: a", "Request ID: %s; Proxy: null", "x-amz-id-2: %s",
}

// spellings are what a name goes through on its way into an error.
var spellings = []func(string) string{
	func(name string) string { return name }, strings.ToUpper, strings.ToTitle, url.PathEscape, url.QueryEscape,
	func(name string) string { return url.PathEscape(url.PathEscape(name)) },
	func(name string) string { return everyByte(name, "%%%02X") }, func(name string) string { return everyByte(name, "%%%02x") },
	func(name string) string { return everyByte(name, `\u%04x`) }, func(name string) string { return everyByte(name, `\x%02x`) },
	func(name string) string { return everyByte(name, "%%25%02X") },
}

func everyByte(name, form string) string {
	var out strings.Builder
	for _, b := range []byte(name) {
		fmt.Fprintf(&out, form, b)
	}
	return out.String()
}

// everythingSaid is every word of a run that is not a policy's.
func everythingSaid(got PolicyReading) string {
	var all []string
	said := func(refused []Refused, limits []string, reasons ...string) {
		for _, r := range refused {
			all = append(all, r.Call, r.Code, r.Message)
		}
		all = append(append(all, limits...), reasons...)
	}
	for _, r := range got.Roles {
		said(r.Refused, r.Limits, r.Identity.Reason(), r.Boundary.Reason())
	}
	for _, a := range got.Accounts {
		said(a.Refused, a.Limits, a.ServiceControl.Reason(), a.ResourceControl.Reason())
	}
	for _, b := range got.Buckets {
		said(b.Refused, b.Limits, b.Policy.Reason())
	}
	for _, k := range got.Keys {
		said(k.Refused, k.Limits, k.Policy.Reason(), k.Grants.Reason())
	}
	for _, s := range got.Secrets {
		said(s.Refused, s.Limits, s.Policy.Reason())
	}
	return strings.Join(append(all, fmt.Sprintf("%+v", got)), "\n")
}

// Whichever call of a run fails, in either half of it, and however its error
// names the person, nothing said of the run has the name.
func TestNoCallThatFailsNamesThePersonWhoMadeIt(t *testing.T) {
	was := momentOf(nothingDenied())
	still := running([]*moment{was}, 1)
	readRun(still)
	var errs []error
	add := func(said string) {
		errs = append(errs, refusedWith(said), errors.New(said), &smithy.GenericAPIError{Code: said, Message: "m"},
			&smithy.OperationError{ServiceID: "IAM", OperationName: "GetRole", Err: fmt.Errorf("get credentials: %w", errors.New(said))})
	}
	for i, name := range []string{"mark.session+a@markdomain.example", "mark.session+a", "marklogin", "markprofile", "markbook", "markhome"} {
		for _, form := range known {
			add(fmt.Sprintf(form, spellings[i%len(spellings)](name)))
		}
	}
	for i, form := range anybody {
		add(fmt.Sprintf(form, spellings[i%len(spellings)]("markother")))
	}
	for _, path := range []string{`C:\Profiles\markhome\.aws\sso\cache\a0f1.json`, `C:\\Profiles\\markhome\\.aws`, "c:/profiles/markhome/.aws"} {
		add(path)
		errs = append(errs, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist})
	}
	for i, with := range errs {
		// Every call has a share of the errors, and every error is of a few calls.
		for at := 1 + i%17; at <= still.calls; at += 17 {
			m := running([]*moment{was}, 1)
			m.fails = func(call int) error {
				if call == at {
					return with
				}
				return nil
			}
			reader := m.readerFor(planted, nil)
			got := reader.Read(context.Background(), runRoles, runAccounts, runBuckets, runKeys, runSecrets)
			if said := everythingSaid(got); markIn(said) != "" {
				t.Errorf("call %d (%s) failed with %+q and %+q is in\n%s", at, m.made[at-1], with, markIn(said), said)
			}
		}
	}
}

// The same names between words drawn at random, in every spelling.
func TestNoSpellingOfANameIsLeftInAMessage(t *testing.T) {
	const seed = 7
	draw := rand.New(rand.NewPCG(seed, seed))
	of := func(all []string) string { return all[draw.IntN(len(all))] }
	between := []string{" ", "", ": ", "; ", `"`, "\n", "\t", "(", ",", "/", `\`, " on resource: " + keyARNRead + " ", " arn:aws:iam::" + account + ":role/deploy ", "%20", `\n`, "é", "iam:GetRole ", "&", "<", "~"}
	for i := range 20_000 {
		name, form, by := "markother", of(anybody), planted
		if i%2 == 0 {
			name, form = of([]string{"mark.session+a@markdomain.example", "mark.session+a", "mark.session", "marklogin", "markprofile", "markbook.example.net", "markbook", "markhome"}), of(append(known, anybody...))
		}
		said := of(between) + fmt.Sprintf(form, spellings[draw.IntN(len(spellings))](name)) + of(between) + of(between)
		_, message, reason := saidOf(t, by, refusedWith(said))
		if mark := cmp.Or(markIn(message), markIn(reason)); mark != "" {
			t.Fatalf("seed %d, draw %d: %+q reads %+q, and has %+q", seed, i, said, message, mark)
		}
		if withoutPeople(message) != message {
			t.Fatalf("seed %d, draw %d: a reader of the bundle changes %+q", seed, i, message)
		}
	}
}
