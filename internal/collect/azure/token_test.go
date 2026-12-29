package azure

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// The person the planted tests sign in as, and the token that names them.
const (
	plantedUPN    = "jane.quill@contoso.com"
	plantedEmail  = "jquill@fabrikam.example"
	plantedName   = "Jane Quill"
	plantedGiven  = "Janelle"
	plantedFamily = "Quillfeather"
	plantedOID    = "0bad0bad-0000-4000-8000-00000000cafe"
)

// plantedToken is the access token the planted tests give for resource:
// every claim that names a person names the planted person.
func plantedToken(resource Resource) string {
	return jwt(map[string]any{
		"aud": string(resource), "tid": tenant, "oid": plantedOID, "upn": plantedUPN, "unique_name": plantedUPN,
		"preferred_username": plantedUPN, "email": plantedEmail, "name": plantedName,
		"given_name": plantedGiven, "family_name": plantedFamily, "verified_secondary_email": []string{plantedEmail},
	})
}

// planted is everything of the planted person, and the tokens, that must
// reach no output.
func planted() []string {
	return []string{plantedUPN, plantedEmail, plantedName, plantedGiven, plantedFamily, plantedOID, "jane", "quill", "Quill",
		plantedToken(Graph), plantedToken(ARM)}
}

// The fake az: the test binary run again with fakeAzMode set acts as az
// account get-access-token in that mode, checking it was asked what the
// collector asks, and never runs the tests.
const (
	fakeAzMode    = "CLOUDARQ_TEST_AZ_MODE"
	fakeAzTenant  = "CLOUDARQ_TEST_AZ_TENANT"
	fakeAzSleeper = "CLOUDARQ_TEST_AZ_SLEEPER" // where a sleeper is waited for: watchSleeper
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeAzMode); mode != "" {
		os.Exit(fakeAz(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeAz answers as az does in mode, after checking args: --resource-type
// ms-graph or arm, --output json, and --tenant only when fakeAzTenant is set.
func fakeAz(mode string, args []string) int {
	if len(args) < 6 || !slices.Equal(args[:3], []string{"account", "get-access-token", "--resource-type"}) ||
		(args[3] != string(Graph) && args[3] != string(ARM)) || !slices.Equal(args[4:6], []string{"--output", "json"}) {
		fmt.Fprintf(os.Stderr, "fake az: asked %q\n", args)
		return 3
	}
	if want := os.Getenv(fakeAzTenant); want != "" && !slices.Equal(args[6:], []string{"--tenant", want}) || want == "" && len(args) != 6 {
		fmt.Fprintf(os.Stderr, "fake az: asked %q\n", args)
		return 3
	}
	token := plantedToken(Resource(args[3]))
	answer := fmt.Sprintf(`{"accessToken":%q,"expiresOn":"2026-10-09 13:00:00.000000","expires_on":%d,"subscription":%q,"tenant":%q,"tokenType":"Bearer"}`,
		token, stamp.Add(time.Hour).Unix(), sub1, tenant)
	switch mode {
	case "answer":
		fmt.Println(answer)
		fmt.Fprintln(os.Stderr, "WARNING: signed in as "+plantedUPN)
		return 0
	case "refuse":
		fmt.Println(answer)
		fmt.Fprintln(os.Stderr, "ERROR: Please run 'az login' to setup account. Last signed in as "+plantedUPN)
		return 1
	case "garbage":
		fmt.Println("accessToken=" + token + " and nothing else")
		return 0
	case "expiry-as-text":
		fmt.Println(strings.Replace(answer, fmt.Sprintf(`"expires_on":%d`, stamp.Add(time.Hour).Unix()), `"expires_on":"1791550800"`, 1))
		return 0
	case "long":
		// The answer, then twice the most the collector reads of blanks,
		// which a JSON reader would pass over as nothing.
		fmt.Println(answer)
		os.Stdout.Write(bytes.Repeat([]byte(" "), 2*azStdoutLimit))
		return 0
	case "answer-leaving-a-sleeper", "hang-with-a-sleeper":
		// A grandchild that holds standard output open longer than az runs,
		// as a program az starts and does not wait for does.
		sleeper := exec.Command(os.Args[0], args...)
		sleeper.Env = append(os.Environ(), fakeAzMode+"=sleep")
		sleeper.Stdout = os.Stdout
		if err := sleeper.Start(); err != nil {
			return 3
		}
		if mode == "hang-with-a-sleeper" {
			time.Sleep(sleeperRuns)
		}
		fmt.Println(answer)
		return 0
	case "sleep":
		// It says which process it is, and ends once the test lets it go.
		test, err := net.Dial("tcp", os.Getenv(fakeAzSleeper))
		if err != nil {
			return 3
		}
		fmt.Fprintln(test, os.Getpid())
		test.SetReadDeadline(time.Now().Add(sleeperRuns))
		test.Read(make([]byte, 1))
		return 0
	case "endless":
		fmt.Println(answer)
		blanks := bytes.Repeat([]byte(" "), 64<<10)
		for {
			if _, err := os.Stdout.Write(blanks); err != nil {
				return 1
			}
		}
	}
	fmt.Fprintln(os.Stderr, "fake az: no mode "+mode)
	return 3
}

// TestTheAzureCLIsAnswerIsReadAndNeverPrinted runs a real process as az:
// its standard output is read for the token, and a token printed by
// mistake does not print it.
func TestTheAzureCLIsAnswerIsReadAndNeverPrinted(t *testing.T) {
	for _, tenantGiven := range []string{"", tenant} {
		t.Setenv(fakeAzMode, "answer")
		t.Setenv(fakeAzTenant, tenantGiven)
		source := AzureCLI{Program: os.Args[0], Tenant: tenantGiven}
		for _, resource := range []Resource{Graph, ARM} {
			token, err := source.Token(context.Background(), resource)
			if err != nil {
				t.Fatalf("--tenant %+q, %s: %v", tenantGiven, resource, err)
			}
			if token.AccessToken != plantedToken(resource) || token.Tenant != tenant || !token.ExpiresOn.Equal(stamp.Add(time.Hour)) {
				t.Errorf("%s: read %s, expiring %v", resource, token.Tenant, token.ExpiresOn)
			}
			for _, printed := range []string{fmt.Sprint(token), fmt.Sprintf("%+v", token), fmt.Sprintf("%#v", token)} {
				if strings.Contains(printed, token.AccessToken) {
					t.Errorf("a token printed by mistake prints its access token: %s", printed)
				}
			}
		}
	}
}

// TestAnAzureCLIThatFailsIsNamedInTheCollectorsWords: whatever az printed,
// the error is the collector's sentence alone, holding neither the token
// nor the person az's own words name.
func TestAnAzureCLIThatFailsIsNamedInTheCollectorsWords(t *testing.T) {
	for _, c := range []struct {
		mode, said string
	}{
		{"refuse", "az account get-access-token --resource-type ms-graph exited with status 1; sign in with az login, and give --tenant for a tenant that is not az's default"},
		{"garbage", "az account get-access-token --resource-type ms-graph printed what is not the answer it prints: it is not a JSON object with a string accessToken, a string tenant and a number expires_on; nothing it printed is kept"},
		{"expiry-as-text", "az account get-access-token --resource-type ms-graph printed what is not the answer it prints: its expires_on is not a whole number of seconds; nothing it printed is kept"},
		{"long", "az account get-access-token --resource-type ms-graph printed more than 1048576 bytes, which is not the answer it prints"},
		{"endless", "az account get-access-token --resource-type ms-graph printed more than 1048576 bytes, which is not the answer it prints"},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Setenv(fakeAzMode, c.mode)
			t.Setenv(fakeAzTenant, "")
			// An az that prints without end is stopped by the bound, not by
			// the run's: a minute here is a bound that did not hold.
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			_, err := AzureCLI{Program: os.Args[0]}.Token(ctx, Graph)
			if err == nil || err.Error() != c.said {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// sleeperRuns is the longest a grandchild the fake az starts holds its output.
const sleeperRuns = 15 * time.Second

// watchSleeper waits for the grandchild the fake az starts. The function it
// returns fails the test when none came, which would have held nothing, and
// ends the one that did: Windows deletes no program that still runs, so one
// left behind would keep go test from deleting this very binary.
func watchSleeper(t *testing.T) (end func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeAzSleeper, listener.Addr().String())
	return func() {
		t.Helper()
		defer listener.Close()
		listener.(*net.TCPListener).SetDeadline(time.Now().Add(sleeperRuns))
		sleeper, err := listener.Accept()
		if err != nil {
			t.Fatalf("az started no program that held its output: %v", err)
		}
		defer sleeper.Close()
		var pid int
		if _, err := fmt.Fscanln(sleeper, &pid); err != nil {
			t.Fatalf("the program az started did not say which process it is: %v", err)
		}
		process, err := os.FindProcess(pid)
		if err != nil {
			t.Fatalf("the program az started had ended before the test let it go: %v", err)
		}
		sleeper.Close()
		// Only Windows waits for a process that is no child of this one;
		// elsewhere this is an error at once, and nothing has to wait.
		process.Wait()
	}
}

// TestAGrandchildHoldingAzsOutputDoesNotOutliveTheBound: az starts programs
// of its own, and one that still holds standard output keeps it open after
// az has exited or been killed. An az past its bound is given up, and one
// that answered and exited is read, without waiting for that program.
func TestAGrandchildHoldingAzsOutputDoesNotOutliveTheBound(t *testing.T) {
	for _, c := range []struct {
		mode  string
		bound time.Duration
		said  string
	}{
		{"hang-with-a-sleeper", 3 * time.Second, "az account get-access-token --resource-type ms-graph did not finish: context deadline exceeded"},
		{"answer-leaving-a-sleeper", time.Minute, ""},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Setenv(fakeAzMode, c.mode)
			t.Setenv(fakeAzTenant, "")
			end := watchSleeper(t)
			ctx, cancel := context.WithTimeout(context.Background(), c.bound)
			defer cancel()
			start := time.Now()
			token, err := AzureCLI{Program: os.Args[0]}.Token(ctx, Graph)
			if took := time.Since(start); took > sleeperRuns*2/3 {
				t.Errorf("az's answer was waited for for %s, which is as long as the program it left ran", took.Round(time.Second))
			}
			end()
			switch {
			case c.said == "" && (err != nil || token.AccessToken != plantedToken(Graph)):
				t.Errorf("err = %v, and the token is az's: %v", err, token.AccessToken == plantedToken(Graph))
			case c.said != "" && (err == nil || err.Error() != c.said):
				t.Errorf("err = %v", err)
			}
		})
	}
}

// TestAzsTenantIsTheOneGiven: an az that answers for another tenant than
// the one it was asked for is refused before anything is read with its
// token. A GUID in other letter case is the same tenant.
func TestAzsTenantIsTheOneGiven(t *testing.T) {
	t.Setenv(fakeAzMode, "answer")
	t.Setenv(fakeAzTenant, otherTenant)
	_, err := AzureCLI{Program: os.Args[0], Tenant: otherTenant}.Token(context.Background(), ARM)
	if err == nil || err.Error() != "az account get-access-token --resource-type arm answered for another tenant than the one it was asked for with --tenant" {
		t.Errorf("err = %v", err)
	}
	t.Setenv(fakeAzTenant, strings.ToUpper(tenant))
	if _, err := (AzureCLI{Program: os.Args[0], Tenant: strings.ToUpper(tenant)}).Token(context.Background(), ARM); err != nil {
		t.Errorf("the tenant in upper case: %v", err)
	}
}

// TestATokenIssuedInAnotherTenantThanAzNamedIsRefused: the bundle is written
// under the tenant az named, so a token whose own tid claim is another
// tenant's would read that other tenant under this one's name. It ends the
// collection, at the start and at a renewal alike.
func TestATokenIssuedInAnotherTenantThanAzNamedIsRefused(t *testing.T) {
	token := func(n int, tid any) Token {
		claims := map[string]any{"n": n}
		if tid != nil {
			claims["tid"] = tid
		}
		return Token{AccessToken: jwt(claims), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}
	}
	for _, c := range []struct {
		why  string
		in   Resource
		turn int
		tid  any
		said string
	}{
		{"Graph's token", Graph, 1, otherTenant, "the access token for Microsoft Graph was issued in another tenant than the one the Azure CLI named"},
		{"ARM's token", ARM, 1, otherTenant, "the access token for Azure Resource Manager was issued in another tenant than the one the Azure CLI named"},
		{"a tid that is not a string", ARM, 1, 7, "the access token for Azure Resource Manager was issued in another tenant than the one the Azure CLI named"},
		{"a renewed token", Graph, 2, otherTenant, "the Azure CLI gave a new access token for Microsoft Graph that was issued in another tenant than the one it named"},
		{"the tenant in upper case", Graph, 1, strings.ToUpper(tenant), ""},
		{"a token that names no tenant", Graph, 1, nil, ""},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			source := &tokens{give: func(resource Resource, n int) (Token, error) {
				switch {
				case resource == c.in && n == c.turn:
					return token(n, c.tid), nil
				case resource == c.in && c.turn == 2:
					return Token{AccessToken: tokenFor(resource, n), Tenant: tenant, ExpiresOn: stamp.Add(time.Minute)}, nil
				}
				return Token{AccessToken: tokenFor(resource, n), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
			}}
			_, err := reader(s, source, nil).Collect(context.Background())
			switch {
			case c.said == "" && err != nil:
				t.Fatalf("err = %v", err)
			case c.said != "" && (err == nil || err.Error() != c.said):
				t.Fatalf("err = %v", err)
			case c.said != "" && c.turn == 1 && len(s.uris()) != 0:
				t.Errorf("the collector went on to ask %s", strings.Join(s.uris(), ", "))
			}
		})
	}
}

func TestAnAzureCLIThatIsNotThereIsNamed(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := AzureCLI{}.Token(context.Background(), ARM)
	if err == nil || err.Error() != "the Azure CLI, az, was not found; install it and sign in with az login" {
		t.Fatalf("err = %v", err)
	}
}

func TestTheAzureCLIsAnswerIsReadStrictly(t *testing.T) {
	const good = `{"accessToken":"eyJ0.eyJ1.c2ln","expires_on":1791550800,"tenant":"` + tenant + `","tokenType":"Bearer","expiresOn":"2026-10-09 13:00:00.000000"}`
	token, why := readAzToken([]byte(good + "\n"))
	if why != "" || token.AccessToken != "eyJ0.eyJ1.c2ln" || token.Tenant != tenant || token.ExpiresOn.Unix() != 1791550800 || token.ExpiresOn.Location() != time.UTC {
		t.Fatalf("%+v %s", token, why)
	}
	for _, c := range []struct{ answer, why string }{
		{"", "it is not a JSON object with a string accessToken, a string tenant and a number expires_on"},
		{`{"accessToken":"eyJ0","expires_on":"1791550800","tenant":"t"}`, "its expires_on is not a whole number of seconds"},
		{`{"accessToken":"eyJ0","expires_on":null,"tenant":"t"}`, "its expires_on is not a whole number of seconds"},
		{`[1]`, "it is not a JSON object with a string accessToken, a string tenant and a number expires_on"},
		{`{"accessToken":7,"expires_on":1,"tenant":"t"}`, "it is not a JSON object with a string accessToken, a string tenant and a number expires_on"},
		{good + ` {}`, "something follows its JSON object"},
		{`{"expires_on":1,"tenant":"t"}`, "it holds no accessToken"},
		{`{"accessToken":"","expires_on":1,"tenant":"t"}`, "it holds no accessToken"},
		{`{"accessToken":"eyJ0 eyJ1","expires_on":1,"tenant":"t"}`, "its accessToken holds characters an Authorization header cannot carry"},
		{`{"accessToken":"eyJ0\r\nX-Other: 1","expires_on":1,"tenant":"t"}`, "its accessToken holds characters an Authorization header cannot carry"},
		{`{"accessToken":"eyJ0","expires_on":1}`, "it holds no tenant"},
		{`{"accessToken":"eyJ0","expires_on":1,"tenant":""}`, "it holds no tenant"},
		{`{"accessToken":"eyJ0","tenant":"t"}`, "it holds no expires_on"},
		{`{"accessToken":"eyJ0","expires_on":1791550800.5,"tenant":"t"}`, "its expires_on is not a whole number of seconds"},
		{`{"accessToken":"eyJ0","expires_on":1e10,"tenant":"t"}`, "its expires_on is not a whole number of seconds"},
	} {
		if _, why := readAzToken([]byte(c.answer)); why != c.why {
			t.Errorf("%s: %+q, want %+q", c.answer, why, c.why)
		}
	}
}

func TestTheTokensPersonClaimsAreRead(t *testing.T) {
	got := tokenPeople(plantedToken(Graph))
	want := []string{plantedOID, plantedUPN, plantedUPN, plantedUPN, plantedEmail, plantedEmail, plantedName, plantedGiven, plantedFamily}
	if !slices.Equal(got, want) {
		t.Errorf("read %+q, want %+q", got, want)
	}
	for _, token := range []string{"", "opaque", "a.!!!.c", "a." + "bm90IGpzb24" + ".c", jwt(map[string]any{"upn": 7, "name": ""})} {
		if got := tokenPeople(token); len(got) != 0 {
			t.Errorf("%+q names %+q", token, got)
		}
	}
	padded := "a." + strings.Split(plantedToken(Graph), ".")[1] + "==.c"
	if got := tokenPeople(padded); len(got) == 0 {
		t.Error("a payload with base64 padding names no one")
	}
}

// Each of the eleven person claims is read, however short its value: the
// planted token holds nine of them, and a claim missing from both lists
// would name its person in Microsoft's words unseen.
func TestEveryPersonClaimIsRead(t *testing.T) {
	claims := map[string]any{"aud": "ms-graph", "tid": tenant}
	var want []string
	for i, claim := range personClaims {
		value := fmt.Sprintf("p%d", i)
		claims[claim] = value
		want = append(want, value)
	}
	if got := tokenPeople(jwt(claims)); !slices.Equal(got, want) {
		t.Errorf("read %+q, want %+q", got, want)
	}
	for _, claim := range []string{"oid", "upn", "unique_name", "preferred_username", "email", "verified_primary_email", "verified_secondary_email",
		"name", "given_name", "family_name", "nickname"} {
		if !slices.Contains(personClaims, claim) {
			t.Errorf("%s is not read", claim)
		}
	}
}

// TestNoPersonAndNoTokenReachTheBundle plants the person in every channel
// the stand controls: the token's claims, Graph's and ARM's refusals,
// written in prose and in ARM's own form, and ARM's systemData and tags.
// The bundle and the explanation name none of it, and the token appears
// in neither.
func TestNoPersonAndNoTokenReachTheBundle(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(appCredsURI(app1), reply{status: 403, body: graphError("Authorization_RequestDenied",
		plantedName+" ("+plantedEmail+") is not an owner of this application; object "+plantedOID+", known as "+plantedGiven+" "+plantedFamily+".")})
	s.on(identityCredsURI(id2, "2025-01-31-preview"), reply{status: 403, body: armError("AuthorizationFailed",
		"The client '"+plantedUPN+"' with object id '"+plantedOID+"' does not have authorization to perform action 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read' over scope '"+id2+"'.")})
	s.on(identitiesURI(sub1), ok(armPage("",
		armIdentity(id2, "runner", "c2000000-0000-4000-8000-000000000002", "d2000000-0000-4000-8000-000000000002", plantedUPN),
		armIdentity(id1, "deployer", "c1000000-0000-4000-8000-000000000001", "d1000000-0000-4000-8000-000000000001", plantedName)))...)
	s.on(identityCredsURI(id1, "2025-01-31-preview"), ok(armPage("", armCredential(id1, "github-deploy", "repo:acme/infra:environment:prod", plantedEmail)))...)
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		return Token{AccessToken: plantedToken(resource), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
	}}
	var said bytes.Buffer
	r := reader(s, source, nil)
	r.Explain = &said
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Refused{
		{Call: callApplicationCredentials, On: app1, Code: "Authorization_RequestDenied", Message: "(removed) ((removed)) is not an owner of this application; object (removed), known as (removed) (removed)."},
		{Call: callIdentityCredentials, On: id2, Code: "AuthorizationFailed", Message: "The client '(removed)' with object id '(removed)' does not have authorization to perform action 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read' over scope '" + id2 + "'."},
	}
	if !slices.Equal(bundle.Refused, want) {
		t.Errorf("refused %+v\nwant %+v", bundle.Refused, want)
	}
	text := encoded(t, bundle)
	for _, never := range planted() {
		for _, output := range []struct{ where, text string }{{"the bundle", text}, {"the explanation", said.String()}} {
			if strings.Contains(output.text, never) {
				t.Errorf("%s holds %+q", output.where, never)
			}
		}
	}
	for _, a := range s.asked {
		if !strings.HasPrefix(a.authorization, "Bearer "+plantedToken(Graph)) && !strings.HasPrefix(a.authorization, "Bearer "+plantedToken(ARM)) {
			t.Errorf("%s was asked without the token", a.uri)
		}
	}
}

// TestARefusalsCodeNamesNoOne: Microsoft's code is a word it chose, as its
// message is, so a person in it goes as a person in the message goes; the
// collector's own "Unanswered" stays whole beside a short name that could
// cut into it.
func TestARefusalsCodeNamesNoOne(t *testing.T) {
	s := newStand(t)
	withBlueprint(s)
	s.on(blueprintsURI, reply{status: 403, body: graphError(plantedUPN, "denied")})
	s.on(agentIdentitiesURI, reply{status: 403, body: graphError(plantedName, "denied")})
	s.on(appCredsURI(app1), reply{status: 403, body: graphError(plantedEmail, "denied")})
	s.on(appCredsURI(app2), reply{status: 502, body: "<html>bad gateway</html>"})
	s.on(appCredsURI(app3), ok(graphPage(""))...) // not known to be a blueprint once their list is refused
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		person := jwt(map[string]any{"aud": string(resource), "tid": tenant, "upn": plantedUPN, "email": plantedEmail, "name": plantedName, "given_name": "Un"})
		return Token{AccessToken: person, Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
	}}
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, r := range bundle.Refused {
		codes = append(codes, r.Call+" "+r.On+" "+r.Code)
	}
	want := []string{callApplicationCredentials + " " + app1 + " (removed)", callApplicationCredentials + " " + app2 + " Unanswered",
		callAgentIdentities + "  (removed)", callBlueprints + "  (removed)"}
	slices.Sort(want)
	if !slices.Equal(codes, want) {
		t.Errorf("refused\n%s\nwant\n%s", strings.Join(codes, "\n"), strings.Join(want, "\n"))
	}
	text := encoded(t, bundle)
	for _, never := range []string{plantedUPN, plantedEmail, plantedName, "jane", "Quill"} {
		if strings.Contains(text, never) {
			t.Errorf("the bundle holds %+q", never)
		}
	}
}

// A name inside another is taken out with the longer one: the whole of a
// person's name goes, not their given and family names with what stood
// between them left behind.
func TestANameInsideAnotherGoesWithTheLongerOne(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(appCredsURI(app1), reply{status: 403, body: graphError("Authorization_RequestDenied", "Rowan Ash Vale is not an owner of this application.")})
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		person := jwt(map[string]any{"aud": string(resource), "tid": tenant, "name": "Rowan Ash Vale", "given_name": "Rowan", "family_name": "Vale"})
		return Token{AccessToken: person, Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
	}}
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].Message != "(removed) is not an owner of this application." {
		t.Errorf("refused %+v", bundle.Refused)
	}
	if text := encoded(t, bundle); strings.Contains(text, "Ash") {
		t.Error("the bundle holds the middle of the person's name")
	}
}

// A name as short as a common surname is taken out of Microsoft's words
// wherever it stands, but never out of a call the bundle names or an ID it
// holds: the engine finds a door's limit by " for <its ID> ", and a limit
// line whose call and door lost "Ma" from "Microsoft.ManagedIdentity" would
// leave the door said to be read in part for no reason the bundle gives.
func TestAShortNameLeavesTheCallAndTheDoorWhole(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(identityCredsURI(id1, "2025-01-31-preview"), ok(armPage("",
		armCredential(id1, "github-deploy", "repo:acme/infra:environment:prod", "ops@contoso.com"),
		armCredential(id2, "borrowed", "repo:acme/infra:environment:prod", "ops@contoso.com")))...)
	s.on(appCredsURI(app1), reply{status: 403, body: graphError("Authorization_RequestDenied", "Rowan Ma is not an owner of this application, Ma.")})
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		person := jwt(map[string]any{"aud": string(resource), "tid": tenant, "name": "Rowan Ma", "given_name": "Rowan", "family_name": "Ma"})
		return Token{AccessToken: person, Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
	}}
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := callIdentityCredentials + " for " + id1 + " answered a credential whose id does not name it one of this identity's credentials, so it is not kept"
	if !slices.Contains(bundle.Limits, want) {
		t.Errorf("limits\n%s\nlack\n%s", strings.Join(bundle.Limits, "\n"), want)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].Message != "(removed) is not an owner of this application, (removed)." {
		t.Errorf("refused %+v", bundle.Refused)
	}
}

// A token renewed during the collection can name someone the first did
// not, as when az is signed in again as another person mid-run, and
// whoever it names is taken out as well.
func TestThePersonARenewedTokenNamesIsTakenOutToo(t *testing.T) {
	const renewedName, renewedOID = "Rowan Vale", "0bad0bad-0000-4000-8000-00000000beef"
	s := newStand(t)
	whole(s)
	s.on(appCredsURI(app1), reply{status: 403, body: graphError("Authorization_RequestDenied",
		renewedName+" is not an owner of this application; object "+renewedOID+".")})
	// The first token of each resource names the planted person, and
	// Graph's expires as it is given, so the first call renews it, and the
	// token renewed names another person.
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		if n == 1 {
			expires := stamp.Add(time.Hour)
			if resource == Graph {
				expires = stamp
			}
			return Token{AccessToken: plantedToken(resource), Tenant: tenant, ExpiresOn: expires}, nil
		}
		other := jwt(map[string]any{"aud": string(resource), "tid": tenant, "n": n, "name": renewedName, "oid": renewedOID})
		return Token{AccessToken: other, Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
	}}
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if source.times(Graph) < 2 {
		t.Fatalf("the Graph token was renewed %d times", source.times(Graph)-1)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].Message != "(removed) is not an owner of this application; object (removed)." {
		t.Errorf("refused %+v", bundle.Refused)
	}
}
