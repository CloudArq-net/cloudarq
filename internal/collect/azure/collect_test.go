package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestTheHostsAreMicrosoftsPublicOnes writes the hosts out, as no other test
// does: every other one stands in for them, so a changed host would send a
// person's access tokens somewhere else with every test passing. A Reader
// told no host calls these.
func TestTheHostsAreMicrosoftsPublicOnes(t *testing.T) {
	for _, c := range []struct{ what, got, want string }{
		{"Graph's base", GraphBase, "https://graph.microsoft.com"},
		{"ARM's base", ARMBase, "https://management.azure.com"},
		{"the host Graph's calls are named by", graphHost, "graph.microsoft.com"},
		{"the host ARM's calls are named by", armHost, "management.azure.com"},
	} {
		if c.got != c.want {
			t.Errorf("%s is %s, want %s", c.what, c.got, c.want)
		}
	}
	var mu sync.Mutex
	asked := map[string]bool{}
	r := Reader{Tokens: &tokens{}, Clock: func() time.Time { return stamp }, Client: &http.Client{Transport: failing{nil, func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		asked[r.URL.Scheme+"://"+r.URL.Host] = true
		return nil, errors.New("not sent")
	}}}}
	if _, err := r.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{"https://graph.microsoft.com": true, "https://management.azure.com": true}; !maps.Equal(asked, want) {
		t.Errorf("asked %v, want %v", asked, want)
	}
}

func TestTheCallsAreTheReadsAndNothingElse(t *testing.T) {
	s := newStand(t)
	whole(s)
	collected(t, s)
	want := []string{
		appsURI, blueprintsURI, agentIdentitiesURI, principalsURI, appCredsURI(app1), appCredsURI(app2), subsURI, identitiesURI(sub1),
		identityCredsURI(id1, "2025-01-31-preview"), identityCredsURI(id2, "2025-01-31-preview"),
		definitionsURI(sub1), scopeAssignmentsURI("/subscriptions/" + sub1), groupsURI(sub1),
	}
	slices.Sort(want)
	if got := s.uris(); !slices.Equal(got, want) {
		t.Fatalf("the collector asked\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, a := range s.asked {
		token := tokenFor(ARM, 1)
		if strings.HasPrefix(a.uri, "/v1.0/") || strings.HasPrefix(a.uri, "/beta/") {
			token = tokenFor(Graph, 1)
		}
		if a.method != http.MethodGet || a.authorization != "Bearer "+token {
			t.Errorf("%s %s was asked with %+q", a.method, a.uri, a.authorization)
		}
	}
}

func TestAWholeReadKeepsEachCredentialAsMicrosoftWroteIt(t *testing.T) {
	s := newStand(t)
	whole(s)
	bundle := collected(t, s)
	if bundle.Format != Format || bundle.Provider != Provider || bundle.Tenant != tenant || !bundle.CollectedAt.Equal(stamp) ||
		bundle.Collector != "cloudarq-collect test" || len(bundle.Refused) != 0 || !slices.Equal(bundle.Limits, []string{seenSubscriptions}) {
		t.Fatalf("the envelope is %+v", bundle)
	}
	apps := bundle.Applications
	if apps.Status != StatusRead || len(apps.Items) != 2 || apps.Items[0].ID != app1 || apps.Items[1].ID != app2 {
		t.Fatalf("applications %+v", apps)
	}
	deploy := apps.Items[0]
	if deploy.AppID != "b1000000-0000-4000-8000-000000000001" || deploy.DisplayName != "deploy" || deploy.SignInAudience != "AzureADMyOrg" {
		t.Fatalf("the application is %+v", deploy)
	}
	want := graphCredential(app1, "c1000000-0000-4000-8000-000000000001", "github-main", "repo:acme/app:ref:refs/heads/main")
	if c := deploy.Credentials; c.Status != StatusRead || c.ReadAt != ReadAtGraphBeta || len(c.Items) != 1 || string(c.Items[0]) != want {
		t.Fatalf("credentials %+v, want the item byte for byte:\n%s", c, want)
	}
	if c := apps.Items[1].Credentials; c.Status != StatusRead || c.Items == nil || len(c.Items) != 0 {
		t.Fatalf("an application without credentials reads %+v", c)
	}
	subs := bundle.Subscriptions
	if subs.Status != StatusPartial || len(subs.Items) != 1 {
		t.Fatalf("subscriptions %+v", subs)
	}
	sub := subs.Items[0]
	if sub.SubscriptionID != sub1 || sub.TenantID != tenant || sub.DisplayName != "production" || sub.State != "Enabled" || sub.Identities.Status != StatusRead {
		t.Fatalf("the subscription is %+v", sub)
	}
	identities := sub.Identities.Items
	if len(identities) != 2 || identities[0].ID != id1 || identities[1].ID != id2 {
		t.Fatalf("identities %+v", identities)
	}
	if i := identities[0]; i.Name != "deployer" || i.ClientID != "c1000000-0000-4000-8000-000000000001" || i.PrincipalID != "d1000000-0000-4000-8000-000000000001" || i.TenantID != tenant {
		t.Fatalf("the identity is %+v", i)
	}
	kept := `{"id":"` + id1 + `/federatedIdentityCredentials/github-deploy","name":"github-deploy","type":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials",` +
		`"properties":{"issuer":"https://token.actions.githubusercontent.com","subject":"repo:acme/infra:environment:prod","audiences":["api://AzureADTokenExchange"]}}`
	if c := identities[0].Credentials; c.Status != StatusRead || c.ReadAt != ReadAtARMPreview || len(c.Items) != 1 || string(c.Items[0]) != kept {
		t.Fatalf("the identity's credentials are %+v, want\n%s", c, kept)
	}
	text := encoded(t, bundle)
	for _, never := range []string{"ops@contoso.com", "systemData", "createdBy", "tags", "passwordCredentials", "keyCredentials"} {
		if strings.Contains(text, never) {
			t.Errorf("the bundle holds %+q", never)
		}
	}
	if !strings.Contains(text, `"refused": []`) {
		t.Errorf("the bundle does not write an empty list of refusals:\n%s", text)
	}
}

// ARM lists only the subscriptions the sign-in has been granted access
// to, so a list it answered, however whole its pages, is partial, and one
// line says what it cannot hold. A list ARM refused says so in its refusal
// and needs no line.
func TestTheSubscriptionsARMListsAreSaidToBeTheSignInsAlone(t *testing.T) {
	for _, c := range []struct {
		why    string
		script func(s *stand)
		status string
		line   bool
	}{
		{"a list of one", func(s *stand) {}, StatusPartial, true},
		{"an empty list", func(s *stand) { s.on(subsURI, ok(armPage(""))...) }, StatusPartial, true},
		{"a list refused", func(s *stand) {
			s.on(subsURI, reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization.")})
		}, StatusRefused, false},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			c.script(s)
			bundle := collected(t, s)
			if bundle.Subscriptions.Status != c.status || !bundle.Partial() {
				t.Errorf("subscriptions %s, partial %v", bundle.Subscriptions.Status, bundle.Partial())
			}
			if got := slices.Contains(bundle.Limits, seenSubscriptions); got != c.line {
				t.Errorf("the line on what ARM lists is there: %v; limits %+q", got, bundle.Limits)
			}
		})
	}
}

func TestEveryPageIsReadAndTheNextIsAskedAsMicrosoftWroteIt(t *testing.T) {
	s := newStand(t)
	whole(s)
	page2 := "/v1.0/applications?$select=id,appId,displayName,signInAudience&$top=999&$skiptoken=RFNwdAIAAQAAAB8"
	page3 := "/v1.0/applications?$skiptoken=page3"
	s.on(appsURI, ok(graphPage(s.base+page2, graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")))...)
	s.on(page2, ok(graphPage(s.base+page3, graphApp(app2, "b2000000-0000-4000-8000-000000000002", "billing")))...)
	s.on(page3, ok(graphPage("", graphApp(app3, "b3000000-0000-4000-8000-000000000003", "audit")))...)
	s.on(appCredsURI(app3), ok(graphPage(""))...)
	subsPage2 := "/subscriptions?api-version=2022-12-01&%24skiptoken=2"
	s.on(subsURI, ok(armPage(s.base+subsPage2))...)
	s.on(subsPage2, ok(armPage("", armSubscription(sub1, tenant, "production")))...)
	bundle := collected(t, s)
	if bundle.Applications.Status != StatusRead || len(bundle.Applications.Items) != 3 || len(bundle.Refused) != 0 || !slices.Equal(bundle.Limits, []string{seenSubscriptions}) {
		t.Fatalf("applications %+v, refused %+v, limits %+q", bundle.Applications, bundle.Refused, bundle.Limits)
	}
	if len(bundle.Subscriptions.Items) != 1 || bundle.Subscriptions.Status != StatusPartial {
		t.Fatalf("an empty first page lost the rest: %+v", bundle.Subscriptions)
	}
	for _, uri := range []string{appsURI, page2, page3, subsURI, subsPage2} {
		if n := s.count(uri); n != 1 {
			t.Errorf("%s was asked %d times", uri, n)
		}
	}
}

func TestANextPageAnywhereButTheListsOwnPlaceIsNotFollowed(t *testing.T) {
	for _, c := range []struct{ why, next, said string }{
		{"another host", "https://elsewhere.example/v1.0/applications?$skiptoken=2", "at another scheme or host, https://elsewhere.example,"},
		{"another host on the same scheme", "http://OTHER/v1.0/applications?$skiptoken=2", "at another scheme or host, http://OTHER,"},
		{"another scheme", "ftp://HOST/v1.0/applications?$skiptoken=2", "at another scheme or host, ftp://HOST,"},
		{"another path on the same host", "BASE/v1.0/users?$skiptoken=2", "at another path than the list's own"},
		{"user information", "http://jane@HOST/v1.0/applications?$skiptoken=2", "with user information before its host"},
		{"no host", "/v1.0/applications?$skiptoken=2", "without a host"},
		{"a URL that does not parse", "BASE/v1.0/applications%zz?$skiptoken=2", "with a URL that does not parse"},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			// other is a second host on the stand's own scheme, where the
			// token must never go.
			other := newStand(t)
			host, otherHost := strings.TrimPrefix(s.base, "http://"), strings.TrimPrefix(other.base, "http://")
			next := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(c.next, "BASE", s.base), "HOST", host), "OTHER", otherHost)
			c.said = strings.ReplaceAll(strings.ReplaceAll(c.said, "HOST", host), "OTHER", otherHost)
			s.on(appsURI, ok(graphPage(next, graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")))...)
			s.on(appCredsURI(app1), ok(graphPage(""))...)
			bundle := collected(t, s)
			if bundle.Applications.Status != StatusPartial || len(bundle.Applications.Items) != 1 || len(bundle.Limits) != 2 || bundle.Limits[1] != seenSubscriptions {
				t.Fatalf("applications %+v, limits %+q", bundle.Applications, bundle.Limits)
			}
			said := "GET graph.microsoft.com/v1.0/applications named its next page " + c.said
			if !strings.HasPrefix(bundle.Limits[0], said) || !strings.HasSuffix(bundle.Limits[0], "so the collector did not follow it and the list is partial") {
				t.Errorf("the limit reads %+q, not %+q…", bundle.Limits[0], said)
			}
			if strings.Contains(bundle.Limits[0], "skiptoken") || strings.Contains(bundle.Limits[0], "jane") {
				t.Errorf("the limit holds more of the URL than its host: %+q", bundle.Limits[0])
			}
			if n := len(s.uris()); n != 12 {
				t.Errorf("the collector made %d calls, not the twelve of a tenant read with one application:\n%s", n, strings.Join(s.uris(), "\n"))
			}
			if asked := other.uris(); len(asked) != 0 {
				t.Errorf("the collector took the token to another host:\n%s", strings.Join(asked, "\n"))
			}
		})
	}
}

func TestThrottledCallsWaitAsMicrosoftAsksAndNoLonger(t *testing.T) {
	throttled := func(status int, retryAfter string) reply {
		r := reply{status: status, body: graphError("TooManyRequests", "Too many requests")}
		if retryAfter != "" {
			r.header = http.Header{"Retry-After": {retryAfter}}
		}
		return r
	}
	answered := reply{status: 200, body: graphPage("")}
	for _, c := range []struct {
		why     string
		replies []reply
		waits   []time.Duration
		status  string
	}{
		{"429 with seconds", []reply{throttled(429, "7"), answered}, []time.Duration{7 * time.Second}, StatusRead},
		{"429 with a date", []reply{throttled(429, stamp.Add(42*time.Second).Format(http.TimeFormat)), answered}, []time.Duration{42 * time.Second}, StatusRead},
		{"429 with a date gone by", []reply{throttled(429, stamp.Add(-time.Minute).Format(http.TimeFormat)), answered}, []time.Duration{0}, StatusRead},
		{"429 with an hour", []reply{throttled(429, "3600"), answered}, []time.Duration{time.Minute}, StatusRead},
		{"429 with a date an hour away", []reply{throttled(429, stamp.Add(time.Hour).Format(http.TimeFormat)), answered}, []time.Duration{time.Minute}, StatusRead},
		{"429 without a value", []reply{throttled(429, ""), throttled(429, ""), throttled(429, "soon"), answered}, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}, StatusRead},
		{"503", []reply{throttled(503, "3"), answered}, []time.Duration{3 * time.Second}, StatusRead},
		{"three retries and no more", []reply{throttled(429, "1")}, []time.Duration{time.Second, time.Second, time.Second}, StatusRefused},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			s.on(appCredsURI(app2), c.replies...)
			waits := &sleeps{}
			bundle, err := reader(s, &tokens{}, waits).Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(waits.waits, c.waits) {
				t.Errorf("waited %v, want %v", waits.waits, c.waits)
			}
			if got := bundle.Applications.Items[1].Credentials.Status; got != c.status {
				t.Errorf("the credentials are %s, want %s; refused %+v", got, c.status, bundle.Refused)
			}
			if want := 1 + len(c.waits); s.count(appCredsURI(app2)) != want {
				t.Errorf("asked %d times, want %d", s.count(appCredsURI(app2)), want)
			}
			if c.status == StatusRefused {
				want := []Refused{{Call: callApplicationCredentials, On: app2, Code: "TooManyRequests", Message: "Too many requests"}}
				if !slices.Equal(bundle.Refused, want) {
					t.Errorf("refused %+v", bundle.Refused)
				}
			}
		})
	}
}

func TestA401IsAskedAgainOnceWithARenewedToken(t *testing.T) {
	s := newStand(t)
	whole(s)
	expired := reply{status: 401, body: graphError("InvalidAuthenticationToken", "Lifetime validation failed, the token is expired.")}
	s.on(appCredsURI(app1), expired, ok(graphPage(""))[0])
	source := &tokens{}
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Refused) != 0 || bundle.Applications.Items[0].Credentials.Status != StatusRead {
		t.Fatalf("refused %+v", bundle.Refused)
	}
	if source.times(Graph) != 2 || source.times(ARM) != 1 {
		t.Errorf("the source was asked %d times for Graph and %d for ARM", source.times(Graph), source.times(ARM))
	}
	var auth []string
	for _, a := range s.asked {
		if a.uri == appCredsURI(app1) {
			auth = append(auth, a.authorization)
		}
	}
	if !slices.Equal(auth, []string{"Bearer " + tokenFor(Graph, 1), "Bearer " + tokenFor(Graph, 2)}) {
		t.Errorf("the two calls were made with %+q", auth)
	}
}

func TestA401ToARenewedTokenIsTheAnswerAndRenewsNoMore(t *testing.T) {
	s := newStand(t)
	whole(s)
	refused := reply{status: 401, body: graphError("InvalidAuthenticationToken", "Access token validation failure.")}
	s.on(appCredsURI(app1), refused)
	s.on(appCredsURI(app2), refused)
	source := &tokens{}
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if source.times(Graph) != 2 {
		t.Errorf("the source was asked %d times for Graph: a sign-in Microsoft refuses costs one renewal", source.times(Graph))
	}
	for _, app := range bundle.Applications.Items {
		if app.Credentials.Status != StatusRefused {
			t.Errorf("%s: %s", app.ID, app.Credentials.Status)
		}
	}
	if len(bundle.Refused) != 2 || bundle.Refused[0].Code != "InvalidAuthenticationToken" || bundle.Refused[0].On != app1 || bundle.Refused[1].On != app2 {
		t.Errorf("refused %+v", bundle.Refused)
	}
	if n := s.count(appCredsURI(app1)) + s.count(appCredsURI(app2)); n > 4 {
		t.Errorf("the two doors were asked %d times; each is asked again once at most", n)
	}
}

func TestATokenAboutToExpireIsRenewedBeforeTheCall(t *testing.T) {
	s := newStand(t)
	whole(s)
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		expires := stamp.Add(time.Hour)
		if resource == Graph && n == 1 {
			expires = stamp.Add(119 * time.Second)
		}
		return Token{AccessToken: tokenFor(resource, n), Tenant: tenant, ExpiresOn: expires}, nil
	}}
	if _, err := reader(s, source, nil).Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if source.times(Graph) != 2 {
		t.Fatalf("Graph's token, two minutes from expiry less a second, was asked for %d times", source.times(Graph))
	}
	for _, a := range s.asked {
		if a.authorization == "Bearer "+tokenFor(Graph, 1) {
			t.Errorf("%s was asked with the token about to expire", a.uri)
		}
	}
}

// A renewal the source cannot give, or gives in another tenant, ends the
// collection with no bundle, even when it fails before the first call to
// Graph and no door could have been read before it.
func TestARenewalTheSourceCannotGiveEndsTheCollection(t *testing.T) {
	for _, c := range []struct {
		why  string
		give func(n int) (Token, error)
		said string
	}{
		{"the source fails", func(int) (Token, error) { return Token{}, errors.New("az exited with status 1") },
			"the Azure CLI could not give a new access token for Microsoft Graph: az exited with status 1"},
		{"another tenant", func(n int) (Token, error) {
			return Token{AccessToken: tokenFor(Graph, n), Tenant: otherTenant, ExpiresOn: stamp.Add(time.Hour)}, nil
		}, "the Azure CLI gave a new access token for Microsoft Graph in another tenant than the collection's"},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			source := &tokens{give: func(resource Resource, n int) (Token, error) {
				if resource == Graph && n == 1 {
					return Token{AccessToken: tokenFor(Graph, 1), Tenant: tenant, ExpiresOn: stamp.Add(time.Minute)}, nil
				}
				if resource == Graph {
					return c.give(n)
				}
				return Token{AccessToken: tokenFor(resource, n), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
			}}
			bundle, err := reader(s, source, nil).Collect(context.Background())
			if err == nil || err.Error() != c.said {
				t.Fatalf("err = %v, and a bundle of %d refusals", err, len(bundle.Refused))
			}
			if source.times(Graph) != 2 {
				t.Errorf("the source was asked %d times for Graph", source.times(Graph))
			}
			for _, uri := range s.uris() {
				if strings.HasPrefix(uri, "/v1.0/") || strings.HasPrefix(uri, "/beta/") {
					t.Errorf("Graph was asked %s without a token", uri)
				}
			}
		})
	}
}

// manyApplications scripts n applications, each with no credential, after
// the whole tenant.
func manyApplications(s *stand, n int) []string {
	whole(s)
	var apps, ids []string
	for i := range n {
		id := fmt.Sprintf("a%07d-0000-4000-8000-%012d", i, i)
		apps = append(apps, graphApp(id, fmt.Sprintf("b%07d-0000-4000-8000-%012d", i, i), fmt.Sprintf("app %d", i)))
		s.on(appCredsURI(id), ok(graphPage(""))...)
		ids = append(ids, id)
	}
	s.on(appsURI, ok(graphPage("", apps...))...)
	return ids
}

// A renewal az cannot give in the middle of a run is met while doors are
// read at once, so which doors were read before it would depend on which
// goroutine ran first: the same answers would give other bundles. The
// collection ends with no bundle instead, every time, whether the renewal
// was for a 401 or for a token about to expire.
func TestARenewalAzCannotGiveMidRunEndsWithNoBundle(t *testing.T) {
	const said = "the Azure CLI could not give a new access token for Microsoft Graph: az exited with status 1"
	failsAfterFirst := func(expires time.Time) *tokens {
		return &tokens{give: func(resource Resource, n int) (Token, error) {
			switch {
			case resource == Graph && n > 1:
				return Token{}, errors.New("az exited with status 1")
			case resource == Graph:
				return Token{AccessToken: tokenFor(Graph, 1), Tenant: tenant, ExpiresOn: expires}, nil
			}
			return Token{AccessToken: tokenFor(resource, n), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
		}}
	}
	for _, c := range []struct {
		why string
		run func(s *stand, ids []string) Reader
	}{
		{"a 401", func(s *stand, ids []string) Reader {
			s.on(appCredsURI(ids[5]), reply{status: 401, body: graphError("InvalidAuthenticationToken", "Lifetime validation failed, the token is expired.")})
			return reader(s, failsAfterFirst(stamp.Add(time.Hour)), nil)
		}},
		{"a token about to expire", func(s *stand, ids []string) Reader {
			r := reader(s, failsAfterFirst(stamp.Add(2*time.Minute+6*time.Second)), nil)
			var mu sync.Mutex
			now := stamp
			r.Clock = func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				now = now.Add(time.Second)
				return now
			}
			return r
		}},
	} {
		t.Run(c.why, func(t *testing.T) {
			for seed := range uint64(30) {
				s := newStand(t)
				ids := manyApplications(s, 24)
				s.jitter = rand.New(rand.NewPCG(seed, 3))
				bundle, err := c.run(s, ids).Collect(context.Background())
				if err == nil || err.Error() != said {
					t.Fatalf("seed %d: err = %v, and a bundle of %d refusals", seed, err, len(bundle.Refused))
				}
			}
		})
	}
}

func TestEachRefusalKeepsMicrosoftsCodeAndMessageAlone(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(appCredsURI(app1), reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")})
	s.on(identitiesURI(sub1), reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization to perform action 'Microsoft.ManagedIdentity/userAssignedIdentities/read'.")})
	bundle := collected(t, s)
	want := []Refused{
		{Call: callApplicationCredentials, On: app1, Code: "Authorization_RequestDenied", Message: "Insufficient privileges to complete the operation."},
		{Call: callIdentities, On: sub1, Code: "AuthorizationFailed", Message: "The client has no authorization to perform action 'Microsoft.ManagedIdentity/userAssignedIdentities/read'."},
	}
	if !slices.Equal(bundle.Refused, want) {
		t.Fatalf("refused %+v", bundle.Refused)
	}
	text := encoded(t, bundle)
	for _, never := range []string{"innerError", "request-id", "0b1c2d3e", "2026-10-08T07:06:05"} {
		if strings.Contains(text, never) {
			t.Errorf("the bundle holds %+q", never)
		}
	}
	if sub := bundle.Subscriptions.Items[0]; sub.Identities.Status != StatusRefused || sub.Identities.Items == nil || len(sub.Identities.Items) != 0 {
		t.Errorf("a refused identity list reads %+v", sub.Identities)
	}
}

// A 403 on one application's credentials refuses that door alone: the
// other is read, and the tenant's lists stand.
func TestA403OnOneDoorRefusesThatDoorAlone(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(appCredsURI(app1), reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")})
	bundle := collected(t, s)
	apps := bundle.Applications
	if apps.Status != StatusRead || apps.Items[0].Credentials.Status != StatusRefused || apps.Items[1].Credentials.Status != StatusRead {
		t.Fatalf("applications %+v", apps)
	}
	if c := apps.Items[0].Credentials; c.ReadAt != ReadAtGraphBeta || c.Items == nil || len(c.Items) != 0 {
		t.Errorf("the refused door reads %+v", c)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].On != app1 || !bundle.Partial() {
		t.Errorf("refused %+v", bundle.Refused)
	}
}

func TestAnAnswerThatIsNotMicrosoftsErrorJSONIsNamedByItsStatusAlone(t *testing.T) {
	const kept = "jane@contoso.com proxy-secret-0123456789"
	for _, c := range []struct {
		why    string
		answer reply
		said   string
	}{
		{"an HTML page", reply{status: 502, body: "<html>" + kept + "</html>"}, "Graph answered 502 Bad Gateway without Microsoft's error JSON"},
		{"JSON without an error code", reply{status: 500, body: `{"error":{"message":"` + kept + `"}}`}, "Graph answered 500 Internal Server Error without Microsoft's error JSON"},
		{"an empty code", reply{status: 400, body: `{"error":{"code":"","message":"` + kept + `"}}`}, "Graph answered 400 Bad Request without Microsoft's error JSON"},
		{"a status HTTP does not name", reply{status: 599, body: kept}, "Graph answered 599 without Microsoft's error JSON"},
		{"a redirect", reply{status: 302, header: http.Header{"Location": {"https://elsewhere.example/"}}, body: kept}, "Graph answered 302 Found without Microsoft's error JSON"},
		{"a page that is not one", reply{status: 200, body: `{"values":["` + kept + `"]}`},
			"Graph answered without a page of values: a JSON object holding one list named value and, when a page follows, its URL as a string"},
		{"two lists named value", reply{status: 200, body: `{"value":[{"id":"` + kept + `"}],"value":[]}`},
			"Graph answered without a page of values: a JSON object holding one list named value and, when a page follows, its URL as a string"},
		{"two lists named value, the second escaped", reply{status: 200, body: `{"value":[],"@odata.context":{"value":[]},"v\u0061lue":[]}`},
			"Graph answered without a page of values: a JSON object holding one list named value and, when a page follows, its URL as a string"},
		{"two next links", reply{status: 200, body: `{"value":[],"@odata.nextLink":"` + kept + `","@odata.nextLink":null}`},
			"Graph answered without a page of values: a JSON object holding one list named value and, when a page follows, its URL as a string"},
		{"a next link that is not a string", reply{status: 200, body: `{"value":[],"@odata.nextLink":7}`},
			"Graph answered without a page of values: a JSON object holding one list named value and, when a page follows, its URL as a string"},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			s.on(appCredsURI(app1), c.answer)
			bundle := collected(t, s)
			want := []Refused{{Call: callApplicationCredentials, On: app1, Code: unanswered, Message: c.said}}
			if !slices.Equal(bundle.Refused, want) {
				t.Fatalf("refused %+v", bundle.Refused)
			}
			if text := encoded(t, bundle); strings.Contains(text, "proxy-secret") || strings.Contains(text, "jane") {
				t.Errorf("the bundle keeps the body:\n%s", text)
			}
			if s.count(appCredsURI(app1)) != 1 {
				t.Errorf("asked %d times", s.count(appCredsURI(app1)))
			}
		})
	}
}

func TestAPreviewARMDoesNotServeIsReadAgainAtTheStableVersion(t *testing.T) {
	for _, code := range []string{"NoRegisteredProviderFound", "InvalidApiVersionParameter"} {
		t.Run(code, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			unserved := reply{status: 400, body: armError(code, "No registered resource provider found for location 'eastus' and API version '2025-01-31-preview' for type 'userAssignedIdentities/federatedIdentityCredentials'.")}
			s.on(identityCredsURI(id1, "2025-01-31-preview"), unserved)
			s.on(identityCredsURI(id2, "2025-01-31-preview"), unserved)
			flexible := `{"id":"` + id1 + `/federatedIdentityCredentials/github-org","name":"github-org","type":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials","properties":{"issuer":"https://token.actions.githubusercontent.com","audiences":["api://AzureADTokenExchange"]}}`
			s.on(identityCredsURI(id1, "2024-11-30"), ok(armPage("", flexible))...)
			s.on(identityCredsURI(id2, "2024-11-30"), ok(armPage(""))...)
			bundle := collected(t, s)
			for _, identity := range bundle.Subscriptions.Items[0].Identities.Items {
				if c := identity.Credentials; c.Status != StatusRead || c.ReadAt != ReadAtARMStable {
					t.Errorf("%s: %+v", identity.Name, c)
				}
			}
			if got := string(bundle.Subscriptions.Items[0].Identities.Items[0].Credentials.Items[0]); got != flexible {
				t.Errorf("the stable read kept %s", got)
			}
			want := []string{"ARM did not serve api-version 2025-01-31-preview for user-assigned identities' federated credentials (" + code +
				"), so the credentials of 2 identities were read at 2024-11-30, which does not show a flexible credential's claimsMatchingExpression", seenSubscriptions}
			if !slices.Equal(bundle.Limits, want) || len(bundle.Refused) != 0 || !bundle.Partial() {
				t.Errorf("limits %+q, refused %+v", bundle.Limits, bundle.Refused)
			}
		})
	}
}

func TestARefusedPreviewIsARefusalAndNeverAReasonToAskAgain(t *testing.T) {
	for _, c := range []struct {
		why    string
		answer reply
	}{
		{"403", reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization to perform action 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read'.")}},
		{"404", reply{status: 404, body: armError("ResourceNotFound", "The Resource 'Microsoft.ManagedIdentity/userAssignedIdentities/deployer' under resource group 'ci' was not found.")}},
		{"400 of another code", reply{status: 400, body: armError("InvalidParameter", "The parameter is not valid.")}},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			s.on(identityCredsURI(id1, "2025-01-31-preview"), c.answer)
			bundle := collected(t, s)
			if got := bundle.Subscriptions.Items[0].Identities.Items[0].Credentials; got.Status != StatusRefused || got.ReadAt != ReadAtARMPreview {
				t.Errorf("credentials %+v", got)
			}
			if s.count(identityCredsURI(id1, "2024-11-30")) != 0 || !slices.Equal(bundle.Limits, []string{seenSubscriptions}) || len(bundle.Refused) != 1 || bundle.Refused[0].On != id1 {
				t.Errorf("stable asked %d times, limits %+q, refused %+v", s.count(identityCredsURI(id1, "2024-11-30")), bundle.Limits, bundle.Refused)
			}
		})
	}
}

// TestEveryListStatusIsReached: each list the bundle holds is read whole,
// refused before any page, or partial after one, and says which.
func TestEveryListStatusIsReached(t *testing.T) {
	refusedGraph := reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")}
	refusedARM := reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization.")}
	for _, c := range []struct {
		why    string
		script func(s *stand)
		status func(b Bundle) string
		want   string
	}{
		{"applications refused", func(s *stand) { s.on(appsURI, refusedGraph) }, func(b Bundle) string { return b.Applications.Status }, StatusRefused},
		{"applications partial", func(s *stand) {
			s.on(appsURI, ok(graphPage(s.base+"/v1.0/applications?$skiptoken=2", graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")))...)
			s.on("/v1.0/applications?$skiptoken=2", refusedGraph)
		}, func(b Bundle) string { return b.Applications.Status }, StatusPartial},
		{"credentials partial", func(s *stand) {
			s.on(appCredsURI(app1), ok(graphPage(s.base+appCredsURI(app1)+"?$skiptoken=2", graphCredential(app1, "c1", "one", "repo:acme/app:ref:refs/heads/main")))...)
			s.on(appCredsURI(app1)+"?$skiptoken=2", refusedGraph)
		}, func(b Bundle) string { return b.Applications.Items[0].Credentials.Status }, StatusPartial},
		{"subscriptions refused", func(s *stand) { s.on(subsURI, refusedARM) }, func(b Bundle) string { return b.Subscriptions.Status }, StatusRefused},
		{"subscriptions partial", func(s *stand) {
			s.on(subsURI, ok(armPage(s.base+"/subscriptions?api-version=2022-12-01&%24skiptoken=2", armSubscription(sub1, tenant, "production")))...)
			s.on("/subscriptions?api-version=2022-12-01&%24skiptoken=2", refusedARM)
		}, func(b Bundle) string { return b.Subscriptions.Status }, StatusPartial},
		{"identities partial", func(s *stand) {
			s.on(identitiesURI(sub1), ok(armPage(s.base+identitiesURI(sub1)+"&%24skiptoken=2", armIdentity(id1, "deployer", "c1", "d1", "ops@contoso.com")))...)
			s.on(identitiesURI(sub1)+"&%24skiptoken=2", refusedARM)
		}, func(b Bundle) string { return b.Subscriptions.Items[0].Identities.Status }, StatusPartial},
		{"identity credentials refused", func(s *stand) { s.on(identityCredsURI(id1, "2025-01-31-preview"), refusedARM) },
			func(b Bundle) string { return b.Subscriptions.Items[0].Identities.Items[0].Credentials.Status }, StatusRefused},
		{"identity credentials partial", func(s *stand) {
			first := identityCredsURI(id1, "2025-01-31-preview")
			s.on(first, ok(armPage(s.base+first+"&%24skiptoken=2", armCredential(id1, "one", "repo:acme/infra:ref:refs/heads/main", "ops@contoso.com")))...)
			s.on(first+"&%24skiptoken=2", refusedARM)
		}, func(b Bundle) string { return b.Subscriptions.Items[0].Identities.Items[0].Credentials.Status }, StatusPartial},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			c.script(s)
			bundle := collected(t, s)
			if got := c.status(bundle); got != c.want {
				t.Errorf("status %s, want %s", got, c.want)
			}
			if len(bundle.Refused) != 1 || !bundle.Partial() {
				t.Errorf("refused %+v", bundle.Refused)
			}
		})
	}
}

func TestAListThatNeverEndsStopsAtItsCapAndSaysSo(t *testing.T) {
	// The stand answers every page with the same item, so the
	// applications, listed whole, would hold one application a thousand
	// times, and the collector says so as well.
	for _, c := range []struct {
		why, uri, call string
		pages          int
		next           func(base, uri string) string
		also           []string
		status         func(b Bundle) string
	}{
		{"an application's credentials", appCredsURI(app2), callApplicationCredentials + " for " + app2, 20,
			func(base, uri string) string {
				return graphPage(base+uri, graphCredential(app2, "c2", "again", "repo:acme/app:ref:refs/heads/main"))
			}, []string{seenSubscriptions},
			func(b Bundle) string { return b.Applications.Items[1].Credentials.Status }},
		{"the applications", appsURI, callApplications, 1000,
			func(base, uri string) string {
				return graphPage(base+uri, graphApp(app2, "b2000000-0000-4000-8000-000000000002", "billing"))
			},
			[]string{callApplications + " answered the application " + app2 + " more than once, so one of its answers is kept and the others are not", seenSubscriptions},
			func(b Bundle) string { return b.Applications.Status }},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			s.on(c.uri, ok(c.next(s.base, c.uri))...)
			bundle := collected(t, s)
			if n := s.count(c.uri); n != c.pages {
				t.Errorf("asked %d pages, want %d", n, c.pages)
			}
			capped := slices.IndexFunc(bundle.Limits, func(l string) bool {
				return strings.HasPrefix(l, fmt.Sprintf("%s was still paging after %d pages; ", c.call, c.pages))
			})
			if capped < 0 || len(bundle.Limits) != 1+len(c.also) || !slices.Equal(slices.Delete(slices.Clone(bundle.Limits), capped, capped+1), c.also) {
				t.Errorf("limits %+q", bundle.Limits)
			}
			if !bundle.Partial() {
				t.Error("a capped read is not partial")
			}
			if got := c.status(bundle); got != StatusPartial {
				t.Errorf("the capped list reads %s, not %s", got, StatusPartial)
			}
		})
	}
}

// A door the engine would refuse the whole bundle for is left out, with
// a line saying what Microsoft answered and why it is not kept, and the
// list it was answered in is partial, so that the shortened list is never
// read as a whole one: an application whose ID or appId is not a GUID, a
// subscription whose ID is not one, an identity whose ID is not a
// user-assigned identity's in the subscription it was listed in, and any
// of them answered twice. No door left out is asked about.
func TestADoorTheEngineWouldRefuseIsNotKeptAndItsListIsPartial(t *testing.T) {
	s := newStand(t)
	whole(s)
	visitor := identityID(sub2, "ci", "visitor")
	s.on(appsURI, ok(graphPage("",
		graphApp(app2, "b2000000-0000-4000-8000-000000000002", "billing"), graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy"),
		graphApp("a1000000/../../users/x", "b9000000-0000-4000-8000-000000000009", "odd"), graphApp(app3, "not-an-app-id", "no app id"),
		graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy again")))...)
	s.on(subsURI, ok(armPage("",
		armSubscription(sub1, tenant, "production"), armSubscription("production", tenant, "named"), armSubscription(sub1, tenant, "production again")))...)
	s.on(identitiesURI(sub1), ok(armPage("",
		armIdentity(id2, "runner", "c2000000-0000-4000-8000-000000000002", "d2000000-0000-4000-8000-000000000002", "ops@contoso.com"),
		armIdentity(id1, "deployer", "c1000000-0000-4000-8000-000000000001", "d1000000-0000-4000-8000-000000000001", "ops@contoso.com"),
		armIdentity(visitor, "visitor", "c9000000-0000-4000-8000-000000000009", "d9000000-0000-4000-8000-000000000009", "ops@contoso.com"),
		armIdentity(id1, "deployer again", "c1000000-0000-4000-8000-000000000001", "d1000000-0000-4000-8000-000000000001", "ops@contoso.com")))...)
	bundle := collected(t, s)
	want := []string{
		callApplications + " answered 2 applications whose id or appId is not a GUID, and the engine reads an application only by GUIDs, so they are not kept",
		callApplications + " answered the application " + app1 + " more than once, so one of its answers is kept and the others are not",
		callSubscriptions + " answered 1 subscription whose subscriptionId is not a GUID, and the engine reads a subscription only by a GUID, so it is not kept",
		callSubscriptions + " answered the subscription " + sub1 + " more than once, so one of its answers is kept and the others are not",
		callIdentities + " for " + sub1 + " answered 1 identity whose id is not the resource ID of a user-assigned identity in that subscription, and the engine reads an identity only by one, so it is not kept",
		callIdentities + " for " + sub1 + " answered the identity " + id1 + " more than once, so one of its answers is kept and the others are not",
		seenSubscriptions,
	}
	slices.Sort(want)
	if !slices.Equal(bundle.Limits, want) || len(bundle.Refused) != 0 {
		t.Fatalf("limits\n%s\nrefused %+v", strings.Join(bundle.Limits, "\n"), bundle.Refused)
	}
	var apps, subs, identities []string
	for _, a := range bundle.Applications.Items {
		apps = append(apps, a.ID+" "+a.DisplayName)
	}
	for _, sub := range bundle.Subscriptions.Items {
		subs = append(subs, sub.SubscriptionID+" "+sub.DisplayName)
		for _, i := range sub.Identities.Items {
			identities = append(identities, i.Name)
		}
	}
	switch {
	case !slices.Equal(apps, []string{app1 + " deploy", app2 + " billing"}):
		t.Errorf("applications %q", apps)
	case !slices.Equal(subs, []string{sub1 + " production"}):
		t.Errorf("subscriptions %q", subs)
	case !slices.Equal(identities, []string{"deployer", "runner"}):
		t.Errorf("identities %q", identities)
	}
	if bundle.Applications.Status != StatusPartial || bundle.Subscriptions.Status != StatusPartial || bundle.Subscriptions.Items[0].Identities.Status != StatusPartial {
		t.Errorf("statuses %s, %s and %s", bundle.Applications.Status, bundle.Subscriptions.Status, bundle.Subscriptions.Items[0].Identities.Status)
	}
	if got := s.uris(); len(got) != 13 {
		t.Errorf("asked %d calls, and the doors kept need 13:\n%s", len(got), strings.Join(got, "\n"))
	}
}

// Each rule that leaves a door out marks the list it was answered in
// partial on its own, not only beside another rule: a list missing one
// door it does not say is short reads as a whole one.
func TestEachDoorLeftOutMarksItsListPartialAlone(t *testing.T) {
	deploy := graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")
	billing := graphApp(app2, "b2000000-0000-4000-8000-000000000002", "billing")
	deployer := armIdentity(id1, "deployer", "c1000000-0000-4000-8000-000000000001", "d1000000-0000-4000-8000-000000000001", "ops@contoso.com")
	runner := armIdentity(id2, "runner", "c2000000-0000-4000-8000-000000000002", "d2000000-0000-4000-8000-000000000002", "ops@contoso.com")
	applications := func(b Bundle) string { return b.Applications.Status }
	subscriptions := func(b Bundle) string { return b.Subscriptions.Status }
	identities := func(b Bundle) string { return b.Subscriptions.Items[0].Identities.Status }
	for _, c := range []struct {
		why    string
		uri    string
		page   string
		status func(b Bundle) string
	}{
		{"an application whose id is not a GUID", appsURI,
			graphPage("", billing, deploy, graphApp("a1000000/../../users/x", "b9000000-0000-4000-8000-000000000009", "odd")), applications},
		{"an application whose appId is not a GUID", appsURI,
			graphPage("", billing, deploy, graphApp(app3, "not-an-app-id", "no app id")), applications},
		{"an application answered twice", appsURI, graphPage("", billing, deploy, graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy again")), applications},
		{"a subscription whose id is not a GUID", subsURI, armPage("", armSubscription(sub1, tenant, "production"), armSubscription("production", tenant, "named")), subscriptions},
		{"a subscription answered twice", subsURI, armPage("", armSubscription(sub1, tenant, "production"), armSubscription(sub1, tenant, "production again")), subscriptions},
		{"an identity of another subscription", identitiesURI(sub1),
			armPage("", runner, deployer, armIdentity(identityID(sub2, "ci", "visitor"), "visitor", "c9000000-0000-4000-8000-000000000009", "d9000000-0000-4000-8000-000000000009", "ops@contoso.com")), identities},
		{"an identity answered twice", identitiesURI(sub1), armPage("", runner, deployer, deployer), identities},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			s.on(c.uri, ok(c.page)...)
			bundle := collected(t, s)
			if len(bundle.Limits) != 2 || !slices.Contains(bundle.Limits, seenSubscriptions) || len(bundle.Refused) != 0 {
				t.Fatalf("limits %+q, refused %+v", bundle.Limits, bundle.Refused)
			}
			if got := c.status(bundle); got != StatusPartial {
				t.Errorf("the list a door was left out of reads %s, not %s", got, StatusPartial)
			}
		})
	}
}

// A credential the engine would refuse the whole bundle for is left out,
// with a line naming its door, and the door's credentials are partial: one
// Graph lists that is not a JSON object, and one ARM lists whose id members
// do not all name it one of the identity's own credentials.
func TestACredentialTheEngineWouldRefuseIsNotKept(t *testing.T) {
	s := newStand(t)
	whole(s)
	github := graphCredential(app1, "c1000000-0000-4000-8000-000000000001", "github-main", "repo:acme/app:ref:refs/heads/main")
	deploy := armCredential(id1, "github-deploy", "repo:acme/infra:environment:prod", "ops@contoso.com")
	twice := strings.Replace(armCredential(id1, "twice", "repo:acme/infra:environment:prod", "ops@contoso.com"),
		`"name":"twice"`, `"ID":"`+id1+`/federatedIdentityCredentials/../x","name":"twice"`, 1)
	s.on(appCredsURI(app1), ok(graphPage("", `"github-main"`, `null`, github))...)
	s.on(identityCredsURI(id1, "2025-01-31-preview"), ok(armPage("",
		armCredential(id2, "borrowed", "repo:acme/infra:environment:prod", "ops@contoso.com"),
		`{"name":"unnamed","properties":{"issuer":"https://token.actions.githubusercontent.com"}}`,
		twice, deploy))...)
	bundle := collected(t, s)
	notObject := callApplicationCredentials + " for " + app1 + " answered a credential that is not a JSON object, so it is not kept"
	notIts := callIdentityCredentials + " for " + id1 + " answered a credential whose id does not name it one of this identity's credentials, so it is not kept"
	want := []string{notObject, notObject, notIts, notIts, notIts, seenSubscriptions}
	slices.Sort(want)
	if !slices.Equal(bundle.Limits, want) {
		t.Fatalf("limits\n%s", strings.Join(bundle.Limits, "\n"))
	}
	app := bundle.Applications.Items[0].Credentials
	identity := bundle.Subscriptions.Items[0].Identities.Items[0].Credentials
	if app.Status != StatusPartial || len(app.Items) != 1 || !strings.Contains(string(app.Items[0]), `"github-main"`) {
		t.Errorf("the application's credentials %s: %s", app.Status, app.Items)
	}
	if identity.Status != StatusPartial || len(identity.Items) != 1 || !strings.Contains(string(identity.Items[0]), `"github-deploy"`) {
		t.Errorf("the identity's credentials %s: %s", identity.Status, identity.Items)
	}
}

// credentialOf is the engine's rule for an identity's credential, read in
// any ASCII case: every id member a string naming one of the identity's
// credentials by a name that is not empty, "." or ".." and holds no "/",
// and at least one id member.
func TestCredentialOfIsTheEnginesRule(t *testing.T) {
	under := id1 + "/federatedIdentityCredentials/"
	for _, c := range []struct {
		item string
		its  bool
	}{
		{`{"id":"` + under + `a"}`, true},
		{`{"ID":"` + strings.ToUpper(under) + `a","name":"a"}`, true},
		{`{"id":"` + under + `a","Id":"` + under + `b"}`, true},
		{`{"id":"` + under + `a b(1)"}`, true},
		{`{"name":"a"}`, false},
		{`{}`, false},
		{`{"id":"` + under + `"}`, false},
		{`{"id":"` + under + `."}`, false},
		{`{"id":"` + under + `.."}`, false},
		{`{"id":"` + under + `a/b"}`, false},
		{`{"id":"` + id1 + `"}`, false},
		{`{"id":"` + identityID(sub1, "ci", "runner") + `/federatedIdentityCredentials/a"}`, false},
		{`{"id":"` + under + `a","id":"` + under + `../b"}`, false},
		{`{"id":["` + under + `a"]}`, false},
		{`{"id":null}`, false},
		{`{"\u0069d":"` + under + `a"}`, true},
		{`{"\u0069d":"x"}`, false},
		{`{"ıd":"x","id":"` + under + `a"}`, true},
		{`[]`, false},
	} {
		if got := credentialOf(id1, json.RawMessage(c.item)); got != c.its {
			t.Errorf("%s: %v, want %v", c.item, got, c.its)
		}
	}
}

// IsGUID takes 8-4-4-4-12 hexadecimal digits in either case and nothing
// else: a letter past f, a brace, a missing or moved hyphen, or a digit
// beyond ASCII is not one.
func TestIsGUIDTakesMicrosoftsFormAlone(t *testing.T) {
	for _, c := range []struct {
		s    string
		guid bool
	}{
		{tenant, true},
		{"EEEEEEEE-0000-4000-8000-00000000ABCD", true},
		{"0123abcd-4567-89ef-ABCD-0123456789Ef", true},
		{"", false},
		{"geeeeeee-0000-4000-8000-000000000000", false},
		{"eeeeeeee-0000-4000-8000-00000000000z", false},
		{"eeeeeeee-0000-4000-8000-00000000000G", false},
		{"{eeeeeeee-0000-4000-8000-000000000000}", false},
		{"eeeeeeee00000-4000-8000-000000000000", false},
		{"eeeeeee-00000-4000-8000-000000000000", false},
		{"eeeeeeee-0000-4000-8000-0000000000000", false},
		{"eeeeeeee-0000-4000-8000-00000000000", false},
		{"eeeeeeee-0000-4000-8000-00000000000٠", false},
		{"contoso.onmicrosoft.com", false},
	} {
		if got := IsGUID(c.s); got != c.guid {
			t.Errorf("IsGUID(%+q) = %v, want %v", c.s, got, c.guid)
		}
	}
}

// once keeps the first of the items one ID names in any ASCII case and no
// other, and names it once however many others shared it.
func TestOnceKeepsTheFirstOfEachIDInAnyCase(t *testing.T) {
	kept, repeated := once([]string{"x1", "X1", "y2", "x1", "Y2", "z3", "\u00c41", "\u00e41"}, func(s string) string { return s })
	if !slices.Equal(kept, []string{"x1", "y2", "z3", "\u00c41", "\u00e41"}) || !slices.Equal(repeated, []string{"x1", "y2"}) {
		t.Fatalf("kept %q, repeated %q", kept, repeated)
	}
	if kept, repeated := once([]string{}, func(s string) string { return s }); kept == nil || len(kept) != 0 || repeated != nil {
		t.Fatalf("kept %#v, repeated %#v", kept, repeated)
	}
}

func TestIdentityPathTakesOnlyAUserAssignedIdentityInItsSubscription(t *testing.T) {
	for _, c := range []struct {
		id   string
		path string
	}{
		{identityID(sub1, "ci", "deployer"), identityID(sub1, "ci", "deployer")},
		{"/SUBSCRIPTIONS/" + strings.ToUpper(sub1) + "/resourceGroups/r g(1)/providers/microsoft.managedidentity/USERASSIGNEDIDENTITIES/a",
			"/SUBSCRIPTIONS/" + strings.ToUpper(sub1) + "/resourceGroups/r%20g%281%29/providers/microsoft.managedidentity/USERASSIGNEDIDENTITIES/a"},
		{identityID(sub2, "ci", "deployer"), ""},
		{identityID(sub1, "ci", "deployer") + "/federatedIdentityCredentials/x", ""},
		{identityID(sub1, "..", "deployer"), ""},
		{identityID(sub1, "ci", "."), ""},
		{identityID(sub1, "", "deployer"), ""},
		{strings.Replace(identityID(sub1, "ci", "deployer"), "Microsoft.ManagedIdentity", "Microsoft.Compute", 1), ""},
		{strings.Replace(identityID(sub1, "ci", "deployer"), "userAssignedIdentities", "systemAssignedIdentities", 1), ""},
		{"subscriptions/" + sub1 + "/resourcegroups/ci/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer/x", ""},
		{identityID(sub1, "ci", "a?api-version=1#"), identityID(sub1, "ci", "a%3Fapi-version=1%23")},
	} {
		path, ok := identityPath(sub1, c.id)
		if path != c.path || ok != (c.path != "") {
			t.Errorf("%s: %+q %v, want %+q", c.id, path, ok, c.path)
		}
	}
}

func TestAnARMCredentialThatIsNotAnObjectIsNotKept(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(identityCredsURI(id1, "2025-01-31-preview"), ok(armPage("", `[{"systemData":{"createdBy":"jane@contoso.com"}}]`, armCredential(id1, "one", "repo:acme/infra:ref:refs/heads/main", "ops@contoso.com")))...)
	bundle := collected(t, s)
	c := bundle.Subscriptions.Items[0].Identities.Items[0].Credentials
	if c.Status != StatusPartial || len(c.Items) != 1 ||
		!slices.Equal(bundle.Limits, []string{seenSubscriptions, callIdentityCredentials + " for " + id1 + " answered a credential that is not a JSON object, so it is not kept"}) {
		t.Fatalf("credentials %+v, limits %+q", c, bundle.Limits)
	}
	if strings.Contains(encoded(t, bundle), "jane") {
		t.Error("the bundle holds what the item held")
	}
}

func TestAnARMCredentialKeepsItsFourMembersAsWrittenAndNothingElse(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"id":"x","systemData":{"createdBy":"jane@contoso.com"},"name":"n","type":"t","properties":{ "issuer" : "i" },"etag":"e"}`,
			`{"id":"x","name":"n","type":"t","properties":{ "issuer" : "i" }}`},
		{`{"properties":{"subject":"a"},"properties":{"subject":"b"}}`, `{"properties":{"subject":"a"},"properties":{"subject":"b"}}`},
		{`{"Properties":{"subject":"a"},"ID":"x","\u0070roperties":{}}`, `{"Properties":{"subject":"a"},"ID":"x","properties":{}}`},
		{`{"propertieſ":{"subject":"a"}}`, `{}`},
		{`{}`, `{}`},
	} {
		got, ok := armResource(json.RawMessage(c.in))
		if !ok || string(got) != c.want {
			t.Errorf("%s:\n got %s %v\nwant %s", c.in, got, ok, c.want)
		}
	}
	for _, in := range []string{`[]`, `"x"`, `null`, `7`} {
		if got, ok := armResource(json.RawMessage(in)); ok {
			t.Errorf("%s was kept as %s", in, got)
		}
	}
}

func TestExplainNamesEveryCall(t *testing.T) {
	s := newStand(t)
	whole(s)
	var said bytes.Buffer
	r := reader(s, &tokens{}, nil)
	r.Explain = &said
	if _, err := r.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(said.String(), "\n"), "\n")
	slices.Sort(lines)
	want := []string{
		"cloudarq-collect: calling " + callApplicationCredentials + ": the federated identity credentials of application " + app1,
		"cloudarq-collect: calling " + callApplicationCredentials + ": the federated identity credentials of application " + app2,
		"cloudarq-collect: calling " + callApplications + ": the tenant's application registrations: their IDs, names and sign-in audiences",
		"cloudarq-collect: calling " + callBlueprints + ": the tenant's agentIdentityBlueprint objects: their object IDs and appIds",
		"cloudarq-collect: calling " + callAgentIdentities + ": the tenant's agentIdentity objects: their object IDs and the appId of the blueprint each was created from",
		"cloudarq-collect: calling " + callServicePrincipals + ": the tenant's service principals: their IDs, names, types, home tenants and verified publishers",
		"cloudarq-collect: calling " + callSubscriptions + ": the subscriptions ARM lists for this sign-in",
		"cloudarq-collect: calling " + callIdentities + ": the user-assigned managed identities of subscription " + sub1,
		"cloudarq-collect: calling " + callIdentityCredentials + ": the federated identity credentials of managed identity " + id1 + " at api-version 2025-01-31-preview",
		"cloudarq-collect: calling " + callIdentityCredentials + ": the federated identity credentials of managed identity " + id2 + " at api-version 2025-01-31-preview",
		"cloudarq-collect: calling " + callRegistrationDefinitions + ": the Azure Lighthouse registration definitions of subscription " + sub1,
		"cloudarq-collect: calling " + callRegistrationAssignments + ": the Azure Lighthouse registration assignments at /subscriptions/" + sub1,
		"cloudarq-collect: calling " + callResourceGroups + ": the resource groups of subscription " + sub1 + ", to read the Azure Lighthouse registration assignments at each",
	}
	slices.Sort(want)
	if !slices.Equal(lines, want) {
		t.Fatalf("explained\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if strings.Contains(said.String(), "eyJ") {
		t.Error("the explanation holds a token")
	}
}

// journal records what the stand was asked and what the collector
// explained, in the order they happened.
type journal struct {
	mu      sync.Mutex
	entries []string
}

func (j *journal) add(entry string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.entries = append(j.entries, entry)
}

func (j *journal) Write(p []byte) (int, error) {
	j.add("said " + strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

// TestEachCallIsExplainedBeforeItIsMade: with one door of each kind the
// calls follow one another, so the journal of what was said and what was
// asked has one order, and each line comes before its call.
func TestEachCallIsExplainedBeforeItIsMade(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(appsURI, ok(graphPage("", graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")))...)
	s.on(identitiesURI(sub1), ok(armPage("", armIdentity(id1, "deployer", "c1", "d1", "ops@contoso.com")))...)
	record := &journal{}
	s.journal = record
	r := reader(s, &tokens{}, nil)
	r.Explain = record
	if _, err := r.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"said cloudarq-collect: calling " + callApplications + ": the tenant's application registrations: their IDs, names and sign-in audiences",
		"asked " + appsURI,
		"said cloudarq-collect: calling " + callBlueprints + ": the tenant's agentIdentityBlueprint objects: their object IDs and appIds",
		"asked " + blueprintsURI,
		"said cloudarq-collect: calling " + callAgentIdentities + ": the tenant's agentIdentity objects: their object IDs and the appId of the blueprint each was created from",
		"asked " + agentIdentitiesURI,
		"said cloudarq-collect: calling " + callApplicationCredentials + ": the federated identity credentials of application " + app1,
		"asked " + appCredsURI(app1),
		"said cloudarq-collect: calling " + callServicePrincipals + ": the tenant's service principals: their IDs, names, types, home tenants and verified publishers",
		"asked " + principalsURI,
		"said cloudarq-collect: calling " + callSubscriptions + ": the subscriptions ARM lists for this sign-in",
		"asked " + subsURI,
		"said cloudarq-collect: calling " + callIdentities + ": the user-assigned managed identities of subscription " + sub1,
		"asked " + identitiesURI(sub1),
		"said cloudarq-collect: calling " + callIdentityCredentials + ": the federated identity credentials of managed identity " + id1 + " at api-version 2025-01-31-preview",
		"asked " + identityCredsURI(id1, "2025-01-31-preview"),
		"said cloudarq-collect: calling " + callRegistrationDefinitions + ": the Azure Lighthouse registration definitions of subscription " + sub1,
		"asked " + definitionsURI(sub1),
		"said cloudarq-collect: calling " + callRegistrationAssignments + ": the Azure Lighthouse registration assignments at /subscriptions/" + sub1,
		"asked " + scopeAssignmentsURI("/subscriptions/"+sub1),
		"said cloudarq-collect: calling " + callResourceGroups + ": the resource groups of subscription " + sub1 + ", to read the Azure Lighthouse registration assignments at each",
		"asked " + groupsURI(sub1),
	}
	if !slices.Equal(record.entries, want) {
		t.Fatalf("the journal is\n%s\nwant\n%s", strings.Join(record.entries, "\n"), strings.Join(want, "\n"))
	}
}

func TestWithoutTokensInOneTenantThereIsNoBundle(t *testing.T) {
	for _, c := range []struct {
		why  string
		give func(resource Resource, n int) (Token, error)
		said string
	}{
		{"no Graph token", func(resource Resource, n int) (Token, error) {
			if resource == Graph {
				return Token{}, errors.New("az account get-access-token --resource-type ms-graph exited with status 1")
			}
			return Token{AccessToken: tokenFor(resource, n), Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
		}, "no access token for Microsoft Graph: az account get-access-token --resource-type ms-graph exited with status 1"},
		{"two tenants", func(resource Resource, n int) (Token, error) {
			in := tenant
			if resource == ARM {
				in = otherTenant
			}
			return Token{AccessToken: tokenFor(resource, n), Tenant: in, ExpiresOn: stamp.Add(time.Hour)}, nil
		}, "the Azure CLI gave the tokens for Microsoft Graph and Azure Resource Manager in two tenants"},
		{"a tenant that is not a GUID", func(resource Resource, n int) (Token, error) {
			return Token{AccessToken: tokenFor(resource, n), Tenant: "contoso.onmicrosoft.com", ExpiresOn: stamp.Add(time.Hour)}, nil
		}, "the Azure CLI named a tenant that is not a GUID; give the tenant's ID with --tenant"},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			_, err := reader(s, &tokens{give: c.give}, nil).Collect(context.Background())
			if err == nil || err.Error() != c.said {
				t.Fatalf("err = %v", err)
			}
			if len(s.uris()) != 0 {
				t.Errorf("the collector went on to ask %s", strings.Join(s.uris(), ", "))
			}
		})
	}
}

func TestAContextThatEndsLeavesNoBundle(t *testing.T) {
	s := newStand(t)
	whole(s)
	ctx, cancel := context.WithCancel(context.Background())
	r := reader(s, &tokens{}, nil)
	r.Sleep = func(context.Context, time.Duration) error {
		cancel()
		return context.Canceled
	}
	s.on(appCredsURI(app1), reply{status: 429, body: graphError("TooManyRequests", "Too many requests")})
	_, err := r.Collect(ctx)
	if !errors.Is(err, errStopped) || !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestTheHomeDirectoryIsTakenOutOfGoWordsAlone(t *testing.T) {
	type replaced struct{ why, home, said, want string }
	cases := []replaced{
		{"no home known", "", "open /srv/jane/.azure/x: denied", "open /srv/jane/.azure/x: denied"},
		{"the file system's root", "/", "open /srv/jane/.azure/x", "open /srv/jane/.azure/x"},
		{"a relative home", "srv/jane", "open srv/jane/.azure/x", "open srv/jane/.azure/x"},
		{"the home", "/srv/jane", "open /srv/jane/.azure/x, and /srv/jane", "open ~/.azure/x, and ~"},
		{"a trailing slash", "/srv/jane/", "open /srv/jane/.azure", "open ~/.azure"},
		{"a doubled slash", "/srv//jane", "open /srv//jane/.azure, and /srv/jane", "open ~/.azure, and ~"},
	}
	if runtime.GOOS == "windows" {
		// The same, in the paths Windows writes.
		cases = []replaced{
			{"no home known", "", `open C:\srv\jane\.azure\x: denied`, `open C:\srv\jane\.azure\x: denied`},
			{"the file system's root", `C:\`, `open C:\srv\jane\.azure\x`, `open C:\srv\jane\.azure\x`},
			{"a relative home", `srv\jane`, `open srv\jane\.azure\x`, `open srv\jane\.azure\x`},
			{"the home", `C:\srv\jane`, `open C:\srv\jane\.azure\x, and C:\srv\jane`, `open ~\.azure\x, and ~`},
			{"a trailing separator", `C:\srv\jane\`, `open C:\srv\jane\.azure`, `open ~\.azure`},
			{"a doubled separator", `C:\srv\\jane`, `open C:\srv\\jane\.azure, and C:\srv\jane`, `open ~\.azure, and ~`},
		}
	}
	for _, c := range cases {
		if got := withoutHome(c.said, c.home); got != c.want {
			t.Errorf("%s: %+q, want %+q", c.why, got, c.want)
		}
	}
	s := newStand(t)
	whole(s)
	s.on(appCredsURI(app1), reply{status: 403, body: graphError("Authorization_RequestDenied", "Microsoft may name /srv/jane")})
	r := reader(s, &tokens{}, nil)
	r.Home = "/srv/jane"
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].Message != "Microsoft may name /srv/jane" {
		t.Errorf("Microsoft's words were changed: %+v", bundle.Refused)
	}
}

// failing is the stand's transport, but for the requests fails names,
// which are answered as it says and never reach the stand.
type failing struct {
	http.RoundTripper
	fails func(r *http.Request) (*http.Response, error)
}

func (f failing) RoundTrip(r *http.Request) (*http.Response, error) {
	if answer, err := f.fails(r); answer != nil || err != nil {
		return answer, err
	}
	return f.RoundTripper.RoundTrip(r)
}

// broken is a body that ends in err.
type broken struct{ err error }

func (b broken) Read([]byte) (int, error) { return 0, b.err }
func (b broken) Close() error             { return nil }

// late is an error that says it is a timeout, as the HTTP client's own is.
type late struct{ error }

func (late) Timeout() bool { return true }

// TestAnUnansweredCallSaysItsKindAndNothingOfItsURL: Go's error for a call
// that failed holds the call's whole URL, and a page's holds the token
// Microsoft gave for the next one, which can encode the objects it starts
// from. The refusal of a page that was never answered names the call by its
// template, as every refusal does, and the kind of failure in fixed words.
func TestAnUnansweredCallSaysItsKindAndNothingOfItsURL(t *testing.T) {
	const opaque = "RFNwdAIAAQAAAClTUF9qYW5l"
	gone := fmt.Errorf("write tcp 10.1.2.3:50312: %s: no route to /srv/jane", opaque)
	for _, c := range []struct {
		why  string
		fail func(r *http.Request) (*http.Response, error)
		said string
	}{
		{"the connection failed", func(*http.Request) (*http.Response, error) { return nil, gone },
			"the request was not sent, or its answer was not received"},
		{"it ran past its bound", func(*http.Request) (*http.Response, error) { return nil, late{gone} },
			"Graph did not answer within the call's bound"},
		{"the host did not resolve", func(*http.Request) (*http.Response, error) {
			return nil, &net.DNSError{Err: "no such host " + opaque, Name: "graph.microsoft.com", Server: "10.1.2.3:53"}
		}, "the host's name did not resolve"},
		{"the answer stopped", func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: broken{gone}, Request: r}, nil
		}, "Graph's answer could not be read whole"},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			next := s.base + "/v1.0/applications?$select=id&$skiptoken=" + opaque
			s.on(appsURI, ok(graphPage(next, graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")))...)
			r := reader(s, &tokens{}, nil)
			r.Home = "/srv/jane"
			r.Client = &http.Client{Transport: failing{s.server.Client().Transport, func(asked *http.Request) (*http.Response, error) {
				if !strings.Contains(asked.URL.RawQuery, "skiptoken") {
					return nil, nil
				}
				return c.fail(asked)
			}}}
			bundle, err := r.Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			want := []Refused{{Call: callApplications, Code: unanswered, Message: c.said}}
			if !slices.Equal(bundle.Refused, want) || bundle.Applications.Status != StatusPartial {
				t.Errorf("applications %s, refused %+v; want %+v", bundle.Applications.Status, bundle.Refused, want)
			}
			text := encoded(t, bundle)
			for _, never := range []string{opaque, "skiptoken", "/srv/jane", "10.1.2.3", s.base} {
				if strings.Contains(text, never) {
					t.Errorf("the bundle holds %+q", never)
				}
			}
		})
	}
}

// TestACallOfAnUnreachableHostNamesNeitherItNorTheHome: every call of a
// host that cannot be reached is refused in the same fixed words.
func TestACallOfAnUnreachableHostNamesNeitherItNorTheHome(t *testing.T) {
	s := newStand(t)
	whole(s)
	home := "/srv/jane"
	r := reader(s, &tokens{}, nil)
	r.Home = home
	r.Graph = "http://127.0.0.1:1" + home
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// the four tenant-wide lists of Graph are each refused
	var want []Refused
	for _, call := range []string{callApplications, callBlueprints, callServicePrincipals, callAgentIdentities} {
		want = append(want, Refused{Call: call, Code: unanswered, Message: "the request was not sent, or its answer was not received"})
	}
	if !slices.Equal(bundle.Refused, want) {
		t.Errorf("refused %+v; want %+v", bundle.Refused, want)
	}
	if text := encoded(t, bundle); strings.Contains(text, home) || strings.Contains(text, "127.0.0.1") {
		t.Error("the bundle names the host or the home directory")
	}
}

// shuffled is the whole tenant with every page's items in another order.
func shuffled(s *stand, random *rand.Rand) {
	whole(s)
	apps := []string{graphApp(app2, "b2000000-0000-4000-8000-000000000002", "billing"), graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")}
	identities := []string{
		armIdentity(id2, "runner", "c2000000-0000-4000-8000-000000000002", "d2000000-0000-4000-8000-000000000002", "ops@contoso.com"),
		armIdentity(id1, "deployer", "c1000000-0000-4000-8000-000000000001", "d1000000-0000-4000-8000-000000000001", "ops@contoso.com"),
	}
	credentials := []string{
		graphCredential(app1, "c1000000-0000-4000-8000-000000000003", "github-dev", "repo:acme/app:ref:refs/heads/dev"),
		graphCredential(app1, "c1000000-0000-4000-8000-000000000001", "github-main", "repo:acme/app:ref:refs/heads/main"),
		graphCredential(app1, "c1000000-0000-4000-8000-000000000002", "github-tag", "repo:acme/app:ref:refs/tags/v1"),
	}
	subs := []string{armSubscription(sub2, otherTenant, "partner"), armSubscription(sub1, tenant, "production")}
	for _, list := range [][]string{apps, identities, credentials, subs} {
		random.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	}
	s.on(appsURI, ok(graphPage("", apps...))...)
	s.on(appCredsURI(app1), ok(graphPage("", credentials...))...)
	s.on(identitiesURI(sub1), ok(armPage("", identities...))...)
	s.on(subsURI, ok(armPage("", subs...))...)
	s.on(identitiesURI(sub2), reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization.")})
	s.on(identityCredsURI(id2, "2025-01-31-preview"), reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization over the runner.")})
	s.on(appCredsURI(app2), reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")})
	noDelegations(s, sub2)
}

// TestTheSameAnswersGiveTheSameBytes: the same tenant answered in any order,
// with its calls finishing in any order, gives one bundle, byte for byte.
func TestTheSameAnswersGiveTheSameBytes(t *testing.T) {
	var first string
	for seed := range uint64(12) {
		s := newStand(t)
		shuffled(s, rand.New(rand.NewPCG(seed, 1)))
		s.jitter = rand.New(rand.NewPCG(seed, 2))
		text := encoded(t, collected(t, s))
		if seed == 0 {
			first = text
			continue
		}
		if text != first {
			t.Fatalf("seed %d gives other bytes:\n%s\nthan seed 0:\n%s", seed, text, first)
		}
	}
	if !strings.Contains(first, `"refused": [
    {
      "call": "GET graph.microsoft.com/beta`) {
		t.Errorf("the refusals are not in order:\n%s", first)
	}
}

// A 401 is asked again once per call, even when the token renewed for it
// is renewed again, for its expiry, before the next 401: the second 401 is
// the answer.
func TestA401IsAskedAgainOncePerCallWhateverRenewsBetween(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(appsURI, ok(graphPage("", graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")))...)
	expired := reply{status: 401, body: graphError("InvalidAuthenticationToken", "Lifetime validation failed, the token is expired.")}
	throttled := reply{status: 429, header: http.Header{"Retry-After": {"1"}}, body: graphError("TooManyRequests", "Too many requests")}
	s.on(appCredsURI(app1), expired, throttled, expired, ok(graphPage(""))[0])
	// The token renewed for the first 401 expires as it is given, so the
	// call after the throttle renews it again before it is made.
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		expires := stamp.Add(time.Hour)
		if resource == Graph && n == 2 {
			expires = stamp
		}
		return Token{AccessToken: tokenFor(resource, n), Tenant: tenant, ExpiresOn: expires}, nil
	}}
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c := bundle.Applications.Items[0].Credentials; c.Status != StatusRefused {
		t.Errorf("the credentials read %s after a second 401", c.Status)
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].Code != "InvalidAuthenticationToken" {
		t.Errorf("refused %+v", bundle.Refused)
	}
	if n := s.count(appCredsURI(app1)); n != 3 {
		t.Errorf("asked %d times, not 3", n)
	}
}

// A door's credentials ARM answered a page of at the preview and then
// refused the next page of, with a code saying it does not serve the
// version, are partial at the preview: what the first page showed is kept,
// and the door is not read again at the stable version, which would show
// less of it.
func TestAPreviewRefusedAfterAPageIsPartialAndNotReadAgain(t *testing.T) {
	s := newStand(t)
	whole(s)
	first := identityCredsURI(id1, "2025-01-31-preview")
	s.on(first, ok(armPage(s.base+first+"&%24skiptoken=2", armCredential(id1, "github-deploy", "repo:acme/infra:environment:prod", "ops@contoso.com")))...)
	s.on(first+"&%24skiptoken=2", reply{status: 400, body: armError("NoRegisteredProviderFound", "No registered resource provider found for location 'eastus' and API version '2025-01-31-preview'.")})
	bundle := collected(t, s)
	c := bundle.Subscriptions.Items[0].Identities.Items[0].Credentials
	if c.Status != StatusPartial || c.ReadAt != ReadAtARMPreview || len(c.Items) != 1 {
		t.Errorf("credentials %s at %s, %d items", c.Status, c.ReadAt, len(c.Items))
	}
	if n := s.count(identityCredsURI(id1, "2024-11-30")); n != 0 {
		t.Errorf("the stable version was asked %d times", n)
	}
	if !slices.Equal(bundle.Limits, []string{seenSubscriptions}) || len(bundle.Refused) != 1 || bundle.Refused[0].Code != "NoRegisteredProviderFound" {
		t.Errorf("limits %+q, refused %+v", bundle.Limits, bundle.Refused)
	}
}

// An identity whose stable read ARM refused as well was read at neither
// version: its refusal says so, and the line on the stable version counts
// only the identities whose credentials were read there.
func TestAStableReadRefusedTooIsNotSaidToBeRead(t *testing.T) {
	s := newStand(t)
	whole(s)
	unserved := reply{status: 400, body: armError("NoRegisteredProviderFound", "No registered resource provider found for location 'eastus' and API version '2025-01-31-preview'.")}
	s.on(identityCredsURI(id1, "2025-01-31-preview"), unserved)
	s.on(identityCredsURI(id2, "2025-01-31-preview"), unserved)
	s.on(identityCredsURI(id1, "2024-11-30"), reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization over the deployer.")})
	s.on(identityCredsURI(id2, "2024-11-30"), ok(armPage(""))...)
	bundle := collected(t, s)
	identities := bundle.Subscriptions.Items[0].Identities.Items
	if c := identities[0].Credentials; c.Status != StatusRefused || c.ReadAt != ReadAtARMStable {
		t.Errorf("deployer's credentials %s at %s", c.Status, c.ReadAt)
	}
	if c := identities[1].Credentials; c.Status != StatusRead || c.ReadAt != ReadAtARMStable {
		t.Errorf("runner's credentials %s at %s", c.Status, c.ReadAt)
	}
	want := "ARM did not serve api-version 2025-01-31-preview for user-assigned identities' federated credentials (NoRegisteredProviderFound)," +
		" so the credentials of 1 identity were read at 2024-11-30, which does not show a flexible credential's claimsMatchingExpression"
	var stable []string
	for _, limit := range bundle.Limits {
		if strings.HasPrefix(limit, "ARM did not serve") {
			stable = append(stable, limit)
		}
	}
	if !slices.Equal(stable, []string{want}) {
		t.Errorf("the lines on the stable version are\n%s", strings.Join(stable, "\n"))
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].On != id1 || bundle.Refused[0].Code != "AuthorizationFailed" {
		t.Errorf("refused %+v", bundle.Refused)
	}
}

// The codes ARM did not serve the preview with are named in byte order,
// whichever identity's answer gave each.
func TestTheCodesARMDidNotServeThePreviewWithAreInOrder(t *testing.T) {
	s := newStand(t)
	whole(s)
	unserved := func(code string) reply {
		return reply{status: 400, body: armError(code, "The api-version '2025-01-31-preview' is not served.")}
	}
	s.on(identityCredsURI(id1, "2025-01-31-preview"), unserved("NoRegisteredProviderFound"))
	s.on(identityCredsURI(id2, "2025-01-31-preview"), unserved("InvalidApiVersionParameter"))
	s.on(identityCredsURI(id1, "2024-11-30"), ok(armPage(""))...)
	s.on(identityCredsURI(id2, "2024-11-30"), ok(armPage(""))...)
	bundle := collected(t, s)
	want := []string{"ARM did not serve api-version 2025-01-31-preview for user-assigned identities' federated credentials (InvalidApiVersionParameter, NoRegisteredProviderFound)," +
		" so the credentials of 2 identities were read at 2024-11-30, which does not show a flexible credential's claimsMatchingExpression", seenSubscriptions}
	if !slices.Equal(bundle.Limits, want) {
		t.Errorf("limits %+q", bundle.Limits)
	}
}

// The refusals are in order of call, then door, whatever order the
// collector made the calls in: an application's credentials before the
// list of applications, though the list is asked first.
func TestTheRefusalsAreInOrderOfCallNotOfAsking(t *testing.T) {
	s := newStand(t)
	whole(s)
	next := "/v1.0/applications?$skiptoken=2"
	s.on(appsURI, ok(graphPage(s.base+next, graphApp(app2, "b2000000-0000-4000-8000-000000000002", "billing"), graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")))...)
	denied := reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")}
	s.on(next, denied)
	s.on(appCredsURI(app1), denied)
	bundle := collected(t, s)
	var calls []string
	for _, r := range bundle.Refused {
		calls = append(calls, r.Call+" "+r.On)
	}
	if want := []string{callApplicationCredentials + " " + app1, callApplications + " "}; !slices.Equal(calls, want) {
		t.Errorf("refused\n%s\nwant\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
}

// sortedByID orders credentials of one id by their bytes, so two
// answers of one id in either order give one list, and an item without a
// string id sorts as if its id were empty.
func TestSortedByIDOrdersOneIDByItsBytes(t *testing.T) {
	a, b := json.RawMessage(`{"id":"x","n":1}`), json.RawMessage(`{"id":"x","n":2}`)
	none, numbered := json.RawMessage(`{"name":"no id"}`), json.RawMessage(`{"id":7}`)
	want := []json.RawMessage{numbered, none, a, b}
	for _, items := range [][]json.RawMessage{{a, b, none, numbered}, {b, a, numbered, none}, {none, b, numbered, a}} {
		got := sortedByID(slices.Clone(items))
		if !slices.EqualFunc(got, want, func(x, y json.RawMessage) bool { return bytes.Equal(x, y) }) {
			t.Errorf("%s sorts as %s, want %s", items, got, want)
		}
	}
}

// Encode writes what Microsoft wrote: a "<", ">" or "&" in a name or a
// credential is the byte, not an escape.
func TestEncodeWritesMarkupAsMicrosoftWroteIt(t *testing.T) {
	bundle := Bundle{
		Applications: Applications{Items: []Application{{
			ID: app1, DisplayName: "R&D <deploy>",
			Credentials: Credentials{Items: []json.RawMessage{json.RawMessage(`{"subject":"repo:acme/a&b:ref:refs/heads/<main>"}`)}},
		}}},
	}
	text := encoded(t, bundle)
	for _, want := range []string{`"displayName": "R&D <deploy>"`, `"subject": "repo:acme/a&b:ref:refs/heads/<main>"`} {
		if !strings.Contains(text, want) {
			t.Errorf("the bundle does not write %s:\n%s", want, text)
		}
	}
	for _, escape := range []string{`\u0026`, `\u003c`, `\u003e`} {
		if strings.Contains(text, escape) {
			t.Errorf("the bundle writes %s", escape)
		}
	}
}

// An answer past maxAnswer is not read, even when what fits is a page:
// the page Microsoft wrote is longer than what was read of it.
func TestAnAnswerPastItsBoundIsNotRead(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(appsURI, ok(graphPage("")+strings.Repeat(" ", maxAnswer))...)
	bundle := collected(t, s)
	if bundle.Applications.Status != StatusRefused || len(bundle.Applications.Items) != 0 {
		t.Errorf("applications %+v", bundle.Applications)
	}
	want := []Refused{{Call: callApplications, Code: unanswered, Message: "Graph answered with more than 33554432 bytes, which is not an answer the collector asked for"}}
	if !slices.Equal(bundle.Refused, want) {
		t.Errorf("refused %+v", bundle.Refused)
	}
}
