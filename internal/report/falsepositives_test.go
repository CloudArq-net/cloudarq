package report

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
)

// Each test holds that a sentence, a caption or a token the answer gives
// does not claim more than the engine read: a grant a service assumes the
// role through offers no token, names no subject and speaks of a request,
// and a ring of anyone that is unknown with no grant of its own says why.
// Each names the corpus cases it is held on, and two of them cases where
// the words they keep from the others are still the right ones.

// TestAServiceGrantOffersNoToken: a role that trusts an AWS service is
// assumed by the service, which holds no token, so the grant's table names
// no subject and the grant offers no "token this grant admits". A decoded
// payload of {} under "whoever holds a token like this is admitted" tells a
// reader that anyone holding an empty token gets in, which no sentence of
// AWS's says and no service does. The face of "*" on sts:AssumeRole is
// every AWS service and holds none either; the AWS principals' face beside
// it is not a service's, and a role that trusts both is not one only
// services assume, so its text is not held to this.
func TestAServiceGrantOffersNoToken(t *testing.T) {
	for _, c := range []struct {
		name string
		// onlyServices is a role every grant of which is a service's.
		onlyServices bool
	}{
		{"21-service-without-source-account", true},
		{"67-iot-credentials-provider", true},
		{"70-eks-pod-identity-documented-policy", true},
		{"71-transfer-family-user-role", true},
		{"72-ec2-and-ssm-in-one-statement", true},
		{"73-five-services-acting-for-identities-outside-iam", true},
		{"74-ssm-maintenance-window-service-role", true},
		{"87-ecs-task-role-documented-policy", true},
		{"10-anyone-on-assume-role", false},
		{"69-any-service-face-with-source-account", false},
	} {
		name := c.name
		doc, owners := ringsCase(t, name)
		var answer struct {
			Grants []Grant `json:"grants"`
		}
		if err := json.Unmarshal(Admits(doc), &answer); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		services := 0
		for _, g := range answer.Grants {
			if !ofAService(g) {
				continue
			}
			services++
			if g.Witness != "" || g.WitnessHeading != "" || g.WitnessCaption != "" {
				t.Errorf("%s: grant %d, of a service, offers the token %q under %q", name, g.Number, g.Witness, g.WitnessHeading)
			}
			for _, term := range g.Terms {
				for _, row := range term {
					if row.Claim == "sub" {
						t.Errorf("%s: grant %d, of a service, names a subject: %+v", name, g.Number, row)
					}
				}
			}
		}
		if services == 0 {
			t.Errorf("%s: no grant of a service, so the case examines nothing", name)
		}
		if (services == len(answer.Grants)) != c.onlyServices {
			t.Errorf("%s: %d of %d grants are a service's, want only services %v", name, services, len(answer.Grants), c.onlyServices)
		}
		if !c.onlyServices {
			continue
		}
		text := AnswerFor(doc, owners).Text(Options{})
		for _, said := range []string{"a token this grant admits", "whoever holds a token like this is admitted"} {
			if strings.Contains(text, said) {
				t.Errorf("%s: the text of a role only services assume says %q", name, said)
			}
		}
	}
}

// TestAnUnknownRingThatHoldsNoGrantSaysWhyItIsUnknown: the ring of anyone is
// unknown beside a line of cloud services or of sign-ins, since who they let
// in is not read, and holds no grant of its own. Its state says unknown and
// its sentence, "No grant is placed with people who have no account
// anywhere", reads as the opposite: a reader who takes the sentence for the
// answer is told the ring is clear. Where the ring is exact and empty the
// sentence is as it was.
func TestAnUnknownRingThatHoldsNoGrantSaysWhyItIsUnknown(t *testing.T) {
	const (
		clear   = "No grant is placed with people who have no account anywhere."
		unknown = "No grant is placed with people who have no account anywhere; whether a cloud service or sign-in provider this role trusts lets them in is not read."
	)
	for _, c := range []struct {
		name  string
		state string
		said  string
	}{
		{"21-service-without-source-account", "unknown", unknown},
		{"66-roles-anywhere-documented-policy", "unknown", unknown},
		{"68-ssm-hybrid-activation-role", "unknown", unknown},
		{"08-anyone-on-saml-alone", "unknown", unknown},
		{"20-saml-provider-of-a-vendor", "unknown", unknown},
		{"10-anyone-on-assume-role", "unknown", unknown},
		{"28-no-assume-action", "exact", clear},
		{"25-eks-cluster", "exact", clear},
	} {
		doc, owners := ringsCase(t, c.name)
		a := ringsOf(t, AdmitsFor(doc, owners))
		i := slices.IndexFunc(a.Rings, func(r Row) bool { return r.Place == "anyone" })
		if i < 0 {
			t.Errorf("%s: no ring of anyone", c.name)
			continue
		}
		if r := a.Rings[i]; r.State != c.state || r.Sentence != c.said {
			t.Errorf("%s: the ring of anyone is %s %q, want %s %q", c.name, r.State, r.Sentence, c.state, c.said)
		}
	}
}

// TestAServiceGrantReadPartlyDoesNotSpeakOfATokenItMayRefuse: where a
// service's grant has a condition the engine did not read, the muted line
// under it says the set is an upper bound. It says "a token not excluded
// here may still be refused by AWS", and a service holds no token: the
// words belong to a grant of an identity provider's tokens and are carried
// over to a grant they do not fit. A service's grant is one service's, or
// the face of "*" on sts:AssumeRole, which every AWS service assumes
// through and which is placed on the line of cloud services alone. The
// caption of a grant of tokens is as it was, the face of "*" placed with
// anyone and the AWS principals' face beside a service's among them.
func TestAServiceGrantReadPartlyDoesNotSpeakOfATokenItMayRefuse(t *testing.T) {
	const (
		tokenCaption   = "The set shown is an upper bound, not the set: a token not excluded here may still be refused by AWS."
		requestCaption = "The set shown is an upper bound, not the set: a request not excluded here may still be refused by AWS."
	)
	for _, c := range []struct {
		name    string
		service bool
		caption string
	}{
		{"66-roles-anywhere-documented-policy", true, requestCaption},
		{"68-ssm-hybrid-activation-role", true, requestCaption},
		{"75-ssm-automation-service-role", true, requestCaption},
		{"87-ecs-task-role-documented-policy", true, requestCaption},
		{"10-anyone-on-assume-role", true, requestCaption},
		{"69-any-service-face-with-source-account", true, requestCaption},
		{"31-unread-subject", false, tokenCaption},
		{"50-unread-subject-beside-an-open-one", false, tokenCaption},
		{"69-any-service-face-with-source-account", false, tokenCaption},
		{"09-anyone-on-every-sts-action", false, tokenCaption},
	} {
		doc, owners := ringsCase(t, c.name)
		var answer struct {
			Grants []Grant `json:"grants"`
		}
		if err := json.Unmarshal(AdmitsFor(doc, owners), &answer); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		seen := 0
		for _, g := range answer.Grants {
			if ofAService(g) != c.service || g.Exact {
				continue
			}
			seen++
			if g.Caption != c.caption {
				t.Errorf("%s: grant %d, of a %s, is captioned %q, want %q", c.name, g.Number, map[bool]string{true: "service", false: "token issuer"}[c.service], g.Caption, c.caption)
			}
		}
		if seen == 0 {
			t.Errorf("%s: no grant read only in part, so the case examines nothing", c.name)
		}
	}
}

// ofAService reports whether an AWS service assumes the role through the
// grant: its issuer is one service's, or it names no issuer and is placed on
// the line of cloud services and nowhere else, as the face of "*" on
// sts:AssumeRole is.
func ofAService(g Grant) bool {
	return strings.HasPrefix(g.Issuer, aws.ServiceIssuerPrefix) || g.Issuer == "" && slices.Equal(g.Placement, []string{"service"})
}

// TestTheTokenViewAdmitsNoTokenThroughAServiceGrant: the admits view offers
// no token for a grant an AWS service assumes the role through, and the
// token view read the same grant on a token's claims alone when the token
// names no issuer: "grant 1 names no claim, so every token from its issuer
// is admitted. No claim but aud is named, so any identity the issuer signs
// for passes." A service holds no token, so the token view says the grant
// trusts only the service, whatever the token carries, as it already did
// for a token that names its issuer; and no claim of the grant is marked
// as beyond it. For a token that names no issuer, which a grant beside may
// read as an AWS principal's, presented through sts:AssumeRole, the reason
// says a service holds no token and not which action the token is presented
// through. The grants held to this are those the admits view says a
// service assumes the role through: a named service's, and the face of "*"
// placed on the line of cloud services alone. A token a grant of tokens
// beside them admits is still admitted by that grant, and a face of "*"
// placed with anyone still reads a token on its claims.
func TestTheTokenViewAdmitsNoTokenThroughAServiceGrant(t *testing.T) {
	shapes, err := os.ReadFile("../../testdata/policies/11-principal-shapes.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := func(name string) []byte {
		d, _ := ringsCase(t, name)
		return d
	}
	const (
		github     = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
		fromGitHub = `{"iss":"https://token.actions.githubusercontent.com","aud":"sts.amazonaws.com","sub":"repo:acme/infra:ref:refs/heads/main"}`
		ciRole     = `{"aws:principalaccount":"111122223333","aws:principalarn":"arn:aws:iam::111122223333:role/ci"}`
		// the sentence of a grant of a service, by who the service is and how
		// the token stands to it
		presented   = ", which assumes a role through sts:AssumeRole, and a token is presented through sts:AssumeRoleWithWebIdentity."
		notAService = ", which assumes a role through sts:AssumeRole, and the token describes an AWS principal, not a service."
		// a token that names no issuer may be read as an AWS principal's
		// through sts:AssumeRole by a grant beside, so the sentence does not
		// say which action it is presented through
		holdsNone = ", which assumes a role through sts:AssumeRole; a service holds no token."
	)
	sns := policyOf(`{"Effect":"Allow","Principal":{"Service":"sns.amazonaws.com"},"Action":"sts:AssumeRole"}`)
	mixed := policyOf(
		`{"Sid":"Lambda","Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}`,
		`{"Sid":"Deploy","Effect":"Allow","Principal":`+github+`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}}`)
	serviceAndRole := policyOf(`{"Sid":"LambdaOrCI","Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com","AWS":"arn:aws:iam::111122223333:role/ci"},"Action":"sts:AssumeRole"}`)
	for _, c := range []struct {
		name          string
		policy, token []byte
		result        string
		// the heading and the sentence of each grant of a service, by number,
		// and the constraint its evidence and its iss row name as what keeps
		// an issued token out, as the iss row renders it; a token that names
		// no issuer has no iss row, and no claim keeps it out
		services map[int][3]string
		// the grants of another kind the token is admitted by, as an upper
		// bound or not, by number
		admitted []int
	}{
		{"a service, for a token naming no issuer", sns, []byte(`{"sub":"anything"}`), notAdmittedResult,
			map[int][3]string{1: {"Not admitted: grant 1 trusts only the service sns.amazonaws.com.", "Grant 1's principal is the service sns.amazonaws.com" + holdsNone, ""}}, nil},
		{"a service, for an empty token", sns, []byte(`{}`), notAdmittedResult,
			map[int][3]string{1: {"Not admitted: grant 1 trusts only the service sns.amazonaws.com.", "Grant 1's principal is the service sns.amazonaws.com" + holdsNone, ""}}, nil},
		{"a service, for a token naming its issuer", sns, []byte(fromGitHub), notAdmittedResult,
			map[int][3]string{1: {"Not admitted: grant 1 trusts only the service sns.amazonaws.com.", "Grant 1's principal is the service sns.amazonaws.com" + presented, "aws:service:sns.amazonaws.com"}}, nil},
		{"the face of \"*\" on cloud services alone, for an empty token", doc("10-anyone-on-assume-role"), []byte(`{}`), admittedResult,
			map[int][3]string{1: {"Not admitted: grant 1 trusts only AWS services.", "Grant 1's principal is any AWS service" + holdsNone, ""}}, []int{2}},
		{"the face of \"*\" on cloud services alone, for a token naming its issuer", doc("10-anyone-on-assume-role"), []byte(fromGitHub), notAdmittedResult,
			map[int][3]string{1: {"Not admitted: grant 1 trusts only AWS services.", "Grant 1's principal is any AWS service" + presented, "AWS services"}}, nil},
		{"the face of \"*\" on cloud services alone, for an AWS role", doc("10-anyone-on-assume-role"), []byte(ciRole), admittedResult,
			map[int][3]string{1: {"Not admitted: grant 1 trusts only AWS services.", "Grant 1's principal is any AWS service" + notAService, ""}}, []int{2}},
		{"the face of \"*\" on cloud services alone, read in part", doc("69-any-service-face-with-source-account"), []byte(`{"sub":"anything"}`), notProvenResult,
			map[int][3]string{1: {"Not admitted: grant 1 trusts only AWS services.", "Grant 1's principal is any AWS service" + holdsNone, ""}}, []int{2}},
		{"the shapes of a principal, for an empty token", shapes, []byte(`{}`), notProvenResult,
			map[int][3]string{
				1: {"Not admitted: grant 1 trusts only AWS services.", "Grant 1's principal is any AWS service" + holdsNone, ""},
				2: {"Not admitted: grant 2 trusts only AWS services.", "Grant 2's principal is any AWS service" + holdsNone, ""},
				4: {"Not admitted: grant 4 trusts only the service ec2.amazonaws.com.", "Grant 4's principal is the service ec2.amazonaws.com" + holdsNone, ""},
			}, []int{7, 8, 9}},
		{"a service beside GitHub, for GitHub's token", mixed, []byte(fromGitHub), admittedResult,
			map[int][3]string{1: {"Not admitted: grant 1 trusts only the service lambda.amazonaws.com.", "Grant 1's principal is the service lambda.amazonaws.com" + presented, "aws:service:lambda.amazonaws.com"}}, []int{2}},
		{"a service beside an AWS role, for the role", serviceAndRole, []byte(ciRole), admittedResult,
			map[int][3]string{1: {"Not admitted: grant 1 trusts only the service lambda.amazonaws.com.", "Grant 1's principal is the service lambda.amazonaws.com" + notAService, ""}}, []int{2}},
		{"the face of \"*\" placed with anyone", doc("09-anyone-on-every-sts-action"), []byte(`{"sub":"anything"}`), admittedResult,
			nil, []int{1, 2}},
	} {
		var answer struct {
			Grants []Grant `json:"grants"`
		}
		if err := json.Unmarshal(Admits(c.policy), &answer); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		e := explanationFor(t, c.policy, c.token)
		if e.Result != c.result {
			t.Errorf("%s: result %q, want %q: %s %s", c.name, e.Result, c.result, plain(e.Heading), e.Sentence)
		}
		if len(e.Grants) != len(answer.Grants) {
			t.Fatalf("%s: the token view reads %d grants and the admits view %d", c.name, len(e.Grants), len(answer.Grants))
		}
		services := 0
		for i, g := range answer.Grants {
			o := e.Grants[i]
			want, named := c.services[g.Number]
			if ofAService(g) != named {
				t.Errorf("%s: grant %d is a service's %v in the admits view, want %v", c.name, g.Number, ofAService(g), named)
				continue
			}
			if !named {
				if o.Admitted != slices.Contains(c.admitted, o.Number) {
					t.Errorf("%s: grant %d of %q admitted %v: %s %s", c.name, o.Number, o.Issuer, o.Admitted, plain(o.Heading), o.Sentence)
				}
				continue
			}
			services++
			if o.Admitted || plain(o.Heading) != want[0] || o.Sentence != want[1] {
				t.Errorf("%s: grant %d admitted %v, heading %q, sentence %q; want %q, %q", c.name, o.Number, o.Admitted, plain(o.Heading), o.Sentence, want[0], want[1])
			}
			var iss *ClaimOutcome
			for i, row := range o.Claims {
				if row.Mark == "beyond" {
					t.Errorf("%s: grant %d, of a service, marks %s as beyond it", c.name, o.Number, row.Claim)
				}
				if row.Claim == "iss" {
					iss = &o.Claims[i]
				}
			}
			switch {
			case want[2] == "":
				if o.Excludes != nil || iss != nil {
					t.Errorf("%s: grant %d excludes %+v, iss row %+v; want neither", c.name, o.Number, o.Excludes, iss)
				}
			case o.Excludes == nil || *o.Excludes != (Excluded{Claim: "iss", Constraint: want[2]}) || iss == nil || iss.Rendered != want[2] || iss.Result != fails:
				t.Errorf("%s: grant %d excludes %+v, iss row %+v; want iss under %q, which the row renders and fails", c.name, o.Number, o.Excludes, iss, want[2])
			}
		}
		if services != len(c.services) {
			t.Errorf("%s: %d grants of a service read, %d expected", c.name, services, len(c.services))
		}
	}
}
