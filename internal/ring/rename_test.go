package ring

import (
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A user that only a rename lets in is placed with the owner of its account,
// where the name written is, and never for certain, whoever is declared,
// beside a Deny that spares it by another name too, or one of many; one that
// spares a role, or users of another account, leaves nobody.
func TestAUserOnlyARenameLetsInIsNeverPlacedForCertain(t *testing.T) {
	const (
		account = "444455556666"
		user    = "arn:aws:iam::" + account + ":user/"
		allow   = `{"Effect":"Allow","Principal":{"AWS":"` + user + `x"},"Action":"sts:AssumeRole"`
	)
	spare := func(operator string, arns ...string) []Spared {
		alt, ok := aws.SpareOf(operator, "aws:principalarn", arns)
		if !ok {
			t.Fatalf("a Deny that spares %s is not read", arns)
		}
		return []Spared{{Number: 2, Alternatives: []aws.Spare{alt}}}
	}
	const equals, like = "stringnotequals", "stringnotlike"
	for _, c := range []struct {
		name, statement string
		renamed         bool
		spared          []Spared
		state           State
		none            bool
	}{
		{"alone", allow + `}`, false, nil, StateExact, false},
		{"asked for by another name", allow + `,"Condition":{"StringEquals":{"aws:PrincipalArn":"` + user + `y"}}}`, true, nil, StateUnknown, false},
		{"spared by another name", allow + `}`, false, spare(equals, user+"y"), StateExact, true},
		{"spared by another name, once renamed", allow + `}`, true, spare(equals, user+"y"), StateUnknown, false},
		{"spared by a pattern of names, once renamed", allow + `}`, true, spare(like, "arn:aws:iam::"+account+":role/*", user+"y*", user+"z"), StateUnknown, false},
		{"spared by its own name", allow + `}`, false, spare(equals, user+"x"), StateExact, false},
		{"a role spared", allow + `}`, true, spare(like, "arn:aws:iam::"+account+":role/*"), StateUnknown, true},
		{"another account's users spared", allow + `}`, true, spare(like, "arn:aws:iam::111122223333:user/*"), StateUnknown, true},
	} {
		d, err := aws.ParseTrustPolicy([]byte(`{"Version":"2012-10-17","Statement":[` + c.statement + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		r := d.Read(trust.TargetRef{Kind: "role"}, nil)
		if c.renamed {
			g, ok := r.ByAnyName(0, true)
			if !ok {
				t.Fatalf("%s: no name lets the user in", c.name)
			}
			r.Grants[0] = g
		}
		for _, g := range r.Grants {
			for _, owned := range []struct {
				declared string
				place    Place
			}{{"", Outsider}, {"aws:" + account, Yours}} {
				p := Classify(g, Facts{PrincipalModelled: true, Spared: c.spared}, declare(t, owned.declared))
				if len(p.Populations) != 1 {
					t.Fatalf("%s: %d populations, want one", c.name, len(p.Populations))
				}
				if pop := p.Populations[0]; pop.Place != owned.place || pop.State != c.state || pop.SparesNone != c.none {
					t.Errorf("%s: placed %s, %s, spares none %v; want %s, %s, %v", c.name, pop.Place, pop.State, pop.SparesNone, owned.place, c.state, c.none)
				}
			}
		}
	}
}
