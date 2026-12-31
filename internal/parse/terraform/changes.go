package terraform

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
)

// Changes are what a plan does to who gets in: for each resource that
// decides it, what it is now beside what it will be. Plan.Grants reads the
// one side a plan sends; a comparison needs both.
type Changes struct {
	// Resources is how many managed resources the plan lists a change for,
	// the unchanged among them, a deposed object being none of its own.
	Resources int
	// Roles are the AWS roles, Providers the identity providers of AWS, and
	// Others the instances that carry trust in a type no comparison is made
	// of: those the plan changes alone. Each is sorted by address.
	Roles     []RoleChange
	Providers []ProviderChange
	Others    []Resource
	// Errored and Incomplete are what the plan says of itself.
	Errored, Incomplete bool
}

// RoleChange is one role's trust, now and once the plan is applied.
type RoleChange struct {
	Address string
	// Account is the account the role is in now, by its ARN, "" for a role
	// that is not there yet.
	Account string
	// Was and Becomes are the names of a role that is replaced by one of
	// another name, both "" where the name stays, or the plan doesn't say it
	// or marks it as sensitive.
	Was, Becomes string
	// Forgotten is a role Terraform stops managing and does not delete.
	Forgotten     bool
	Before, After TrustPolicy
}

// TrustPolicy is one side of a role's change.
type TrustPolicy struct {
	// None is that there is no role on this side.
	None bool
	// Policy is the trust policy, where Unread is "".
	Policy string
	// Unread is why there is no policy to read, in words that hold none of
	// the plan's values, and AfterApply whether it is that Terraform knows
	// it only after apply. WaitsFor is then what its expression rests on.
	Unread     string
	AfterApply bool
	WaitsFor   []string
	// Sensitive is that Terraform marks the policy as sensitive.
	Sensitive bool
}

// ProviderChange is one identity provider the plan makes, changes or
// deletes, in what a role's trust rests on: its address, its audiences and
// certificates, or its SAML document.
type ProviderChange struct {
	Address string
	New     bool
	Deleted bool
	// Thumbprints is that its thumbprints change and nothing else that
	// trust rests on.
	Thumbprints bool
	// Renamed is that its name changes and nothing that trust rests on.
	Renamed bool
	// Makes is how a role's trust names the provider the plan makes, the end
	// of its ARN: "oidc-provider/" and its address, or "saml-provider/" and
	// its name. It is "" where one is there by that name now, and MakesUnread
	// is which of the two the plan doesn't say, "address" or "name".
	Makes, MakesUnread string
}

// providerNames is how a role's trust names each kind of them: by which
// attribute, after what in the ARN, and what a reader calls it.
var providerNames = map[string]struct{ kind, attribute, called string }{
	"aws_iam_openid_connect_provider": {"oidc-provider/", "url", "address"},
	"aws_iam_saml_provider":           {"saml-provider/", "name", "name"},
}

// providerRests is what the trust in each kind of AWS's identity providers
// rests on.
var providerRests = map[string][]string{
	"aws_iam_openid_connect_provider": {"client_id_list", "thumbprint_list", "url"},
	"aws_iam_saml_provider":           {"saml_metadata_document"},
}

const roleType, rolePolicy = "aws_iam_role", "assume_role_policy"

// knownActions are the actions a plan takes, as Terraform writes them.
var knownActions = []string{"no-op", "create", "read", "update", "delete", "forget"}

// ParseChanges reads both sides of every change terraform show -json lists
// for a plan. It returns an error only where ParsePlan would: when the
// input is no plan.
func ParseChanges(raw []byte) (Changes, error) {
	plan, err := parsePlan(raw, "")
	if err != nil {
		return Changes{}, err
	}
	out := Changes{Errored: plan.Errored != nil && *plan.Errored, Incomplete: plan.Complete != nil && !*plan.Complete}
	// parsePlan has decoded both and refused what is not a list of changes.
	top, _ := decodeObject(raw)
	changes, _ := top.list("resource_changes", "resource_changes")
	for _, raw := range changes {
		var c changeEntry
		_ = json.Unmarshal(raw, &c)
		if c.Mode == "data" || c.Deposed != "" {
			continue
		}
		out.Resources++
		still := slices.Equal(c.Change.Actions, []string{"no-op"})
		rests, provider := providerRests[c.Type]
		_, mapped := lookup(c.Type)
		switch {
		case c.Type == roleType:
			out.Roles = append(out.Roles, plan.roleChange(c))
		case still:
		case provider:
			if p, changed := providerChange(c, rests); changed {
				out.Providers = append(out.Providers, p)
			}
		case mapped || trustShaped(c.Type):
			out.Others = append(out.Others, Resource{Address: c.Address, Type: c.Type, Actions: c.Change.Actions})
		}
	}
	eval.Sort(out.Roles, func(a, b RoleChange) int { return strings.Compare(a.Address, b.Address) })
	eval.Sort(out.Providers, func(a, b ProviderChange) int { return strings.Compare(a.Address, b.Address) })
	eval.Sort(out.Others, func(a, b Resource) int { return strings.Compare(a.Address, b.Address) })
	return out, nil
}

// roleChange is a role's two sides. A role is there now where the plan
// holds a before, and will be unless the plan deletes it alone; one it
// forgets stays as it is.
func (p Plan) roleChange(c changeEntry) RoleChange {
	actions := c.Change.Actions
	out := RoleChange{Address: c.Address, Before: TrustPolicy{None: true}, After: TrustPolicy{None: true}}
	if c.Change.Before != nil {
		out.Before = policyIn(c.Change.Before, marks{c.Change.BeforeSensitive})
		arn, _ := c.Change.Before.text("arn")
		if parts := strings.Split(arn, ":"); len(parts) == 6 && parts[2] == "iam" {
			out.Account = parts[4]
		}
	}
	was, _ := c.Change.Before.text("name")
	becomes, _ := c.Change.After.text("name")
	if hidden := (marks{c.Change.BeforeSensitive}).marked("name") || (marks{c.Change.AfterSensitive}).marked("name"); was != "" && becomes != "" && was != becomes && !hidden {
		out.Was, out.Becomes = was, becomes
	}
	if unknown := slices.ContainsFunc(actions, func(a string) bool { return !slices.Contains(knownActions, a) }); unknown || len(actions) == 0 {
		out.After = TrustPolicy{Unread: "The plan does something to it that this version doesn't know."}
		return out
	}
	switch {
	case slices.Equal(actions, []string{"delete"}):
	case slices.Equal(actions, []string{"forget"}):
		out.Forgotten, out.After = true, out.Before
	case marks{c.Change.AfterUnknown}.marked(rolePolicy):
		expressions, _ := p.config.expressionsOf(c.Address)
		out.After = TrustPolicy{Unread: "Its policy is known only after apply.", AfterApply: true, WaitsFor: waitsFor(c.Address, references(expressions, rolePolicy)), Sensitive: marks{c.Change.AfterSensitive}.marked(rolePolicy)}
	default:
		out.After = policyIn(c.Change.After, marks{c.Change.AfterSensitive})
	}
	return out
}

// policyIn is the trust policy a side's values hold.
func policyIn(values members, sensitive marks) TrustPolicy {
	out := TrustPolicy{Sensitive: sensitive.marked(rolePolicy)}
	policy, err := stringValue(values[rolePolicy])
	switch {
	case isNull(values[rolePolicy]):
		out.Unread = "The plan holds no trust policy for it."
	case err != nil:
		out.Unread = "What the plan holds in place of its trust policy isn't text."
	default:
		out.Policy = policy
	}
	return out
}

// waitsFor names what an expression refers to: a resource by its address,
// without the attribute, and anything else as the configuration writes it.
func waitsFor(address string, refs []string) []string {
	var out []string
	for _, ref := range withoutImplied(refs) {
		if local, ok := resourceReference(ref); ok {
			ref = modulePrefix(address) + local
		}
		if !slices.Contains(out, ref) {
			out = append(out, ref)
		}
	}
	return out
}

// providerChange is what the plan does to an identity provider, and false
// where all that a role's trust rests on stays as it is, or the provider
// itself does, only forgotten.
func providerChange(c changeEntry, rests []string) (ProviderChange, bool) {
	out := ProviderChange{Address: c.Address, New: c.Change.Before == nil, Deleted: slices.Equal(c.Change.Actions, []string{"delete"})}
	if out.Deleted {
		return out, true
	}
	if !slices.Equal(c.Change.Actions, []string{"forget"}) {
		by := providerNames[c.Type]
		was, there := c.Change.Before.text(by.attribute)
		is, said := c.Change.After.text(by.attribute)
		switch {
		case !said || (marks{c.Change.AfterUnknown}).marked(by.attribute):
			if out.New || there {
				out.MakesUnread = by.called
			}
		case !there || providerAddress(was) != providerAddress(is):
			out.Makes = by.kind + providerAddress(is)
		}
	}
	if out.New {
		return out, true
	}
	if slices.Equal(c.Change.Actions, []string{"forget"}) {
		return out, false
	}
	unknown := marks{c.Change.AfterUnknown}
	var changed []string
	for _, attribute := range rests {
		if unknown.marked(attribute) || !bytes.Equal(written(c.Change.Before[attribute]), written(c.Change.After[attribute])) {
			changed = append(changed, attribute)
		}
	}
	out.Thumbprints = slices.Equal(changed, []string{"thumbprint_list"})
	out.Renamed = len(changed) == 0 && (out.Makes+out.MakesUnread != "")
	return out, len(changed) > 0 || out.Renamed
}

// providerAddress is an address as AWS writes it in the provider's ARN; a name
// is left as it is.
func providerAddress(written string) string {
	return strings.TrimSuffix(strings.TrimPrefix(written, "https://"), "/")
}

// written is a value without the space between its tokens, and without the
// scheme AWS leaves off the address of a provider it gives back.
func written(raw json.RawMessage) []byte {
	var b bytes.Buffer
	if isNull(raw) || json.Compact(&b, raw) != nil {
		return nil
	}
	return bytes.TrimPrefix(bytes.TrimPrefix(b.Bytes(), []byte(`"https://`)), []byte(`"`))
}
