package ring

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

func texts(ds []Declaration) []string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = d.String()
	}
	return out
}

// TestReadDeclarations holds the declaration syntax: one owner per line in
// the namespaces an owner is declared in, normalised, sorted and
// deduplicated, and every other line refused alone with the reason, which
// internal/report words.
func TestReadDeclarations(t *testing.T) {
	type refusal struct {
		line   int
		reason Reason
	}
	cases := []struct {
		name    string
		text    string
		owners  []string
		refused []refusal
	}{
		{"nothing", "", nil, nil},
		{"blank lines only", "\n  \n\t\n", nil, nil},
		{"one owner", "github:acme", []string{"github:acme"}, nil},
		{"trailing newline and carriage return", "github:acme\r\n", []string{"github:acme"}, nil},
		{"surrounding spaces", "  github:acme \t", []string{"github:acme"}, nil},
		{"namespace in any case", "GitHub:acme", []string{"github:acme"}, nil},
		{"a name keeps its case", "github:Acme", []string{"github:Acme"}, nil},
		{"deduplicated", "github:acme\ngithub:acme\nGITHUB:acme", []string{"github:acme"}, nil},
		{"sorted by text", "github:zeta\naws:111122223333\ngithub:acme", []string{"aws:111122223333", "github:acme", "github:zeta"}, nil},
		{"name and id", "github:acme@123456", []string{"github:acme@123456"}, nil},
		{"id alone", "github:@123456", []string{"github:@123456"}, nil},
		{"an account", "aws:111122223333", []string{"aws:111122223333"}, nil},
		{"an organisation", "aws:o-a1b2c3d4e5", []string{"aws:o-a1b2c3d4e5"}, nil},
		{"a SAML provider", "saml:arn:aws:iam::111122223333:saml-provider/Name", []string{"saml:arn:aws:iam::111122223333:saml-provider/Name"}, nil},
		{"an issuer, normalised", "issuer:HTTPS://OIDC.EKS.us-east-1.amazonaws.com/id/ABC/", []string{"issuer:https://oidc.eks.us-east-1.amazonaws.com/id/ABC"}, nil},
		{"no namespace", "acme", nil, []refusal{{1, NoNamespace}}},
		{"an unknown namespace", "bitbucket:acme", nil, []refusal{{1, UnknownNamespace}}},
		{"GitLab", "gitlab:acme/sub", nil, []refusal{{1, ClaimsNotRead}}},
		{"an HCP Terraform organization", "terraform:acme", []string{"terraform:acme"}, nil},
		{"an organization keeps its case", "Terraform:Acme_01-x", []string{"terraform:Acme_01-x"}, nil},
		{"one name under two namespaces is two owners", "terraform:acme\ngithub:acme", []string{"github:acme", "terraform:acme"}, nil},
		{"no organization", "terraform:", nil, []refusal{{1, NoOwner}}},
		{"Buildkite", "buildkite:acme", nil, []refusal{{1, ClaimsNotRead}}},
		{"no owner", "github:", nil, []refusal{{1, NoOwner}}},
		{"a repository", "github:acme/infra", nil, []refusal{{1, ARepository}}},
		{"a colon in a name", "github:acme:x", nil, []refusal{{1, NotAGitHubOwner}}},
		{"a space in a name", "github:ac me", nil, []refusal{{1, NotAGitHubOwner}}},
		{"a control character in a name", "github:ac\x01me", nil, []refusal{{1, NotAGitHubOwner}}},
		// which characters beyond ASCII are printable is the toolchain's
		// Unicode version: U+A7CB was assigned in Unicode 16
		{"a letter beyond ASCII in a name", "github:acm\u00e9", nil, []refusal{{1, NotAGitHubOwner}}},
		{"a letter newer than some toolchains in a name", "github:acme\ua7cb", nil, []refusal{{1, NotAGitHubOwner}}},
		// a name holds only what the census says a GitHub owner's name
		// holds, so one no owner can have is refused rather than echoed as
		// matching nobody
		{"a dot in a name", "github:acme.corp", nil, []refusal{{1, NotAGitHubOwner}}},
		{"a star in a name", "github:octo-*", nil, []refusal{{1, NotAGitHubOwner}}},
		{"a name of every kind of character a GitHub owner's name holds", "github:Acme_01-x@123456", []string{"github:Acme_01-x@123456"}, nil},
		{"an empty id", "github:acme@", nil, []refusal{{1, NotAGitHubOwner}}},
		{"an id that is not a number", "github:acme@12a", nil, []refusal{{1, NotAGitHubOwner}}},
		{"only the separator", "github:@", nil, []refusal{{1, NotAGitHubOwner}}},
		{"two separators", "github:acme@1@2", nil, []refusal{{1, NotAGitHubOwner}}},
		{"an account one digit short", "aws:11112222333", nil, []refusal{{1, NotAnAWSID}}},
		{"an organisation in upper case", "aws:O-A1B2C3D4E5", nil, []refusal{{1, NotAnAWSID}}},
		{"an ARN where an account belongs", "aws:arn:aws:iam::111122223333:root", nil, []refusal{{1, NotAnAWSID}}},
		{"a role where a SAML provider belongs", "saml:arn:aws:iam::111122223333:role/x", nil, []refusal{{1, NotASAMLProvider}}},
		{"an issuer without https", "issuer:http://oidc.example.com", nil, []refusal{{1, NotAnIssuerURL}}},
		{"an issuer with no host", "issuer:https://", nil, []refusal{{1, NotAnIssuerURL}}},
		{"an issuer with a space", "issuer:https://oidc.example.com/a b", nil, []refusal{{1, NotAnIssuerURL}}},
		{"an issuer with a wildcard", "issuer:https://*.app.spacelift.io", nil, []refusal{{1, NotAnIssuerURL}}},
		// the parser reads a provider whose host holds a Kelvin sign as no
		// provider, so a declaration that folded it onto the ASCII host would
		// name a cluster no policy's look-alike principal ever reaches, and
		// echo the ASCII host as what the user wrote
		{"an issuer spelled to fold onto another", "issuer:https://oidc.e\u212as.us-east-1.amazonaws.com/id/ABC", nil, []refusal{{1, NotAnIssuerURL}}},
		{"not UTF-8", "github:ac\xffme", nil, []refusal{{1, NotUTF8}}},
		{"refused lines beside good ones, numbered as written", "github:acme\n\ngitlab:x\naws:111122223333\nnope", []string{"aws:111122223333", "github:acme"}, []refusal{{3, ClaimsNotRead}, {5, NoNamespace}}},
		{"a refused line echoed with its spaces", "  gitlab:x \t", nil, []refusal{{1, ClaimsNotRead}}},
	}
	for _, c := range cases {
		got := ReadDeclarations(c.text)
		if got.Overrun != nil {
			t.Errorf("%s: ReadDeclarations(%q) refused the whole input: %+v", c.name, c.text, got.Overrun)
			continue
		}
		if owners := texts(got.Owners); !slices.Equal(owners, c.owners) {
			t.Errorf("%s: ReadDeclarations(%q) owners = %q, want %q", c.name, c.text, owners, c.owners)
		}
		if len(got.Refused) != len(c.refused) {
			t.Errorf("%s: ReadDeclarations(%q) refused %+v, want %+v", c.name, c.text, got.Refused, c.refused)
			continue
		}
		for i, r := range got.Refused {
			if r.Line != c.refused[i].line || r.Reason != c.refused[i].reason {
				t.Errorf("%s: refusal %d is line %d for %v; want line %d for %v", c.name, i, r.Line, r.Reason, c.refused[i].line, c.refused[i].reason)
			}
			lines := strings.Split(c.text, "\n")
			if r.Text != strings.TrimRight(lines[r.Line-1], "\r") {
				t.Errorf("%s: refusal %d echoes %q, want the line as written, %q", c.name, i, r.Text, lines[r.Line-1])
			}
		}
	}
}

// TestReasonIDs pins the id of every reason, which the answer carries and
// a reader of it keys on; a reason no table holds says so.
func TestReasonIDs(t *testing.T) {
	var got []string
	for r := NoReason; r <= RecognisedAsYours; r++ {
		got = append(got, r.String())
	}
	want := []string{"none", "not-utf-8", "no-namespace", "unknown-namespace", "claims-not-read", "no-owner", "a-repository", "not-a-github-owner", "not-an-aws-id", "not-a-saml-provider", "not-an-issuer-url", "not-a-terraform-organization", "answered-both", "recognised-as-yours"}
	if !slices.Equal(got, want) || Reason(14).String() != "reason(14)" {
		t.Errorf("reason ids %q, want %q", got, want)
	}
}

// TestATerraformOrganizationIsDeclaredByItsNameAlone: an HCP Terraform
// organization is declared by its name, the one way its subjects name it.
// A workspace, a project, an id beside the name or a name no subject's
// owner part can hold, one with a character the census says no
// organization's name holds among them, is refused as no organization, and
// none of them as claims not read.
func TestATerraformOrganizationIsDeclaredByItsNameAlone(t *testing.T) {
	for _, text := range []string{
		"terraform:acme/prod",
		"terraform:acme:project:Default Project",
		"terraform:acme@org-AbC123",
		"terraform:@org-AbC123",
		"terraform:ac me",
		"terraform:ac\x01me",
		"terraform:acm\u00e9",
		"terraform:acme*",
		"terraform:acme.corp",
		"terraform:acme~",
	} {
		got := ReadDeclarations(text)
		if len(got.Owners) != 0 || len(got.Refused) != 1 || got.Refused[0].Reason.String() != "not-a-terraform-organization" {
			t.Errorf("ReadDeclarations(%q): owners %q, refused %+v; want it refused as not-a-terraform-organization", text, texts(got.Owners), got.Refused)
		}
	}
	got := ReadDeclarations("terraform:acme")
	want := []Declaration{{Namespace: NamespaceTerraform, Scope: ScopeOwner, Name: "acme"}}
	if !slices.Equal(got.Owners, want) {
		t.Errorf("terraform:acme declares %+v, want %+v", got.Owners, want)
	}
}

// TestTheNamespacesDeclaredByNameAreGitHubAndTerraform: the namespaces a
// declaration names its owners in by their name are github and terraform,
// in order, and each reads a name as an owner of its own; aws, saml and
// issuer name theirs by an id, an ARN or a URL, and are not among them.
func TestTheNamespacesDeclaredByNameAreGitHubAndTerraform(t *testing.T) {
	got := NamespacesByName()
	if want := []Namespace{NamespaceGitHub, NamespaceTerraform}; !slices.Equal(got, want) {
		t.Fatalf("NamespacesByName() = %q, want %q", got, want)
	}
	for _, n := range got {
		read := ReadDeclarations(string(n) + ":acme")
		want := []Declaration{{Namespace: n, Scope: ScopeOwner, Name: "acme"}}
		if !n.ByName() || !slices.Equal(read.Owners, want) {
			t.Errorf("%s: ByName() = %v, %s:acme declares %+v, refused %+v; want %+v", n, n.ByName(), n, read.Owners, read.Refused, want)
		}
	}
	for _, n := range []Namespace{NamespaceAWS, NamespaceSAML, NamespaceIssuer} {
		if n.ByName() {
			t.Errorf("%s declares its owners by name", n)
		}
	}
}

// TestANameIsReadWithTheCharactersItsNamespaceGives: the characters a
// namespace gives as the ones an owner's name there holds, the ones a
// refused declaration's words name, are the ones a declared name is read
// with: a name holding one of them is declared, and a name holding any
// other printable character is refused. What a caller does to the
// characters it was given changes no name read after. A namespace that
// declares no owner by name gives none.
func TestANameIsReadWithTheCharactersItsNamespaceGives(t *testing.T) {
	for _, n := range NamespacesByName() {
		given := n.NameCharacters()
		for i := range given {
			given[i] = CharRange{'!', '~'}
		}
		set := n.NameCharacters()
		if len(set) == 0 {
			t.Errorf("%s gives no characters an owner's name there holds", n)
		}
		for c := rune('!'); c <= '~'; c++ {
			line := string(n) + ":a" + string(c) + "b"
			got := ReadDeclarations(line)
			holds := slices.ContainsFunc(set, func(cr CharRange) bool { return cr.First <= c && c <= cr.Last })
			if declared := len(got.Owners) == 1 && len(got.Refused) == 0; declared != holds {
				t.Errorf("%q declared %t; %s gives %q as a name's characters, holding %q: %t", line, declared, n, set, string(c), holds)
			}
		}
	}
	for _, n := range []Namespace{NamespaceAWS, NamespaceSAML, NamespaceIssuer} {
		if got := n.NameCharacters(); len(got) != 0 {
			t.Errorf("%s declares no owner by name and gives %q as a name's characters", n, got)
		}
	}
}

// TestATerraformOrganizationIsNamedByItsName: terraform:acme names the
// organization acme pinned under terraform, and no GitHub owner of that
// name, nor an organization pinned by an id, which a declaration by name
// does not write. Two names that differ in letter case alone may be one
// organization, since no sentence read says how HashiCorp compares them,
// and are spelled alike; names that differ otherwise are two.
func TestATerraformOrganizationIsNamedByItsName(t *testing.T) {
	read := func(text string) Declaration {
		t.Helper()
		got := ReadDeclarations(text)
		if len(got.Owners) != 1 {
			t.Fatalf("ReadDeclarations(%q): owners %+v, refused %+v", text, got.Owners, got.Refused)
		}
		return got.Owners[0]
	}
	acme, other := read("terraform:acme"), read("terraform:Acme")
	facts := hcpTerraformFacts()
	byID := Owner{Issuer: hcpIssuer, Namespace: NamespaceTerraform, Scope: ScopeOwner, Kind: KindID, Value: "org-AbC123"}
	for _, c := range []struct {
		name string
		got  bool
		want bool
	}{
		{"names the organization pinned by its name", acme.Names(hcpTerraformName("acme"), facts), true},
		{"names no organization of another name", acme.Names(hcpTerraformName("beta"), facts), false},
		{"names no organization in another case", other.Names(hcpTerraformName("acme"), facts), false},
		{"names no GitHub owner of the same name", acme.Names(githubName("acme"), githubFacts()), false},
		{"names no organization pinned by its id", acme.Names(byID, facts), false},
		{"may be one organization with a name in another case", acme.MayBeOneOwnerWith(other), true},
		{"is not one organization with another name", acme.MayBeOneOwnerWith(read("terraform:beta")), false},
		{"is not one owner with a GitHub owner of the same name", acme.MayBeOneOwnerWith(read("github:acme")), false},
		{"is the organization's declaration spelled in another case", other.SpelledLike(hcpTerraformName("acme")), true},
		{"would name the organization were names one in every case", other.NamesInAnotherCase(hcpTerraformName("acme"), facts), true},
	} {
		if c.got != c.want {
			t.Errorf("%s: %v, want %v", c.name, c.got, c.want)
		}
	}
}

// TestDeclarationFields: each declaration carries the typed owner it names,
// the fields a pin is matched against.
func TestDeclarationFields(t *testing.T) {
	got := ReadDeclarations("github:acme@123456\ngithub:beta\ngithub:@7\naws:111122223333\naws:o-a1b2c3d4e5\nsaml:arn:aws:iam::111122223333:saml-provider/Name\nissuer:https://oidc.example.com\nterraform:acme")
	if got.Overrun != nil {
		t.Fatalf("%+v", got.Overrun)
	}
	want := []Declaration{
		{Namespace: NamespaceAWS, Scope: ScopeAccount, Value: "111122223333"},
		{Namespace: NamespaceAWS, Scope: ScopeOrganisation, Value: "o-a1b2c3d4e5"},
		{Namespace: NamespaceGitHub, Scope: ScopeOwner, ID: "7"},
		{Namespace: NamespaceGitHub, Scope: ScopeOwner, Name: "acme", ID: "123456"},
		{Namespace: NamespaceGitHub, Scope: ScopeOwner, Name: "beta"},
		{Namespace: NamespaceIssuer, Scope: ScopeTenant, Value: "https://oidc.example.com"},
		{Namespace: NamespaceSAML, Scope: ScopeProvider, Value: "arn:aws:iam::111122223333:saml-provider/Name"},
		{Namespace: NamespaceTerraform, Scope: ScopeOwner, Name: "acme"},
	}
	if !slices.Equal(got.Owners, want) {
		t.Fatalf("owners\n got %+v\nwant %+v", got.Owners, want)
	}
}

// TestDeclarationBounds: past any bound the whole input is refused, as a
// document past its bound is, with the bound it went past and by how much,
// which internal/report words; at the bound it is read.
func TestDeclarationBounds(t *testing.T) {
	line := func(n int) string { return "github:" + strings.Repeat("a", n-len("github:")) }
	lines := func(n int) string {
		var b strings.Builder
		for i := range n {
			b.WriteString("github:o" + strconv.Itoa(i) + "\n")
		}
		return b.String()
	}
	within := []string{
		line(MaxDeclarationLineBytes),
		lines(MaxDeclarationLines),
		strings.Repeat(line(MaxDeclarationLineBytes-1)+"\n", MaxDeclarationBytes/MaxDeclarationLineBytes)[:MaxDeclarationBytes],
	}
	for _, text := range within {
		if got := ReadDeclarations(text); got.Overrun != nil {
			t.Errorf("a declaration of %d bytes and %d lines was refused: %+v", len(text), strings.Count(text, "\n"), got.Overrun)
		}
	}
	tooManyBytes := strings.Repeat(line(MaxDeclarationLineBytes-1)+"\n", MaxDeclarationBytes/MaxDeclarationLineBytes+1)
	beyond := map[string]struct {
		text string
		want Overrun
	}{
		"a line past its bound":                   {line(MaxDeclarationLineBytes + 1), Overrun{Bound: LineBytes, Line: 1, Size: MaxDeclarationLineBytes + 1}},
		"too many lines":                          {lines(MaxDeclarationLines + 1), Overrun{Bound: DeclarationLines, Size: MaxDeclarationLines + 1}},
		"too many bytes":                          {tooManyBytes, Overrun{Bound: DeclarationBytes, Size: len(tooManyBytes)}},
		"a long line beside one":                  {"github:acme\n" + line(MaxDeclarationLineBytes+1), Overrun{Bound: LineBytes, Line: 2, Size: MaxDeclarationLineBytes + 1}},
		"a long line ending in a carriage return": {"github:acme\r\n" + line(MaxDeclarationLineBytes+1) + "\r\n", Overrun{Bound: LineBytes, Line: 2, Size: MaxDeclarationLineBytes + 1}},
	}
	for name, c := range beyond {
		got := ReadDeclarations(c.text)
		if got.Overrun == nil || *got.Overrun != c.want || got.Owners != nil || got.Refused != nil {
			t.Errorf("%s: read as %+v, %d owners and %d refusals, want the whole input refused past %+v", name, got.Overrun, len(got.Owners), len(got.Refused), c.want)
		}
	}
}

// TestSpelledLike: a declaration is spelled like an owner when it is that
// owner's declaration in another letter case, which is the one miss a
// user can mend by changing letters: names compare exactly. The owner's
// own declaration, another owner's, and an owner that cannot be declared
// are not.
func TestSpelledLike(t *testing.T) {
	acme := Owner{Issuer: githubIssuer, Namespace: NamespaceGitHub, Scope: ScopeOwner, Kind: KindName, Value: "acme"}
	repository := Owner{Issuer: githubIssuer, Namespace: NamespaceGitHub, Scope: ScopeRepository, Kind: KindID, Value: "456789"}
	for text, want := range map[string]bool{
		"github:Acme":      true,
		"github:ACME":      true,
		"github:acme":      false,
		"github:acme-evil": false,
		"github:@456789":   false,
	} {
		d := declare(t, text)[0]
		if got := d.SpelledLike(acme); got != want {
			t.Errorf("%s spelled like github:acme: %v, want %v", text, got, want)
		}
		if d.SpelledLike(repository) {
			t.Errorf("%s spelled like a repository, which has no declaration", text)
		}
	}
}

// TestTwoDeclarationsMayBeOneOwner: two declarations may name one owner
// where nothing they say tells two owners apart: a GitHub name declared
// beside an id, or beside a name and id that holds it, or names that
// differ in letter case alone, which the census may not say are two. Two
// names, or two ids, that differ, are two owners at any one time, and so
// are owners of other namespaces or scopes, and an AWS account beside
// another.
func TestTwoDeclarationsMayBeOneOwner(t *testing.T) {
	for _, c := range []struct {
		a, b string
		one  bool
	}{
		{"github:acme", "github:@123456", true},
		{"github:acme", "github:acme@123456", true},
		{"github:acme@123456", "github:@123456", true},
		{"github:acme", "github:ACME", true},
		{"github:acme", "github:globex", false},
		{"github:@123456", "github:@999", false},
		{"github:acme@123456", "github:globex@999", false},
		{"github:acme@123456", "github:acme@999", false},
		{"github:acme@123456", "github:globex", false},
		{"aws:111122223333", "aws:444455556666", false},
		{"aws:111122223333", "aws:o-aaaaaaaaaa", false},
		{"github:acme", "aws:111122223333", false},
	} {
		a, b := ReadDeclarations(c.a).Owners[0], ReadDeclarations(c.b).Owners[0]
		if got := a.MayBeOneOwnerWith(b); got != c.one || b.MayBeOneOwnerWith(a) != got {
			t.Errorf("%s beside %s: may be one owner %v, want %v", c.a, c.b, got, c.one)
		}
	}
}
