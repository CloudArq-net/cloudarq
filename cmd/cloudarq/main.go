// Command cloudarq turns a cloud trust policy into the list of who it
// admits.
//
// It answers one question, offline: it reads the document it is given,
// consults NO_COLOR, writes to standard output and standard error, and
// opens no network connection. Every word of every answer comes from
// internal/report, which is also what the WebAssembly engine returns, so
// that the two cannot say different things about the same document.
//
// Another command, opens, holds what a Terraform plan makes of each role's
// trust against what it is now, and says who newly gets in; it reads the plan
// it is given and nothing else.
//
// A third, oracle, writes the calls that have AWS's own reasoner
// check those answers and reads the replies back; the person who runs it
// makes the calls. It too opens no network connection, and the one file it
// writes is the one it was told to.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
)

// The exit codes of cloudarq admits, which are a documented part of the
// surface: a script that reads them must keep working across releases.
// They are this command's; cloudarq-collect writes its own, and its 3 says
// a bundle was written in part.
const (
	// exitAnswered is the answer, whatever the answer. With no --fail-on
	// and no --fail-on-unknown, a policy that admits everyone exits 0: the
	// code says whether the question was answered, never what the answer
	// was, since the command does not rank what it read.
	exitAnswered = 0
	// exitUnread is an input the engine could not read: the document, or
	// the token given to --token. The answer still goes to standard output.
	exitUnread = 1
	// exitUsage is a command line this version does not understand, an
	// --owner the engine does not read as an owner included, and an
	// --owners file the command cannot read or that holds one.
	exitUsage = 2
	// exitThreshold is an answered question that met the gate the user set
	// with --fail-on or --fail-on-unknown: a grant admitted at the ring the
	// user named or beyond it, or one whose place is not exact. The ring
	// is the user's threshold, not the command's ranking, and the answer
	// written is the same answer. Exit 1 and 2 come before it: an input
	// not read, or a command line not understood, is said as such.
	exitThreshold = 3
	// exitCannotTell is cloudarq opens' own: no door is known to open, and
	// of something in the plan it can't be told. It is never exit 0, so
	// that a pipeline doesn't take it for a pass.
	exitCannotTell = 4
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, terminal(os.Stdout)))
}

// run is the whole command behind one seam, so that the tests can hand it
// the streams and the one thing it may not ask a pipe: whether the reader
// is a terminal.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, isTerminal bool) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "admits":
		return admits(args[1:], stdin, stdout, stderr, isTerminal)
	case "opens":
		return opens(args[1:], stdin, stdout, stderr)
	case "oracle":
		return runOracle(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "cloudarq", version())
		return exitAnswered
	}
	fmt.Fprintf(stderr, "cloudarq: %+q is not a command.\n", args[0])
	usage(stderr)
	return exitUsage
}

// version is the module version Go recorded in this binary: the tag for
// `go install …@v0.1.0`, the pseudo-version of the commit for a build inside
// a git checkout.
func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return versionOf("")
	}
	return versionOf(info.Main.Version)
}

// versionOf is a recorded module version as the command prints it: without
// its leading v, and 0.0.0-dev when Go recorded none, which a build outside
// a module download and outside a git checkout records as "(devel)".
func versionOf(recorded string) string {
	if recorded == "" || recorded == "(devel)" {
		return "0.0.0-dev"
	}
	return strings.TrimPrefix(recorded, "v")
}

// terminal reports whether the answer is going to a terminal that draws
// colour, which is the only fact about the environment that changes what is
// written.
func terminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0 && drawsColour(f)
}

// usage is the whole surface, including the exit codes: a code a script
// reads is part of the contract and belongs where the contract is written.
func usage(w io.Writer) {
	fmt.Fprint(w, `usage: cloudarq admits <file|-> [flags]
       cloudarq admits --dialect azure <file|-> [--owner <o>]... [--owners <f>]... [--json] [--explain]
       cloudarq admits --dialect gcp <file|-> [--owner <o>]... [--owners <f>]... [--json] [--explain]
       cloudarq admits --bundle <file|-> [--owner <o>]... [--owners <f>]... [--json]
       cloudarq admits <any form above> [--fail-on <ring>] [--fail-on-unknown]
       cloudarq opens <plan.json|-> [--owner <o>]... [--owners <f>]... [--fail-on <ring>]
       cloudarq oracle write <directory> --out <file> [--max-calls <n>]
       cloudarq oracle score <calls> <replies>
       cloudarq version

admits reads an AWS trust policy and prints who it admits: the rings of
distance each grant lands in, from anyone at all to your own people, what
could narrow them that was not read, and then one paragraph per grant, with
the claims it names, the notes the engine recorded, a token the grant
admits, and where in the document the statement is written. With --dialect
azure it reads one workload identity's federated identity credentials
instead, and answers who can sign in as it through them, one grant per
credential. With --dialect gcp it reads the providers of one Google Cloud
workload identity pool instead, and answers who can obtain a federated
token through them, one grant per provider; what that token reaches is
granted by allow policies, which it does not read. "-" reads standard
input.

  --json         print the answer as the versioned JSON schema instead
  --owner <o>    declare an owner as yours, as github:acme, github:@123456,
                 aws:111122223333, saml:<provider ARN>, issuer:<issuer
                 URL>, or terraform:acme for an organization at
                 app.terraform.io; repeat it for each. An owner nobody
                 declared is a named outsider, and one the engine does not
                 read is refused with exit code 2. Written after not:, as
                 not:aws:111122223333, it answers that the owner is not
                 yours, whatever else would make it yours: a named
                 outsider, a SAML provider's sign-ins too, not known. not: of
                 the account a bundle was read from, or of a provider its
                 IAM Identity Center roles trust, is refused with exit
                 code 2 too
  --owners <f>   declare as yours the owners in the file f, one a line,
                 each taken or refused as --owner takes or refuses it; a
                 blank line declares nothing. Beside --owner, or given
                 again, every owner of each is declared. A path such as
                 /dev/fd/3 reads a descriptor the command inherited, so
                 the owners need not be on the command line
  --token <t>    read a token, decoded payload or whole, and print for each
                 grant whether it is admitted and why
  --narrow <n>   narrow a way in of your own to the runs you name, as
                 <grant>[.<population>]=<claim>:<value>, the grant and its
                 population numbered as the answer numbers them: for
                 GitHub's tokens, environment:<name> or ref:<git ref>, as
                 1=environment:prod; and, before one of them and a comma,
                 repository:<owner>/<repository>, as
                 1=repository:acme/app,environment:prod, where the way in
                 lets in any repository of the owner. The value is
                 everything after the claim's first colon, commas
                 included. The engine adds those conditions under
                 StringEquals to the statement, proves on the policy
                 read again that it lets in no run it did not, and prints
                 the edit after the answer, or why it is not proven;
                 repeat it for each population, and each is proven alone,
                 on the policy as it is now: make one, then ask again for
                 the next. It takes no --bundle, --token or --dialect but
                 aws
  --explain      print on standard error what the command reads and calls
                 before it answers; after it, for each grant, who it lets
                 in, how its statement, credential, provider or member
                 lets them in, what is asked of their owners and how to
                 shut them out, with, for a trust policy, the principal as
                 written and the digest of the policy a proven fix leaves,
                 since a proven fix to an Entra credential or to a Google
                 Cloud binding is made in that cloud and leaves no
                 document; and, when a ring's place rests on the engine's
                 reading of AWS's documentation, the sentences it read
  --no-color     never mark the output; NO_COLOR in the environment does
                 the same, and a pipe is never marked
  --dialect <d>  read the document as aws, an AWS trust policy, which is
                 the default; as azure, the Microsoft Entra federated
                 identity credentials of one application or user-assigned
                 managed identity, one or a list, as Microsoft Graph or
                 Azure Resource Manager returns them; or as gcp, the
                 providers of one Google Cloud workload identity pool, one
                 or a list, as Google's IAM API returns them with no page
                 after. --token takes no --dialect but aws, since a token
                 is explained against an AWS trust policy only, and
                 --bundle takes no --dialect, since a bundle names its own
                 provider
  --fail-on <ring>
                 exit 3 when a grant is admitted at this ring or beyond
                 it: anyone, platform, outsider, yours or people, given
                 once. A grant on the line of SAML sign-ins counts as
                 anyone, and so does a SAML provider answered as not
                 yours, since the answer says whose it is and not whom it
                 signs in; so do a ring of anyone the answer leaves not
                 ruled out, and a bundle whose list of roles or doors
                 was refused or capped: a Google Cloud project without
                 Cloud Asset read fails every --fail-on until that read
                 is granted. An Entra list of subscriptions capped or
                 refused after its first page stays partial and is not
                 counted. A condition the engine did not evaluate is
                 already placed at the widest ring it could reach. A
                 grant to a cloud service meets no ring, since who may
                 make the service act is not in the document: a service
                 whose callers are wide open passes --fail-on, and only
                 --fail-on-unknown fails on it. IAM Roles Anywhere,
                 which hands the session to whoever holds a certificate,
                 and "*" for every service count as anyone. Your own
                 people, an IAM Identity Center role's or a SAML
                 provider declared as yours, meet the ring of people and
                 none beyond it. The answer written is the same. It
                 takes no --token beside it
  --fail-on-unknown
                 exit 3 when an admitted grant's place is not exact,
                 whatever its ring, a grant to a cloud service or to SAML
                 sign-ins included; when the answer places nobody and
                 says who gets in is not known, as of a document with no
                 statement; and, with --bundle, when the collector was
                 refused or capped, or noted what it does not read, as
                 every Entra and Google Cloud bundle notes, so it fails
                 on every such bundle. It takes no --token beside it
  --bundle <f>   read a bundle cloudarq-collect wrote and answer every door
                 in it: each role of an AWS account as admits answers its
                 trust policy, with the account the bundle was read from,
                 and any SAML provider its IAM Identity Center roles trust,
                 recognised as yours; each application and managed
                 identity of an Entra tenant from its federated identity
                 credentials, deleting one proven only where every one was
                 read whole, and those Microsoft refused or capped as not
                 known, and each other organisation's application from the
                 tenant it is registered in, beside what it was granted in
                 this one; and each service account of a Google Cloud
                 project, who can act as it through workload identity
                 federation, and each resource whose allow policy binds a
                 pool's principal or anyone, who can hold a role on it
                 that way, from the allow policies that apply to it and
                 the providers of its members' pools, removing a member
                 from a binding proven only where every one of these was
                 read whole, and a door not read whole as not known; with
                 --json, print them as findings, cloudarq.findings/v1

exit codes:
  0  the question was answered, whatever the answer
  1  an input was not read: the file could not be opened, the document or
     the token was not what it claimed to be, or the owners declared were
     past what the engine reads. The reason goes to standard error, and the
     answer to standard output whenever the engine was given bytes at all
  2  this command line was not understood, an --owner the engine does not
     read as an owner included, alone or beside the other owners or what a
     bundle recognises, an --owners file it cannot read or that holds such
     an owner, and a --narrow that names no population of the answer:
     the flag and the reason go to standard error, and no answer is
     written
  3  the question was answered, and the answer met --fail-on or
     --fail-on-unknown; with neither flag, admits never exits 3

in CI, fail the job when a role lets in anyone but your own accounts
(the account read is yours; declare the others):
  cloudarq-collect aws > account.json || [ $? -eq 3 ]
  cloudarq admits --bundle account.json --fail-on outsider \
    --owner aws:111122223333
a partial read (cloudarq-collect's exit 3) still writes the bundle, and the
gate then runs on what was read, except that a bundle whose list of roles
or doors was refused or capped fails every --fail-on, as a Google Cloud
project without Cloud Asset read does until that read is granted. A role a cloud
service assumes passes --fail-on, whoever may make the service act;
--fail-on-unknown fails on it
`)
}
