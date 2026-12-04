package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/report"
)

// admits is the subcommand that answers: `cloudarq admits policy.json`. It
// reads the document, hands it to the report and writes what comes back.
// It decides three things and nothing else — whether to mark the output,
// which rendering to write, and the exit code — because every word of the
// answer is composed in internal/report.
func admits(args []string, stdin io.Reader, stdout, stderr io.Writer, isTerminal bool) int {
	flags := flag.NewFlagSet("admits", flag.ContinueOnError)
	// The flag package writes a flag it does not know as it was given, so
	// it writes nothing here: its reason is written below, with what the
	// flag hides named where it stands.
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	asJSON := flags.Bool("json", false, "print the answer as the versioned JSON schema")
	token := flags.String("token", "", "a token, as a decoded payload or whole")
	var owners []string
	// refused is the first --owner this flag does not take, and why. The
	// flag package would echo it quoted as the toolchain's Unicode tables
	// say, keeping a letter one build calls printable and escaping it on
	// another, so the command echoes it itself, once the command line is
	// read, in ASCII and in the flag package's own words.
	var refused *invalidValue
	flags.Func("owner", "an owner declared as yours, as github:acme; repeat it for each", func(owner string) error {
		why := ""
		switch {
		// One flag declares one owner: the engine reads a declaration a
		// line, and a line break would declare a second one the reader of
		// the command line never saw as its own flag.
		case strings.ContainsAny(owner, "\n\r"):
			why = "an owner is one line; give each owner its own --owner"
		// An owner the engine would refuse is a value this flag does not
		// take: a script that mistyped one learns it from the exit code,
		// as it would of any other flag, rather than from a line inside an
		// answer it may never read.
		default:
			why = report.OwnerRefused(owner)
		}
		switch {
		case why == "":
			owners = append(owners, owner)
		case refused == nil:
			refused = &invalidValue{owner, why}
		}
		return nil
	})
	// Each --narrow names a population of the answer and who should get
	// in. A value this flag does not take is refused as an --owner is, in
	// the flag package's words and quoted in ASCII by the command itself.
	var narrowings []report.Narrowing
	var refusedNarrowing *invalidValue
	flags.Func("narrow", "narrow a way in of your own, as 1=environment:prod; repeat it for each", func(value string) error {
		n, why := readNarrowing(value)
		switch {
		case why == "":
			narrowings = append(narrowings, n)
		case refusedNarrowing == nil:
			refusedNarrowing = &invalidValue{value, why}
		}
		return nil
	})
	explain := flags.Bool("explain", false, "print what the command reads and calls, on standard error")
	noColour := flags.Bool("no-color", false, "never mark the output")
	bundle := flags.String("bundle", "", "a bundle cloudarq-collect wrote, every role or door in it answered")
	// The dialect is the reader's to name: an Azure credential read as an
	// AWS trust policy is still read, so no guess between the dialects
	// would be safe. A value it does not take is refused as an --owner is,
	// in the flag package's words and quoted in ASCII by the command itself.
	dialect, dialectGiven := dialectAWS, false
	var refusedDialect *invalidValue
	flags.Func("dialect", "the dialect the document is read in: aws, azure or gcp", func(value string) error {
		dialectGiven = true
		switch value {
		case dialectAWS, dialectAzure, dialectGCP:
			dialect = value
		default:
			if refusedDialect == nil {
				refusedDialect = &invalidValue{value, "the dialects read are aws, azure and gcp"}
			}
		}
		return nil
	})

	paths, err := parse(flags, args)
	if err != nil {
		// The reason, and then the usage once, as the flag package would
		// write them: -h asks for the usage and has no reason.
		if err != flag.ErrHelp {
			fmt.Fprintln(stderr, report.WithoutControls(err.Error()))
		}
		usage(stderr)
		return exitUsage
	}
	if refused != nil {
		fmt.Fprintf(stderr, "invalid value %s for flag -owner: %s\n", strconv.QuoteToASCII(refused.value), refused.why)
		usage(stderr)
		return exitUsage
	}
	if refusedDialect != nil {
		fmt.Fprintf(stderr, "invalid value %s for flag -dialect: %s\n", strconv.QuoteToASCII(refusedDialect.value), refusedDialect.why)
		usage(stderr)
		return exitUsage
	}
	if refusedNarrowing != nil {
		fmt.Fprintf(stderr, "invalid value %s for flag -narrow: %s\n", strconv.QuoteToASCII(refusedNarrowing.value), refusedNarrowing.why)
		usage(stderr)
		return exitUsage
	}
	// A narrowing names a population of one AWS trust policy's answer,
	// which a bundle's roles, a token's explanation and the other
	// dialects' answers are not.
	if len(narrowings) > 0 {
		beside := ""
		switch {
		case *bundle != "":
			beside = "--bundle"
		case *token != "":
			beside = "--token"
		case dialect != dialectAWS:
			beside = "--dialect " + dialect
		}
		if beside != "" {
			fmt.Fprintf(stderr, "cloudarq admits: --narrow names a population of one AWS trust policy's answer, so it takes no %s beside it.\n", beside)
			usage(stderr)
			return exitUsage
		}
	}
	if *bundle != "" {
		if dialectGiven {
			fmt.Fprintln(stderr, "cloudarq admits: a bundle names its own provider, so --bundle takes no --dialect beside it.")
			usage(stderr)
			return exitUsage
		}
		if len(paths) != 0 || *token != "" {
			fmt.Fprintln(stderr, "cloudarq admits: --bundle answers every role or door of the bundle it names, and takes no document and no --token beside it.")
			usage(stderr)
			return exitUsage
		}
		if *explain {
			plan(stderr, *bundle, "", owners)
		}
		options := report.Options{Colour: isTerminal && !*noColour && os.Getenv("NO_COLOR") == ""}
		return admitsBundle(*bundle, stdin, stdout, stderr, owners, options, *asJSON, *explain)
	}
	if len(paths) != 1 {
		fmt.Fprintf(stderr, "cloudarq admits: one document, given as a path or as \"-\"; %d were given.\n", len(paths))
		usage(stderr)
		return exitUsage
	}
	if dialect != dialectAWS && *token != "" {
		fmt.Fprintf(stderr, "cloudarq admits: --token explains a token against an AWS trust policy only, so it takes no --dialect %s beside it.\n", dialect)
		usage(stderr)
		return exitUsage
	}
	if *explain {
		plan(stderr, paths[0], *token, owners)
	}
	document, err := read(paths[0], stdin)
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq admits:", report.WithoutControls(err.Error()))
		return exitUnread
	}

	// NO_COLOR is honoured when it is set to anything but the empty string,
	// which is what no-color.org specifies; it is the only variable this
	// command reads, and a pipe is never marked whatever it says.
	options := report.Options{Colour: isTerminal && !*noColour && os.Getenv("NO_COLOR") == ""}

	declared := []byte(strings.Join(owners, "\n"))
	if *token != "" {
		explanation := report.ExplanationFor(document, []byte(*token), declared)
		write(stdout, explanation.JSON(), explanation.Text(options), *asJSON)
		return refusal(stderr, explanation.Error, explanation.Token.Error)
	}
	if len(narrowings) > 0 && report.AnswerFor(document, declared).Error == "" {
		return admitsNarrowing(document, declared, narrowings, options, stdout, stderr, *asJSON, *explain)
	}
	answer, encoded, rendered := answerIn(dialect, document, declared, options)
	write(stdout, encoded, rendered, *asJSON)
	if *explain {
		lines(stderr, answer.ExplainWays(""))
		cite(stderr, answer)
	}
	return refusal(stderr, answer.Error)
}

// admitsNarrowing answers an AWS trust policy the engine reads with the
// owners declared and each narrowing named said on the fix of its
// population: as JSON, or as the answer and then the narrowings. A
// narrowing that names no population of the answer is a command line not
// understood, and nothing is answered.
func admitsNarrowing(document, declared []byte, narrowings []report.Narrowing, options report.Options, stdout, stderr io.Writer, asJSON, explain bool) int {
	answer, err := report.AnswerNarrowing(document, declared, narrowings)
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq admits: --narrow:", err)
		return exitUsage
	}
	text := answer.Text(options)
	if said := answer.NarrowingLines(); len(said) > 0 {
		text += "\n" + strings.Join(said, "\n") + "\n"
	}
	write(stdout, answer.JSON(), text, asJSON)
	if explain {
		lines(stderr, answer.ExplainWays(""))
		cite(stderr, answer)
	}
	return refusal(stderr, answer.Error)
}

// narrowingForm is the form --narrow takes, as its refusal says it.
const narrowingForm = "a narrowing is <grant>[.<population>]=<claim>:<value>, the grant and the population numbered from 1 as the answer numbers them, as 1=environment:prod; to name a repository too, write it first, then a comma, as 1=repository:acme/app,environment:prod; the value is everything after the claim's first colon, commas included"

// repositoryFirst is what a narrowing that names a repository begins
// with, after the =.
const repositoryFirst = "repository:"

// readNarrowing reads one --narrow: a grant's number and, after a dot, a
// population's, each a number written in digits alone with no leading
// zero, a population's not 0; then =, and, where it names one first, a
// repository, repository:<owner>/<repository> up to the first comma, since
// a repository's name holds no comma, and that comma; then a claim, a
// colon and the value, which is everything after the first colon, commas
// included. A repository is read only there: after a claim, it is part of
// the value. why is empty where it is read, and says why where it is not.
func readNarrowing(value string) (report.Narrowing, string) {
	if strings.ContainsAny(value, "\n\r") {
		return report.Narrowing{}, "a narrowing is one line; give each its own --narrow"
	}
	at, wanted, found := strings.Cut(value, "=")
	var repository string
	if rest, first := strings.CutPrefix(wanted, repositoryFirst); first {
		if named, after, comma := strings.Cut(rest, ","); comma {
			repository, wanted = named, after
			if repository == "" {
				return report.Narrowing{}, narrowingForm
			}
		}
	}
	claim, named, colon := strings.Cut(wanted, ":")
	numbers := strings.Split(at, ".")
	if !found || !colon || claim == "" || named == "" || repository != "" && claim+":" == repositoryFirst || len(numbers) > 2 {
		return report.Narrowing{}, narrowingForm
	}
	var read [2]int
	for i, number := range numbers {
		// nine digits at most, so that the number is an int on every
		// platform the command is built for
		// a number is written as the answer writes it, with no leading
		// zero; and a population written is one of the grant's, from 1,
		// since 0 is what one not written stands for
		if number == "" || len(number) > 9 || strings.Trim(number, "0123456789") != "" ||
			len(number) > 1 && number[0] == '0' || i == 1 && number == "0" {
			return report.Narrowing{}, narrowingForm
		}
		read[i], _ = strconv.Atoi(number)
	}
	return report.Narrowing{Grant: read[0], Population: read[1], Claim: claim, Value: named, Repository: repository}, ""
}

// answerIn answers a document in the dialect named, with the owners
// declared, and gives the answer with its JSON and its text, each of which
// says the dialect when it is not AWS's.
func answerIn(dialect string, document, owners []byte, options report.Options) (report.Answer, []byte, string) {
	switch dialect {
	case dialectAzure:
		a := report.AzureAnswerFor(document, owners)
		return a.Answer, a.JSON(), a.Text(options)
	case dialectGCP:
		a := report.GCPAnswerFor(document, owners)
		return a.Answer, a.JSON(), a.Text(options)
	}
	a := report.AnswerFor(document, owners)
	return a, a.JSON(), a.Text(options)
}

// admitsBundle answers every door of a bundle with the owners declared, by
// the reader of the provider the bundle names, read before anything else
// of it: an AWS account's roles, an Entra tenant's applications and
// managed identities, or a Google Cloud project's service accounts. A
// bundle that names none of the three is refused in words that name them.
// A bundle the engine does not read, or a door it does not read, is exit
// code 1 with the reason on standard error; the findings still go to
// standard output, as one document's answer does.
func admitsBundle(path string, stdin io.Reader, stdout, stderr io.Writer, owners []string, options report.Options, asJSON, explain bool) int {
	raw, err := readUpTo(path, stdin, report.MaxBundleBytes)
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq admits:", report.WithoutControls(err.Error()))
		return exitUnread
	}
	declared := []byte(strings.Join(owners, "\n"))
	switch report.BundleProvider(raw) {
	case "aws":
		return admitsAccount(raw, stdout, stderr, declared, options, asJSON, explain)
	case "azure":
		return admitsTenant(raw, stdout, stderr, declared, options, asJSON, explain)
	case "gcp":
		return admitsProject(raw, stdout, stderr, declared, options, asJSON, explain)
	}
	if asJSON {
		write(stdout, report.UnreadFindings(raw), "", true)
	}
	fmt.Fprintln(stderr, "cloudarq admits:", report.UnreadBundle(raw))
	return exitUnread
}

// admitsAccount answers every role of an AWS account's bundle with the
// owners declared, and the account the bundle was read from recognised as
// the reader's: as the findings JSON, or as each role's answer under its
// name.
func admitsAccount(raw []byte, stdout, stderr io.Writer, declared []byte, options report.Options, asJSON, explain bool) int {
	b, err := report.ReadBundle(raw)
	if asJSON {
		write(stdout, report.Findings(raw, declared, "cloudarq "+version()), "", true)
	}
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq admits:", err)
		return exitUnread
	}
	code := exitAnswered
	asked := b.Suggested(declared)
	for i, role := range b.Roles {
		answer, moves := b.Finding(role, declared)
		if !asJSON {
			if i > 0 {
				io.WriteString(stdout, "\n")
			}
			fmt.Fprintf(stdout, "%s  %s\n\n", strconv.QuoteToASCII(role.Name), strconv.QuoteToASCII(role.Arn))
			// The service these words name is a path segment, which the
			// reader holds to printable ASCII, so nothing a terminal
			// acts on reaches them.
			if role.Managed != nil {
				fmt.Fprintf(stdout, "%s\n%s\n\n", role.Managed.Sentence, role.Managed.Caption)
			}
			// What an owner the findings ask about would change of the
			// role: the owner is an AWS ID the reader holds to its pattern,
			// the question is the engine's, and the sentence is stripped of
			// what a terminal acts on where it is composed.
			for _, m := range moves {
				fmt.Fprintf(stdout, "%s · %s\n%s\n\n", m.Declaration, m.Question, m.Sentence)
			}
			io.WriteString(stdout, answer.Text(options))
		}
		// With --explain, who each grant lets in and how, the management
		// account of the bundle's AWS Organization and the Organization
		// itself asked about in the words the findings ask them in, and a
		// role AWS manages given the fix such a role has.
		if explain {
			lines(stderr, answer.Asking(asked).Managing(role.Managed).ExplainWays(role.Name))
		}
		if answer.Error != "" {
			fmt.Fprintf(stderr, "cloudarq admits: the role %s: %s\n", strconv.QuoteToASCII(role.Arn), answer.Error)
			code = exitUnread
		}
	}
	for _, r := range b.Refused {
		fmt.Fprintf(stderr, "cloudarq admits: the collector was refused %s: %s\n", strconv.QuoteToASCII(r.Call), strconv.QuoteToASCII(r.Code+": "+r.Message))
	}
	for _, limit := range b.Limits {
		fmt.Fprintln(stderr, "cloudarq admits: the collector says:", strconv.QuoteToASCII(limit))
	}
	return code
}

// admitsTenant answers every door of an Entra tenant's bundle with the
// owners declared, nothing recognised as the reader's: as the findings
// JSON, or as each door's answer under its name and ID, then what the
// bundle says of the tenant's service principals. A door whose
// credentials were refused or capped is answered as not known, which is an
// answer, so only a door whose credentials the engine did not read, as one
// document it does not read, is exit code 1; what the collector was refused
// and capped goes to standard error, as for an AWS account.
func admitsTenant(raw []byte, stdout, stderr io.Writer, declared []byte, options report.Options, asJSON, explain bool) int {
	b, err := report.ReadAzureBundle(raw)
	if asJSON {
		write(stdout, report.AzureFindings(raw, declared, "cloudarq "+version()), "", true)
	}
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq admits:", err)
		return exitUnread
	}
	code := exitAnswered
	for i, door := range b.Doors {
		answer := door.Answer(declared)
		if !asJSON {
			if i > 0 {
				io.WriteString(stdout, "\n")
			}
			fmt.Fprintf(stdout, "%s  %s\n\n", strconv.QuoteToASCII(door.Name), strconv.QuoteToASCII(door.ID))
			// The subscription's name and tenant are quoted in ASCII where
			// the sentence is composed, so nothing a terminal acts on
			// reaches it.
			if elsewhere := b.Elsewhere(door); elsewhere != "" {
				fmt.Fprintf(stdout, "%s\n\n", elsewhere)
			}
			// What else an agentIdentityBlueprint's credentials open, or
			// that an application may be one, or what a vendor's
			// application was granted, in sentences whose every part
			// passed through withoutControls where it was composed.
			io.WriteString(stdout, door.ReachText(options))
			io.WriteString(stdout, door.Text(answer, options))
		}
		if explain {
			lines(stderr, door.ExplainWays(answer))
		}
		if answer.Error != "" {
			fmt.Fprintf(stderr, "cloudarq admits: the %s %s: %s\n", door.Noun(), strconv.QuoteToASCII(door.ID), answer.Error)
			code = exitUnread
		}
	}
	// Where no door is held, that none is; then which lists were not read
	// and what no answer counts of the tenant, and what the bundle says of
	// the service principals, the vendors' among them known whole or
	// not, said once after every door, in sentences stripped of what a
	// terminal acts on where they were composed.
	if !asJSON {
		if len(b.Doors) > 0 {
			io.WriteString(stdout, "\n")
		}
		io.WriteString(stdout, b.NoDoorText(options))
		io.WriteString(stdout, b.TenantText(options))
		io.WriteString(stdout, b.ServicePrincipalsText(options))
	}
	for _, r := range b.Refused {
		on := ""
		if r.On != "" {
			on = " for " + strconv.QuoteToASCII(r.On)
		}
		fmt.Fprintf(stderr, "cloudarq admits: the collector was refused %s%s: %s\n", strconv.QuoteToASCII(r.Call), on, strconv.QuoteToASCII(r.Code+": "+r.Message))
	}
	for _, limit := range b.Limits {
		fmt.Fprintln(stderr, "cloudarq admits: the collector says:", strconv.QuoteToASCII(limit))
	}
	return code
}

// admitsProject answers every door of a Google Cloud project's bundle
// with the owners declared, nothing recognised as the reader's: each
// service account, and each resource whose allow policy binds a workload
// identity pool's principal or anyone. As the findings JSON, or as each
// door's answer under its name, a service account's display name and
// email, a resource's kind, or that Cloud Asset gave none, and full name,
// with a sentence in place of the service accounts' answers when the
// bundle holds none, and, once, what Cloud Asset's search holds where a
// resource it alone found is a door. A
// door whose policies, roles or pools were not all read whole is answered
// as not known, which is an answer, so only one whose answer the engine
// could not give is exit code 1; what the collector was refused and capped
// goes to standard error, as for an Entra tenant.
func admitsProject(raw []byte, stdout, stderr io.Writer, declared []byte, options report.Options, asJSON, explain bool) int {
	b, err := report.ReadGCPBundle(raw)
	if asJSON {
		write(stdout, report.GCPFindings(raw, declared, "cloudarq "+version()), "", true)
	}
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq admits:", err)
		return exitUnread
	}
	code := exitAnswered
	// block writes one block of the text, a door's answer under its head
	// or a sentence with none, one blank line after the block before it;
	// the findings JSON has none, and the text is rendered only for a block
	// written.
	blocks := 0
	block := func(head string, text func() string) {
		if asJSON {
			return
		}
		if blocks > 0 {
			io.WriteString(stdout, "\n")
		}
		blocks++
		if head != "" {
			fmt.Fprintf(stdout, "%s\n\n", head)
		}
		io.WriteString(stdout, text())
	}
	if len(b.Doors) == 0 {
		block("", func() string { return b.NoDoorWords() + "\n" })
	}
	// The doors are answered as the findings answer them, in their order
	// and under the same bound on what the answers hold, so that a door
	// the findings do not answer is one the text does not either.
	answers := b.Answering(declared)
	for _, door := range b.Doors {
		answer := answers.Door(door)
		block(strconv.QuoteToASCII(door.DisplayName)+"  "+strconv.QuoteToASCII(door.Email), func() string { return answer.Text(options) })
		if explain {
			lines(stderr, door.ExplainWays(answer))
		}
		if answer.Error != "" {
			fmt.Fprintf(stderr, "cloudarq admits: the service account %s: %s\n", strconv.QuoteToASCII(door.Email), answer.Error)
			code = exitUnread
		}
	}
	for _, resource := range b.Resources {
		answer := answers.Resource(resource)
		block(resource.KindWords()+"  "+strconv.QuoteToASCII(resource.Name), func() string { return answer.Text(options) })
		if explain {
			lines(stderr, resource.ExplainWays(answer))
		}
		if answer.Error != "" {
			fmt.Fprintf(stderr, "cloudarq admits: the %s %s: %s\n", resource.Noun(), strconv.QuoteToASCII(resource.Name), answer.Error)
			code = exitUnread
		}
	}
	if searched := b.SearchedWords(); searched != "" {
		block("", func() string { return searched + "\n" })
	}
	for _, r := range b.Refused {
		on := ""
		if r.On != "" {
			on = " for " + strconv.QuoteToASCII(r.On)
		}
		// A refusal Google answered carries a why only where the collector
		// knows more than Google's status says, a deleted pool's providers;
		// it follows Google's words, as the collector prints it.
		said := r.Why
		if r.Status != "" {
			said = r.Said()
			if r.Why != "" {
				said += "; " + r.Why
			}
		}
		fmt.Fprintf(stderr, "cloudarq admits: the collector was refused %s%s: %s\n", strconv.QuoteToASCII(r.Call), on, strconv.QuoteToASCII(said))
	}
	for _, limit := range b.Limits {
		fmt.Fprintln(stderr, "cloudarq admits: the collector says:", strconv.QuoteToASCII(limit))
	}
	return code
}

// invalidValue is a value of --owner or --dialect the flag does not take,
// and why.
type invalidValue struct{ value, why string }

// The dialects --dialect takes: an AWS trust policy, the default; one
// workload identity's Microsoft Entra federated identity credentials; and
// a Google Cloud workload identity pool's providers.
const (
	dialectAWS   = "aws"
	dialectAzure = "azure"
	dialectGCP   = "gcp"
)

// parse reads the flags wherever they appear, so that `admits f --json`
// and `admits --json f` are the same command. The standard flag package
// stops at the first argument that is not a flag, so what follows it is
// parsed again.
func parse(flags *flag.FlagSet, args []string) ([]string, error) {
	var paths []string
	for {
		if err := flags.Parse(args); err != nil {
			return nil, err
		}
		rest := flags.Args()
		if len(rest) == 0 {
			return paths, nil
		}
		paths, args = append(paths, rest[0]), rest[1:]
	}
}

// read takes the document as bytes and changes nothing about them: the
// offsets, the line numbers and the digests in the answer are into these
// exact bytes, so a trimmed newline or a re-encoding would make every one
// of them wrong. It stops one byte past the bound the engine reads, which
// is enough for the engine to refuse the document, so input of any length,
// a pipe that never closes or a device that never ends, costs no more than
// the bound.
func read(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return readBounded(stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBounded(f)
}

func readBounded(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, report.MaxDocumentBytes+1))
}

// readUpTo reads a path, or standard input for "-", one byte past bound and
// no further, as read does for a document.
func readUpTo(path string, stdin io.Reader, bound int) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(stdin, int64(bound)+1))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, int64(bound)+1))
}

// write puts the answer on standard output in the rendering that was
// asked for. The JSON is the engine's own bytes with one newline after
// them — the file a pipeline stores is the schema and nothing else —
// except for the characters a terminal would act on, which this command
// is the first surface to put in front of one.
//
// A failed write is deliberately not turned into an exit code here. The
// three codes are a documented part of the surface and none of them means
// "the answer could not be written"; the common failure is the reader
// closing the pipe, as `cloudarq admits p | head` does, which is not an
// error in what this command was asked. A fourth code for a failed write
// would change a documented surface, so none is added.
func write(stdout io.Writer, asJSON []byte, asText string, wantJSON bool) {
	if wantJSON {
		stdout.Write(append(inertOnATerminal(asJSON), '\n'))
		return
	}
	io.WriteString(stdout, asText)
}

// inertOnATerminal escapes the characters a terminal acts on that the
// schema leaves as it finds them. The answer's JSON is what encoding/json
// writes, which escapes the C0 range and passes the C1 range through;
// U+009B is the 8-bit control sequence introducer and does to a line what
// ESC [ does, and a Sid or a claim value is the user's bytes. They
// cannot be dropped the way the text rendering drops them — the JSON
// carries the document's values, and a value silently shortened is a wrong
// value — so each becomes the \u00XX escape that denotes it. The answer is
// the same answer and the same schema; an answer carrying none of them is
// written byte for byte as the engine composed it.
func inertOnATerminal(b []byte) []byte {
	if !bytes.ContainsFunc(b, actedOnByATerminal) {
		return b
	}
	const hex = "0123456789abcdef"
	out := make([]byte, 0, len(b)+8)
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if actedOnByATerminal(r) {
			out = append(out, '\\', 'u', '0', '0', hex[r>>4], hex[r&0xf])
		} else {
			out = append(out, b[i:i+size]...)
		}
		i += size
	}
	return out
}

// actedOnByATerminal is DEL and the C1 range, which is the range the
// encoder passes through: the C0 range below it is already escaped, as
// encoding/json escapes it, and the schema is defined as those bytes.
func actedOnByATerminal(r rune) bool { return r == 0x7f || (r >= 0x80 && r <= 0x9f) }

// refusal is the exit code, and the reason on standard error when there is
// one. The engine is total: what it could not read is stated in the answer
// rather than returned as an error, so the answer on standard output is
// complete either way and this only repeats the sentence for a reader who
// is piping the answer somewhere else.
func refusal(stderr io.Writer, reasons ...string) int {
	for _, reason := range reasons {
		if reason != "" {
			fmt.Fprintln(stderr, reason)
			return exitUnread
		}
	}
	return exitAnswered
}

// lines writes lines the report composed to standard error, as --explain
// prints them.
func lines(stderr io.Writer, composed []string) {
	for _, line := range composed {
		fmt.Fprintln(stderr, line)
	}
}

// cite is what --explain prints once the command has answered: when a
// ring's place rests on the engine's reading of AWS's documentation, the
// sentences it read, as the answer carries them. It
// goes to standard error, as the plan does.
func cite(stderr io.Writer, a report.Answer) {
	for _, line := range a.ExplainCitations() {
		fmt.Fprintln(stderr, line)
	}
}

// plan is what --explain prints before the command answers: every API call
// the command would make, printed before it is made, and the answer is that
// there are none. It goes to standard error so that standard output stays
// the answer.
func plan(stderr io.Writer, path, token string, owners []string) {
	for _, line := range report.ExplainPlan(path, token, owners) {
		fmt.Fprintln(stderr, line)
	}
}
