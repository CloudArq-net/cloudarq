package report

import (
	"cmp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The answer as a terminal shows it. The words are the ones the JSON
// carries, taken from the answer verbatim; what this file composes is the
// column headings, the numbering, the labels, the evidence line, where the
// blank lines fall, the row every term ends with, and the sentences about
// which dialect was applied to the bytes. Those are the whole of it,
// and ownWords in text_test.go is the same list asserted against every
// rendering: anything else composed here would be a second copy of the
// rules in words.go, and the two would drift apart the first time either
// was edited.

// Options carries what the terminal knows and the report must not read for
// itself. The command decides colour from the terminal and the
// environment; the rendering is then a function of the answer and this,
// which is why it can be asserted both ways and is identical in every
// process.
type Options struct {
	// Colour paints the three marks the answer's spans carry, and nothing
	// else: a value known exactly, an identity admitted beyond any boundary
	// the document names, and a constraint that was not evaluated.
	Colour bool
}

// AnswerOf reads a trust policy and answers what it admits, as the values
// Admits writes as JSON. The command renders these, so that a grant reads
// the same in a terminal as in the JSON.
func AnswerOf(policy []byte) Answer { return admits(policy, nil) }

// AnswerFor is AnswerOf with the owners the user declares as theirs,
// one declaration a line, as AdmitsFor reads them.
func AnswerFor(policy, owners []byte) Answer { return admits(policy, owners) }

// ExplanationOf reads a trust policy and a token and answers, grant by
// grant, whether the token is admitted and why, as the values Explain
// writes as JSON.
func ExplanationOf(policy, token []byte) Explanation { return explain(policy, token, nil) }

// ExplanationFor is ExplanationOf with the owners the user declares as
// its own, as ExplainFor reads them.
func ExplanationFor(policy, token, owners []byte) Explanation { return explain(policy, token, owners) }

// JSON is the answer as the WebAssembly engine returns it, written by the
// same encoder Admits writes with: the command renders one answer two ways, and
// the two must be the same answer. That they are the same bytes as Admits
// is asserted over the whole corpus by the command's own tests.
func (a Answer) JSON() []byte {
	e := &encoder{}
	e.answer(a)
	return e.b
}

// JSON is the Azure answer as the command writes it, with its dialect.
func (a AzureAnswer) JSON() []byte {
	e := &encoder{}
	e.azureAnswer(a)
	return e.b
}

// JSON is the explanation as the WebAssembly engine returns it, written by
// the same encoder Explain writes with.
func (x Explanation) JSON() []byte {
	e := &encoder{}
	e.explanation(x)
	return e.b
}

// Text is the answer as a terminal shows it: how the bytes were read, which
// comes first because a document in another dialect is answered as the
// IAM grammar reads it and the reader must know that before any answer;
// then the headline, the rings, the lines beside them, the grants in no
// ring, a line for each owner whose name or id may pass to another, what
// was not read that could narrow the rings, and the owners declared; then
// one line per finding; then one block per grant — the
// sentence, the terms as a table, the notes, a token the grant admits, and
// where the statement is written.
func (a Answer) Text(o Options) string { return a.render(o, "") }

// Text is the Azure answer as a terminal shows it: as an Answer is shown,
// with its parts named as credentials, and with one blank line between
// blocks wherever the shared rendering would leave two. An answer with no
// bounds line, as a managed identity's is when nothing unread could narrow
// its rings, ends the block of bounds and owners declared on nothing, just
// after the rings' own block has ended. The extra blank line is taken out
// here, from the finished text, and not in the rendering an AWS answer
// shares: that rendering is compiled into the WebAssembly module, which
// answers AWS alone, and an AWS answer with rings always carries a bounds
// line (boundsOf in rings.go). No line of the text is empty but where a
// block ends, since every string taken from the answer passes through
// withoutControls, which leaves no newline in it.
func (a AzureAnswer) Text(o Options) string {
	rendered := a.render(o, a.Dialect)
	for strings.Contains(rendered, "\n\n\n") {
		rendered = strings.ReplaceAll(rendered, "\n\n\n", "\n\n")
	}
	return rendered
}

// render is the answer as a terminal shows it in the dialect it was read
// in, "" for AWS's.
func (a Answer) render(o Options, dialect string) string {
	t := &text{colour: o.Colour, dialect: dialect}
	if a.Error != "" {
		t.unreadDocument(a.Error, a.beyondABound || a.shapeNamed)
		return t.String()
	}
	t.unwrapped(a.Unwrapped)
	t.document(a.Document)
	t.rings(a)
	t.findings(a.Grants)
	for i := range a.Grants {
		t.grant(&a.Grants[i], a.Document, len(a.Grants))
	}
	return t.String()
}

// Text is the explanation as a terminal shows it: the token as read, the
// policy's answer for it, then one block per grant.
func (x Explanation) Text(o Options) string {
	t := &text{colour: o.Colour}
	if x.Error != "" {
		t.unreadDocument(x.Error, x.beyondABound || x.shapeNamed)
		return t.String()
	}
	t.unwrapped(x.Unwrapped)
	if x.Token.Error != "" {
		t.refusal(x.Token.Error)
		return t.String()
	}
	t.token(x)
	t.boundsAndDeclarations(t.b.Len(), x.Bounds, x.Declarations)
	for i := range x.Grants {
		// With one grant the policy's answer is that grant's own, and the
		// engine composes it once for exactly that reason; printing it
		// again under the grant would be the rendering adding words.
		t.outcome(&x.Grants[i], len(x.Grants), len(x.Grants) > 1)
	}
	return t.String()
}

// text accumulates the rendering. Every string it takes from the answer
// passes through withoutControls on its way in, or is quoted with each
// control written as its escape: a Sid, a claim name and a claim's value
// are all written by whoever wrote the policy, and an escape inside one
// rewrites the line it is printed on, and can make a grant that admits
// everyone look like one that admits nobody. Either way the control is
// named where it stands, never left out, so that a value holding one does
// not read as the value without it.
type text struct {
	b      strings.Builder
	colour bool
	// dialect is the answer's: "" for an AWS trust policy, whose parts
	// are statements, azure for credentials and gcp for providers.
	dialect string
}

func (t *text) String() string {
	s := strings.TrimRight(t.b.String(), "\n")
	if s == "" {
		return ""
	}
	return s + "\n"
}

// line writes one line of the rendering. The parts are joined as written;
// the caller has already decided the separators.
func (t *text) line(parts ...string) {
	for _, p := range parts {
		t.b.WriteString(p)
	}
	t.b.WriteByte('\n')
}

// block ends a block. Blocks are separated by one blank line, and the
// trailing ones are trimmed when the rendering is taken.
func (t *text) block() { t.b.WriteByte('\n') }

// refusal is the engine's own sentence about the input it could not read,
// and is the whole of what a reader is told about a token: that sentence
// already names the three shapes a token may arrive in.
func (t *text) refusal(why string) { t.line(withoutControls(why)) }

// The things the rendering says about the dialect, which are the only
// facts here that are about this command rather than about the document.
// The engine's sentences are about the bytes it was given; which dialect
// this command read them in is not something it says, and a reader holding
// an Azure credential read as AWS's is owed it. The first line says how the
// bytes were read rather than what they are: "aws trust policy" stated
// flat is the rendering asserting something no reading established. A
// document read in the dialect the reader named with --dialect is told
// nothing more: they chose it, and the engine's sentence says what in the
// bytes it could not read.
const (
	readAsAWS       = "read as an aws trust policy"
	readAsAWSAnyway = "This command reads the document as an AWS trust policy unless given --dialect, so each member the IAM policy grammar does not define was read as a statement."
	notReadAsAWS    = "The document was not read as an AWS trust policy, and this command reads it as one unless given --dialect."
	readAsAzure     = "read as entra federated identity credentials"
	readAsGCP       = "read as google workload identity pool providers"
)

// unreadDocument adds the one thing the engine's sentence deliberately
// does not say. That sentence is about the bytes; it is not about which
// dialects have a reader, so a valid Azure credential would otherwise be
// refused without the reason a reader needs.
//
// A document refused for its size or its depth gets the engine's sentence
// alone. No reader saw a byte of it, so nothing about its dialect was
// established either way, and sending its reader to check the dialect
// sends them to check something this run never looked at: the bound was
// the whole reason.
func (t *text) unreadDocument(why string, beyondABound bool) {
	t.refusal(why)
	if !beyondABound && t.dialect == "" {
		t.line(notReadAsAWS)
	}
}

// unwrapped is the engine's sentence about what it took off the bytes
// given, above everything it says of the policy, which is the one inside.
func (t *text) unwrapped(said string) {
	if said != "" {
		t.line(withoutControls(said))
	}
}

func (t *text) document(d *Document) {
	if d == nil {
		return
	}
	shape := []string{readAsAWS}
	switch t.dialect {
	case azureDialect:
		shape = []string{readAsAzure}
	case gcpDialect:
		shape = []string{readAsGCP}
	}
	if d.Version != "" {
		shape = append(shape, "version "+withoutControls(d.Version))
	}
	shape = append(shape,
		counted(d.Bytes, "byte"),
		counted(d.Lines, "line"),
		counted(len(d.Statements), t.part()),
	)
	t.line(strings.Join(shape, " · "))
	t.line("sha256 ", d.SHA256)
	// How a document written in another dialect arrives here: every member
	// the IAM grammar does not define is read as a statement that could not
	// be read, which is why an Azure credential yields grants at all. The
	// fact is the document's own, read from the members it writes, because
	// the parser gives "the document has no Statement member" and
	// "Statement is an empty list" the same kind, construct and source, and
	// a rendering that matched those three fields would print this under a
	// document that has a Statement member and no statement outside it.
	if d.membersOutsideTheGrammar {
		t.line(readAsAWSAnyway)
	}
	t.block()
	t.notes("document notes", d.Anomalies)
}

func (t *text) grant(g *Grant, d *Document, total int) {
	head := []string{"grant " + strconv.Itoa(g.Number) + " of " + strconv.Itoa(total), t.partName(g.Sid, g.Statement)}
	if g.Effect != "" {
		head = append(head, withoutControls(g.Effect))
	}
	if g.Issuer != "" {
		head = append(head, withoutControls(g.Issuer))
	}
	t.line(strings.Join(append(head, placedAt(g.Placement, g.PlacementState)...), " · "))
	t.line(t.paint(g.Spans))
	if g.Caption != "" {
		t.line(withoutControls(g.Caption))
	}
	t.block()
	for i, term := range g.Terms {
		// "term", as the JSON names the same table: an admitted set is a
		// union of terms, and a reader moving between the two should not
		// have to learn a second word for it
		if len(g.Terms) > 1 {
			t.line("term ", strconv.Itoa(i+1), " of ", strconv.Itoa(len(g.Terms)))
		}
		t.terms(term)
		t.block()
	}
	t.notes("notes", g.Notes)
	t.witness(g)
	t.line(t.evidence(g, d))
	t.block()
}

// placedAt is where a grant lands, as its head names it: its places, and
// the state of the place when it has one.
func placedAt(placement []string, state string) []string {
	if len(placement) == 0 {
		return nil
	}
	at := []string{strings.Join(placement, " + ")}
	if state != "" {
		at = append(at, state)
	}
	return at
}

// rings is what the answer says of the rings, above the document: the
// headline, the five rings and, after a rule, the lines beside them, each
// row with its state, its grants and its sentence; the grants in no ring;
// a line for each owner whose name or id may pass to another; the bounds
// line; and the owners declared.
func (t *text) rings(a Answer) {
	if a.Headline == nil {
		return
	}
	t.line(t.paint(a.Headline.Spans))
	t.block()
	rows := append(append([]Row{}, a.Rings...), a.Beside...)
	table := make([][]cell, 0, len(rows))
	for _, r := range rows {
		table = append(table, []cell{{text: r.Label}, {text: r.State, mark: unknownOnly(r.State)}, {text: grantNumbers(r.GrantNumbers)}, {text: r.Sentence, spans: r.Spans}})
	}
	for i, line := range t.columns(table) {
		if i == len(a.Rings) {
			t.line("  ──")
		}
		t.line("  ", line)
	}
	t.block()
	before := t.b.Len()
	for _, l := range []*Listing{a.Refused, a.Nobody} {
		if l != nil {
			t.line(t.paint(l.Spans))
		}
	}
	for _, r := range a.Remarks {
		t.line(withoutControls(r))
	}
	t.boundsAndDeclarations(before, a.Bounds, a.Declarations)
}

// findings is one line for each finding of the answer, as one block, in the
// order of the grants and their populations: the rule it meets, the sentence
// saying who its way in lets in, and its id where it has one, which only a
// role read from a bundle does. An answer with no finding prints nothing.
func (t *text) findings(grants []Grant) {
	written := false
	for i := range grants {
		for j := range grants[i].Populations {
			p := &grants[i].Populations[j]
			if p.Finding == nil {
				continue
			}
			parts := []string{p.Finding.Rule}
			if p.Way != nil && p.Way.Who != nil {
				parts = append(parts, t.paint(p.Way.Who.Spans))
			}
			if p.Finding.ID != "" {
				parts = append(parts, p.Finding.ID)
			}
			t.line(strings.Join(parts, " · "))
			written = true
		}
	}
	if written {
		t.block()
	}
}

// boundsAndDeclarations is what every view that prints a ring prints with
// it, as one block: the line naming what was not read that could narrow the
// rings, since a ring printed as exact is exact for the document read and no
// more, and the owners the rings were placed with. They end the block
// begun when the rendering stood at before, lines above them in it
// included; with nothing in it, there is no block.
func (t *text) boundsAndDeclarations(before int, b *Bounds, d *Declarations) {
	if b != nil {
		t.line(withoutControls(b.Sentence))
	}
	t.declarations(d)
	if t.b.Len() > before {
		t.block()
	}
}

// grantNumbers lists a row's grants by number, and nothing for none: the
// row's sentence says that it is empty.
func grantNumbers(numbers []int) string {
	if len(numbers) == 0 {
		return ""
	}
	parts := make([]string, len(numbers))
	for i, n := range numbers {
		parts[i] = strconv.Itoa(n)
	}
	return verbFor(len(numbers), "grant ", "grants ") + strings.Join(parts, ", ")
}

// declarations echoes the declaration: every owner declared, every owner
// answered not the reader's, each owner declared that moved nothing and
// why, and every line refused, numbered as the reader declared it, as
// written, and why.
func (t *text) declarations(d *Declarations) {
	if d == nil {
		return
	}
	if len(d.Normalised) > 0 {
		declared := make([]string, len(d.Normalised))
		for i, n := range d.Normalised {
			declared[i] = withoutControls(n)
		}
		t.line("owners declared  ", strings.Join(declared, ", "))
	}
	if len(d.AnsweredNo) > 0 {
		answered := make([]string, len(d.AnsweredNo))
		for i, n := range d.AnsweredNo {
			answered[i] = withoutControls(n)
		}
		t.line("not yours        ", strings.Join(answered, ", "))
	}
	for _, u := range d.Unmatched {
		t.line("owner unmatched  ", withoutControls(u.Declaration), " · ", withoutControls(u.Sentence))
	}
	for _, r := range d.RefusedLines {
		t.line("owner ", strconv.Itoa(r.Line), " refused  ", withoutControls(r.Text), " · ", withoutControls(r.Sentence))
	}
}

// statementName is the statement a grant came from, as the head names it
// and the evidence line repeats it.
func statementName(sid string, index int) string {
	return partName("statement", sid, index)
}

// part is what the rendering calls the parts of the document a grant comes
// from: a policy's statements, the credentials an Azure answer reads, and
// the providers a Google Cloud answer reads.
func (t *text) part() string {
	switch t.dialect {
	case azureDialect:
		return "credential"
	case gcpDialect:
		return "provider"
	}
	return "statement"
}

// partName is the part a grant came from, as statementName names a
// statement, in the answer's dialect. The name is quoted, a control in it
// written as its escape, which names it where it stands.
func (t *text) partName(name string, index int) string {
	return partName(t.part(), name, index)
}

func partName(part, name string, index int) string {
	at := part + "[" + strconv.Itoa(index) + "]"
	if name == "" {
		return at
	}
	return at + " " + strconv.QuoteToASCII(asRunes(name))
}

// terms is one alternative of the admitted set: one row per claim it
// names, in the claim order the answer carries.
func (t *text) terms(rows []Claim) {
	table := [][]cell{{{text: "CLAIM"}, {text: "ADMITS"}, {text: "IN WORDS · AS WRITTEN"}}}
	for _, row := range rows {
		words := []string{row.Words}
		if row.Note != 0 {
			words = append(words, "note "+strconv.Itoa(row.Note))
		}
		if w := written(row.Written); w != "" {
			words = append(words, w)
		}
		table = append(table, []cell{
			{text: row.Claim},
			{text: row.Rendered, mark: row.Mark},
			// this column is marked only where the claim was not
			// evaluated, which is the one case where the words are a
			// statement about the engine rather than about the document
			{text: strings.Join(words, " · "), mark: unknownOnly(row.Mark)},
		})
	}
	// The row appended to every term, in the answer's words. The
	// claims a term names are the ones the document constrains, so a table
	// that stopped at them would read as the list of claims that matter,
	// which is the opposite of what a term says; and a term that names no
	// claim — a statement no condition constrains — is this row alone,
	// which is the whole of what such a term says and was printed as
	// nothing at all.
	table = append(table, []cell{{text: "any other claim"}, {text: "any"}, {text: t.unconstrained()}})
	for _, line := range t.columns(table) {
		t.line(line)
	}
}

// unconstrained is the words of the row every term ends with: a policy
// names its claims by its conditions, a credential by its subject,
// audiences and expression, and a provider by its audiences, its account
// and its attributeCondition.
func (t *text) unconstrained() string {
	switch t.dialect {
	case azureDialect:
		return "unconstrained · nothing in the credential narrows it"
	case gcpDialect:
		return "unconstrained · nothing in the provider narrows it"
	}
	return "unconstrained · no condition names it"
}

func unknownOnly(mark string) string {
	if mark == "unknown" {
		return mark
	}
	return ""
}

// written is where the document writes a claim: the line, and the operator
// its key sits under or the Principal member its leaf sits under.
func written(ws []Written) string {
	out := make([]string, 0, len(ws))
	for _, w := range ws {
		at := "line " + strconv.Itoa(w.Line)
		if w.Operator != "" {
			at += " " + withoutControls(w.Operator)
		}
		if w.Member != "" {
			at += " " + withoutControls(w.Member)
		}
		out = append(out, at)
	}
	return strings.Join(out, ", ")
}

// notes is the caveats and anomalies, under the numbers the sentence and
// the table point at. Each is the engine's message, then what kind of note
// it is and where it came from. The caveat that makes a set an upper bound
// and the anomaly that records the construct behind it carry one message,
// so a message an earlier note printed is not printed again: the note keeps
// its number and its provenance, and points at the one that printed it. A
// message is the same as written, not as printed: one holding a character
// the words name, a control among them, and one holding the typed name of
// it are two. Two bytes that are not UTF-8 are both printed as U+FFFD, and
// are one.
func (t *text) notes(heading string, notes []Note) {
	if len(notes) == 0 {
		return
	}
	t.line(heading)
	printed := map[string]int{}
	for _, n := range notes {
		said := asRunes(cmp.Or(n.written, n.Message))
		if first, ok := printed[said]; ok {
			t.line("  ", strconv.Itoa(n.Number), "  same as note ", strconv.Itoa(first))
		} else {
			printed[said] = n.Number
			t.line("  ", strconv.Itoa(n.Number), "  ", withoutControls(n.Message))
		}
		provenance := []string{n.Kind}
		for _, part := range []string{n.Anomaly, n.Claim, n.Construct, n.Source} {
			if part != "" {
				provenance = append(provenance, withoutControls(part))
			}
		}
		t.line("     ", strings.Join(provenance, " · "))
	}
	t.block()
}

// witness is a decoded token the grant admits, with the engine's own words
// over and under it: what the token proves is the engine's statement, not
// the renderer's.
func (t *text) witness(g *Grant) {
	if g.Witness == "" {
		return
	}
	t.line(withoutControls(g.WitnessHeading))
	for _, line := range strings.Split(g.Witness, "\n") {
		t.line("  ", withoutControls(line))
	}
	if g.WitnessCaption != "" {
		// the caption names the claims the grant did not evaluate, and a
		// claim's name is the user's: this is the one sentence of the
		// answer that carries a string out of the document
		t.line(withoutControls(g.WitnessCaption))
	}
	t.block()
}

// evidence is where the grant's statement is written, where the document
// names its issuer, and the digest of the statement's bytes, so that a
// sentence can be taken back to the document it came from and the quotation
// checked against the file.
func (t *text) evidence(g *Grant, d *Document) string {
	at := []string{t.partName(g.Sid, g.Statement)}
	if d != nil && g.Statement < len(d.Statements) {
		s := d.Statements[g.Statement]
		at = append(at,
			"offset "+strconv.Itoa(s.Offset),
			counted(s.Length, "byte"),
			lineSpan(s.FirstLine, s.LastLine),
		)
		if g.IssuerWritten != nil {
			at = append(at, "issuer at "+written([]Written{*g.IssuerWritten}))
		}
		at = append(at, "sha256 "+s.SHA256)
	}
	return strings.Join(at, " · ")
}

func lineSpan(first, last int) string {
	if first == last {
		return "line " + strconv.Itoa(first)
	}
	return "lines " + strconv.Itoa(first) + "-" + strconv.Itoa(last)
}

func (t *text) token(x Explanation) {
	read := "read as a payload"
	if x.Token.Decoded {
		read = "decoded from the payload segment of a whole token"
	}
	t.line("token · ", counted(x.Token.Claims, "claim"), " · ", read)
	t.line(t.paint(x.Heading))
	if len(x.Spans) > 0 {
		t.line(t.paint(x.Spans))
	}
	t.block()
}

// outcome is one grant against the token: the engine's heading and
// sentence, then the claims it read, in the engine's order.
func (t *text) outcome(o *Outcome, total int, saying bool) {
	head := []string{"grant " + strconv.Itoa(o.Number) + " of " + strconv.Itoa(total), statementName(o.Sid, o.Statement)}
	if o.Effect != "" {
		head = append(head, withoutControls(o.Effect))
	}
	if o.Issuer != "" {
		head = append(head, withoutControls(o.Issuer))
	}
	t.line(strings.Join(append(head, placedAt(o.Placement, o.PlacementState)...), " · "))
	if saying {
		t.line(t.paint(o.Heading))
		if len(o.Spans) > 0 {
			t.line(t.paint(o.Spans))
		}
	}
	t.block()
	if len(o.Claims) > 0 {
		t.claims(o.Claims)
		t.block()
	}
}

func (t *text) claims(rows []ClaimOutcome) {
	table := [][]cell{{{text: "CLAIM"}, {text: "THE TOKEN"}, {text: "THE GRANT ADMITS"}, {text: "RESULT"}}}
	for _, row := range rows {
		result := row.Result
		if row.Note != 0 {
			result += " · note " + strconv.Itoa(row.Note)
		}
		table = append(table, []cell{
			{text: row.Claim},
			{text: tokenCell(row)},
			{text: row.Rendered, mark: row.Mark},
			{text: result, mark: unknownOnly(row.Mark)},
		})
	}
	for _, line := range t.columns(table) {
		t.line(line)
	}
}

// counted is "1 statement", "2 statements": the noun with the number the
// answer holds, which is not the explanation's count, whose numbers are
// spelt out because they sit inside a sentence.
func counted(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// cell is one field of a table and the mark it earns, or the spans it is
// painted from when it is a sentence whose runs earn marks of their own.
type cell struct {
	text, mark string
	spans      []Span
}

// columns lays a table out in columns as wide as their widest cell, with
// two spaces between. Nothing is wrapped and nothing is truncated: a value
// cut to fit is a wrong value, and the width a terminal happens to have is
// not an input to this rendering — it would make the output depend on
// where it was run, which is the opposite of what the command promises.
//
// Width is counted in characters rather than bytes, so that a value
// written outside ASCII still lines up, and the padding is measured on the
// text rather than on the painted text, so that colour cannot move a
// column.
func (t *text) columns(rows [][]cell) []string {
	widest := make([]int, 0)
	for _, row := range rows {
		for i, c := range row {
			w := utf8.RuneCountInString(withoutControls(c.text))
			if i >= len(widest) {
				widest = append(widest, w)
			} else if w > widest[i] {
				widest[i] = w
			}
		}
	}
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		var b strings.Builder
		for i, c := range row {
			plain := withoutControls(c.text)
			if c.spans != nil {
				b.WriteString(t.paint(c.spans))
			} else {
				b.WriteString(t.mark(c.mark, plain))
			}
			if i < len(row)-1 {
				b.WriteString(strings.Repeat(" ", widest[i]-utf8.RuneCountInString(plain)+2))
			}
		}
		out = append(out, strings.TrimRight(b.String(), " "))
	}
	return out
}

// paint is a run of spans as one line, each in the colour its mark earns.
// The spans already spell the sentence: a page embedding the engine renders
// these and the command renders these, so neither can say something the
// other does not.
func (t *text) paint(spans []Span) string {
	var b strings.Builder
	for _, s := range spans {
		b.WriteString(t.mark(s.Mark, withoutControls(s.Text)))
	}
	return b.String()
}

// The three marks, in the three nearest colours a terminal is sure to
// have: exact is blue, beyond a warm one, unknown violet.
// "code" earns none — the whole rendering is already monospace — and there
// is no fourth.
const (
	sgrExact   = "\x1b[34m"
	sgrBeyond  = "\x1b[31m"
	sgrUnknown = "\x1b[35m"
	sgrOff     = "\x1b[0m"
)

func (t *text) mark(mark, s string) string {
	if !t.colour || s == "" {
		return s
	}
	switch mark {
	case "exact":
		return sgrExact + s + sgrOff
	case "beyond":
		return sgrBeyond + s + sgrOff
	case "unknown":
		return sgrUnknown + s + sgrOff
	}
	return s
}
