package report

import (
	"strconv"
	"unicode/utf8"
)

// The answer is written by hand rather than by encoding/json. Reflection
// took 1.5 ms of the WebAssembly engine's 6.5 on the 50-statement policy
// (node, 2026-09-13), and the shape is a contract frozen at Version. The
// struct tags remain the shape's one statement: TestRenderMatchesEncodingJSON holds every answer
// the corpus and the generated shapes produce to the bytes json.Marshal
// writes from them, so the two cannot drift apart unseen.

// encoder appends JSON to b; n counts the members written so far in the
// object being written, so that a member omitted for being empty leaves no
// comma behind.
type encoder struct {
	b []byte
	n int
}

func (e *encoder) begin() int {
	saved := e.n
	e.n = 0
	e.b = append(e.b, '{')
	return saved
}

func (e *encoder) end(saved int) {
	e.b = append(e.b, '}')
	e.n = saved
}

func (e *encoder) key(name string) {
	if e.n > 0 {
		e.b = append(e.b, ',')
	}
	e.n++
	e.b = append(e.b, '"')
	e.b = append(e.b, name...)
	e.b = append(e.b, '"', ':')
}

func (e *encoder) str(name, v string) {
	e.key(name)
	e.quote(v)
}

func (e *encoder) strOmit(name, v string) {
	if v != "" {
		e.str(name, v)
	}
}

func (e *encoder) num(name string, v int) {
	e.key(name)
	e.b = strconv.AppendInt(e.b, int64(v), 10)
}

func (e *encoder) numOmit(name string, v int) {
	if v != 0 {
		e.num(name, v)
	}
}

func (e *encoder) boolean(name string, v bool) {
	e.key(name)
	e.b = strconv.AppendBool(e.b, v)
}

// comma separates list items: the caller has written '[' and counts.
func (e *encoder) comma(i int) {
	if i > 0 {
		e.b = append(e.b, ',')
	}
}

func (e *encoder) null() {
	e.b = append(e.b, "null"...)
}

const hexDigits = "0123456789abcdef"

// quote writes a string as this toolchain's encoding/json does with HTML
// escaping on: the short escapes for the five control characters that have
// them, \u00XX for the rest and for <, > and &, U+FFFD itself for a byte
// that is not UTF-8, and \u2028 and \u2029 spelt out.
func (e *encoder) quote(s string) {
	e.b = append(e.b, '"')
	start := 0
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' && b != '<' && b != '>' && b != '&' {
				i++
				continue
			}
			e.b = append(e.b, s[start:i]...)
			switch b {
			case '\\', '"':
				e.b = append(e.b, '\\', b)
			case '\b':
				e.b = append(e.b, '\\', 'b')
			case '\f':
				e.b = append(e.b, '\\', 'f')
			case '\n':
				e.b = append(e.b, '\\', 'n')
			case '\r':
				e.b = append(e.b, '\\', 'r')
			case '\t':
				e.b = append(e.b, '\\', 't')
			default:
				e.b = append(e.b, '\\', 'u', '0', '0', hexDigits[b>>4], hexDigits[b&0xF])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			// An invalid byte becomes the six ASCII characters of the escape,
			// never the replacement character itself: json v1 (Go 1.24 and
			// TinyGo) writes the escape, json v2, which backs encoding/json
			// from Go 1.27, writes the character, and the answer must be the
			// same bytes whichever built it.
			e.b = append(e.b, s[start:i]...)
			e.b = append(e.b, `\ufffd`...)
			i += size
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			e.b = append(e.b, s[start:i]...)
			e.b = append(e.b, '\\', 'u', '2', '0', '2', hexDigits[c&0xF])
			i += size
			start = i
			continue
		}
		i += size
	}
	e.b = append(e.b, s[start:]...)
	e.b = append(e.b, '"')
}

// ---- the answer of admits ----

func (e *encoder) answer(a Answer) {
	saved := e.begin()
	e.num("v", a.V)
	e.strOmit("error", a.Error)
	e.strOmit("unwrapped", a.Unwrapped)
	if a.Document != nil {
		e.key("document")
		e.document(a.Document)
	}
	e.key("grants")
	if a.Grants == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i := range a.Grants {
			e.comma(i)
			e.grant(&a.Grants[i])
		}
		e.b = append(e.b, ']')
	}
	if a.Headline != nil {
		e.key("headline")
		saved := e.begin()
		e.str("sentence", a.Headline.Sentence)
		e.spans("spans", a.Headline.Spans)
		e.end(saved)
	}
	e.rows("rings", a.Rings)
	e.rows("beside", a.Beside)
	e.listing("refused", a.Refused)
	e.listing("nobody", a.Nobody)
	e.declarations(a.Declarations)
	e.strOmit("rcpsDoNotApply", a.RCPsDoNotApply)
	e.strOmit("partition", a.Partition)
	e.bounds(a.Bounds)
	if len(a.Remarks) > 0 {
		e.strings("remarks", a.Remarks)
	}
	if a.PlacedAgain {
		e.boolean("placedAgain", true)
	}
	e.end(saved)
}

// azureAnswer writes an Azure answer: the Answer as answer writes it, then
// the dialect, as encoding/json writes the AzureAnswer that embeds it. It
// is kept out of answer, which the WebAssembly engine carries and which
// writes AWS's answers alone.
func (e *encoder) azureAnswer(a AzureAnswer) {
	e.answer(a.Answer)
	// answer always writes v first, so the object it closed has a member
	// and the dialect follows a comma.
	e.b = append(e.b[:len(e.b)-1], `,"dialect":`...)
	e.quote(a.Dialect)
	e.b = append(e.b, '}')
}

// bounds writes what was not read that could narrow the rings, and nothing
// when there are none to write.
func (e *encoder) bounds(b *Bounds) {
	if b == nil {
		return
	}
	e.key("bounds")
	saved := e.begin()
	e.str("sentence", b.Sentence)
	e.key("items")
	e.b = append(e.b, '[')
	for i := range b.Items {
		e.comma(i)
		saved := e.begin()
		e.str("bound", b.Items[i].Bound)
		e.strOmit("issuer", b.Items[i].Issuer)
		e.str("sentence", b.Items[i].Sentence)
		e.end(saved)
	}
	e.b = append(e.b, ']')
	e.end(saved)
}

// rows writes the rings or the lines, and nothing when there are none.
func (e *encoder) rows(name string, rows []Row) {
	if len(rows) == 0 {
		return
	}
	e.key(name)
	e.b = append(e.b, '[')
	for i := range rows {
		e.comma(i)
		r := &rows[i]
		saved := e.begin()
		e.str("place", r.Place)
		e.str("label", r.Label)
		e.str("state", r.State)
		e.numbers("grantNumbers", r.GrantNumbers)
		e.str("sentence", r.Sentence)
		e.spans("spans", r.Spans)
		e.questions(r.Questions)
		e.strOmit("citationsHeading", r.CitationsHeading)
		if len(r.Citations) > 0 {
			e.key("citations")
			e.b = append(e.b, '[')
			for i := range r.Citations {
				e.comma(i)
				saved := e.begin()
				e.str("quote", r.Citations[i].Quote)
				e.str("source", r.Citations[i].Source)
				e.end(saved)
			}
			e.b = append(e.b, ']')
		}
		e.end(saved)
	}
	e.b = append(e.b, ']')
}

// questions writes what a row or a way asks, and nothing when it asks
// nothing.
func (e *encoder) questions(qs []Question) {
	if len(qs) == 0 {
		return
	}
	e.key("questions")
	e.b = append(e.b, '[')
	for i := range qs {
		e.comma(i)
		q := &qs[i]
		saved := e.begin()
		e.str("declaration", q.Declaration)
		e.str("sentence", q.Sentence)
		e.spans("spans", q.Spans)
		e.end(saved)
	}
	e.b = append(e.b, ']')
}

// way writes who a population is and how the policy lets it in.
func (e *encoder) way(w *Way) {
	saved := e.begin()
	e.key("principal")
	e.b = append(e.b, '[')
	for i := range w.Principal {
		e.comma(i)
		e.leaf(&w.Principal[i])
	}
	e.b = append(e.b, ']')
	for _, s := range []struct {
		name string
		s    *Sentence
	}{{"who", w.Who}, {"how", w.How}} {
		if s.s == nil {
			continue
		}
		e.key(s.name)
		saved := e.begin()
		e.str("sentence", s.s.Sentence)
		e.spans("spans", s.s.Spans)
		e.end(saved)
	}
	e.questions(w.Questions)
	if w.Fix != nil {
		e.key("fix")
		e.fix(w.Fix)
	}
	e.end(saved)
}

// leaf writes one principal as the statement writes it, and where its
// literal is when the leaf says.
func (e *encoder) leaf(l *Leaf) {
	saved := e.begin()
	e.str("text", l.Text)
	e.str("member", l.Member)
	e.num("line", l.Line)
	if l.Start != 0 {
		e.num("start", l.Start)
	}
	if l.End != 0 {
		e.num("end", l.End)
	}
	e.end(saved)
}

// fix writes how the policy could shut a population out, and the
// narrowing of it the reader asked for.
func (e *encoder) fix(f *Fix) {
	saved := e.begin()
	e.str("status", f.Status)
	e.strOmit("check", f.Check)
	e.str("sentence", f.Sentence)
	e.spans("spans", f.Spans)
	if d := f.Edit; d != nil {
		e.key("edit")
		inner := e.begin()
		e.str("removes", d.Removes)
		e.num("statement", d.Statement)
		e.str("sid", d.Sid)
		e.num("firstLine", d.FirstLine)
		e.num("lastLine", d.LastLine)
		e.key("leaf")
		e.leaf(&d.Leaf)
		e.numbers("grantNumbers", d.GrantNumbers)
		e.str("sha256", d.SHA256)
		if a := d.Adds; a != nil {
			e.key("adds")
			added := e.begin()
			e.key("conditions")
			if a.Conditions == nil {
				e.null()
			} else {
				e.b = append(e.b, '[')
				for i, c := range a.Conditions {
					e.comma(i)
					one := e.begin()
					e.str("key", c.Key)
					e.str("value", c.Value)
					e.end(one)
				}
				e.b = append(e.b, ']')
			}
			e.str("operator", a.Operator)
			e.str("form", a.Form)
			e.num("offset", a.Offset)
			e.num("length", a.Length)
			e.str("text", a.Text)
			e.num("line", a.Line)
			e.end(added)
		}
		e.end(inner)
	}
	for _, s := range []struct {
		name string
		s    *Sentence
	}{{"shutsOut", f.ShutsOut}, {"after", f.After}} {
		if s.s == nil {
			continue
		}
		e.key(s.name)
		inner := e.begin()
		e.str("sentence", s.s.Sentence)
		e.spans("spans", s.s.Spans)
		e.end(inner)
	}
	// a narrowing the reader asked for, written as a fix is
	if f.Narrow != nil {
		e.key("narrow")
		e.fix(f.Narrow)
	}
	e.end(saved)
}

func (e *encoder) listing(name string, l *Listing) {
	if l == nil {
		return
	}
	e.key(name)
	saved := e.begin()
	e.numbers("grantNumbers", l.GrantNumbers)
	e.str("sentence", l.Sentence)
	e.spans("spans", l.Spans)
	e.end(saved)
}

func (e *encoder) declarations(d *Declarations) {
	if d == nil {
		return
	}
	e.key("declarations")
	saved := e.begin()
	e.strings("normalised", d.Normalised)
	if len(d.AnsweredNo) > 0 {
		e.strings("answeredNo", d.AnsweredNo)
	}
	e.key("refusedLines")
	if d.RefusedLines == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i := range d.RefusedLines {
			e.comma(i)
			r := &d.RefusedLines[i]
			saved := e.begin()
			e.num("line", r.Line)
			e.str("text", r.Text)
			e.str("reason", r.Reason)
			e.str("sentence", r.Sentence)
			e.end(saved)
		}
		e.b = append(e.b, ']')
	}
	e.key("unmatched")
	if d.Unmatched == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i := range d.Unmatched {
			e.comma(i)
			saved := e.begin()
			e.str("declaration", d.Unmatched[i].Declaration)
			e.str("sentence", d.Unmatched[i].Sentence)
			e.end(saved)
		}
		e.b = append(e.b, ']')
	}
	if len(d.Recognitions) > 0 {
		e.key("recognitions")
		e.recognitions(d.Recognitions)
	}
	if d.Memberships != nil {
		e.key("memberships")
		e.b = append(e.b, '[')
		for i, m := range *d.Memberships {
			e.comma(i)
			saved := e.begin()
			e.str("account", m.Account)
			e.str("organization", m.Organization)
			e.end(saved)
		}
		e.b = append(e.b, ']')
	}
	e.strOmit("used", d.Used)
	e.end(saved)
}

// orgPaths writes what the conditions on aws:PrincipalOrgPaths of a
// grant's statement say, as the ring read them.
func (e *encoder) orgPaths(p *OrgPaths) {
	saved := e.begin()
	e.key("pins")
	if p.Pins == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i, pin := range p.Pins {
			e.comma(i)
			e.list(pin)
		}
		e.b = append(e.b, ']')
	}
	e.strings("starts", p.Starts)
	e.strings("names", p.Names)
	e.boolean("unsettled", p.Unsettled)
	e.end(saved)
}

// recognitions writes the owners recognised as the reader's, each in the
// form a declaration of it takes, with why.
func (e *encoder) recognitions(rs []Recognition) {
	e.b = append(e.b, '[')
	for i := range rs {
		e.comma(i)
		saved := e.begin()
		e.str("declaration", rs[i].Declaration)
		e.str("sentence", rs[i].Sentence)
		e.end(saved)
	}
	e.b = append(e.b, ']')
}

func (e *encoder) numbers(name string, ns []int) {
	e.key(name)
	if ns == nil {
		e.null()
		return
	}
	e.b = append(e.b, '[')
	for i, n := range ns {
		e.comma(i)
		e.b = strconv.AppendInt(e.b, int64(n), 10)
	}
	e.b = append(e.b, ']')
}

func (e *encoder) strings(name string, ss []string) {
	e.key(name)
	e.list(ss)
}

// list writes a list of strings, null where there is none.
func (e *encoder) list(ss []string) {
	if ss == nil {
		e.null()
		return
	}
	e.b = append(e.b, '[')
	for i, s := range ss {
		e.comma(i)
		e.quote(s)
	}
	e.b = append(e.b, ']')
}

func (e *encoder) document(d *Document) {
	saved := e.begin()
	e.num("bytes", d.Bytes)
	e.num("lines", d.Lines)
	e.str("sha256", d.SHA256)
	e.str("version", d.Version)
	e.key("statements")
	if d.Statements == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i := range d.Statements {
			e.comma(i)
			e.statement(&d.Statements[i])
		}
		e.b = append(e.b, ']')
	}
	e.notes("anomalies", d.Anomalies)
	e.end(saved)
}

func (e *encoder) statement(s *Statement) {
	saved := e.begin()
	e.num("index", s.Index)
	e.str("sid", s.Sid)
	e.num("offset", s.Offset)
	e.num("length", s.Length)
	e.num("firstLine", s.FirstLine)
	e.num("lastLine", s.LastLine)
	e.str("sha256", s.SHA256)
	e.end(saved)
}

func (e *encoder) grant(g *Grant) {
	saved := e.begin()
	e.num("number", g.Number)
	e.num("statement", g.Statement)
	e.str("sid", g.Sid)
	e.str("issuer", g.Issuer)
	if g.IssuerWritten != nil {
		e.key("issuerWritten")
		e.written(g.IssuerWritten)
	}
	e.str("effect", g.Effect)
	e.boolean("exact", g.Exact)
	e.boolean("beyond", g.Beyond)
	e.boolean("empty", g.Empty)
	e.boolean("top", g.Top)
	e.str("admits", g.Admits)
	e.key("terms")
	if g.Terms == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i, term := range g.Terms {
			e.comma(i)
			e.claims(term)
		}
		e.b = append(e.b, ']')
	}
	e.notes("notes", g.Notes)
	e.strings("unread", g.Unread)
	if g.OrgPaths != nil {
		e.key("orgPaths")
		e.orgPaths(g.OrgPaths)
	}
	e.str("sentence", g.Sentence)
	e.spans("spans", g.Spans)
	e.str("caption", g.Caption)
	e.strOmit("witness", g.Witness)
	e.strOmit("witnessHeading", g.WitnessHeading)
	e.strOmit("witnessCaption", g.WitnessCaption)
	if len(g.Placement) > 0 {
		e.strings("placement", g.Placement)
	}
	e.strOmit("placementState", g.PlacementState)
	if len(g.Populations) > 0 {
		e.key("populations")
		e.b = append(e.b, '[')
		for i := range g.Populations {
			e.comma(i)
			e.population(&g.Populations[i])
		}
		e.b = append(e.b, ']')
	}
	e.end(saved)
}

// listed writes the vendor that publishes an owner as its own account.
func (e *encoder) listed(l *Listed) {
	saved := e.begin()
	e.str("vendor", l.Vendor)
	e.key("uses")
	if l.Uses == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i := range l.Uses {
			e.comma(i)
			u := &l.Uses[i]
			saved := e.begin()
			e.str("use", u.Use)
			e.str("source", u.Source)
			e.str("checked", u.Checked)
			e.end(saved)
		}
		e.b = append(e.b, ']')
	}
	e.end(saved)
}

func (e *encoder) population(p *Population) {
	saved := e.begin()
	e.num("term", p.Term)
	e.str("place", p.Place)
	e.str("state", p.State)
	e.str("basis", p.Basis)
	e.strOmit("ground", p.Ground)
	e.key("owners")
	if p.Owners == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i := range p.Owners {
			e.comma(i)
			o := &p.Owners[i]
			saved := e.begin()
			e.str("label", o.Label)
			e.strOmit("declaration", o.Declaration)
			e.str("scope", o.Scope)
			e.str("kind", o.Kind)
			e.str("value", o.Value)
			e.strOmit("name", o.Name)
			e.boolean("declared", o.Declared)
			if o.Recognised {
				e.boolean("recognised", true)
			}
			e.boolean("recyclable", o.Recyclable)
			if o.NotYours {
				e.boolean("notYours", true)
			}
			if o.Listed != nil {
				e.key("listed")
				e.listed(o.Listed)
			}
			e.end(saved)
		}
		e.b = append(e.b, ']')
	}
	if p.Way != nil {
		e.key("way")
		e.way(p.Way)
	}
	if p.Finding != nil {
		e.key("finding")
		finding := e.begin()
		e.str("rule", p.Finding.Rule)
		e.strOmit("id", p.Finding.ID)
		e.strOmit("pairingKey", p.Finding.PairingKey)
		e.callers(p.Finding.Callers)
		e.optional("through", p.Finding.Through)
		e.strings("condition", p.Finding.Condition)
		e.strings("unread", p.Finding.Unread)
		e.inputs(p.Finding.Inputs)
		e.end(finding)
	}
	e.end(saved)
}

// callers writes whom a finding's way in lets in, each with its value,
// null where its kind names none.
func (e *encoder) callers(cs []Caller) {
	e.key("callers")
	if cs == nil {
		e.null()
		return
	}
	e.b = append(e.b, '[')
	for i := range cs {
		e.comma(i)
		saved := e.begin()
		e.str("kind", cs[i].Kind)
		e.optional("value", cs[i].Value)
		e.end(saved)
	}
	e.b = append(e.b, ']')
}

// inputs writes a finding's inputs, every one of them, in the order Inputs
// declares them.
func (e *encoder) inputs(in Inputs) {
	e.key("inputs")
	saved := e.begin()
	e.str("noSecret", in.NoSecret)
	e.strings("ownerLeftOpen", in.OwnerLeftOpen)
	e.str("externalId", in.ExternalID)
	e.str("refs", in.Refs)
	e.str("management", in.Management)
	e.str("registrableName", in.RegistrableName)
	e.str("danglingIssuer", in.DanglingIssuer)
	e.str("reach", in.Reach)
	e.str("used", in.Used)
	e.end(saved)
}

func (e *encoder) claims(rows []Claim) {
	if rows == nil {
		e.null()
		return
	}
	e.b = append(e.b, '[')
	for i := range rows {
		e.comma(i)
		e.claim(&rows[i])
	}
	e.b = append(e.b, ']')
}

func (e *encoder) claim(c *Claim) {
	saved := e.begin()
	e.str("claim", c.Claim)
	e.key("constraint")
	e.constraint(&c.Constraint)
	e.str("rendered", c.Rendered)
	e.str("words", c.Words)
	e.strOmit("mark", c.Mark)
	e.numOmit("note", c.Note)
	e.writtens("written", c.Written)
	e.end(saved)
}

func (e *encoder) constraint(c *Constraint) {
	saved := e.begin()
	e.str("kind", c.Kind)
	e.strOmit("value", c.Value)
	e.strOmit("reason", c.Reason)
	if len(c.Members) > 0 {
		e.key("members")
		e.b = append(e.b, '[')
		for i := range c.Members {
			e.comma(i)
			e.constraint(&c.Members[i])
		}
		e.b = append(e.b, ']')
	}
	e.end(saved)
}

func (e *encoder) written(w *Written) {
	saved := e.begin()
	e.num("line", w.Line)
	e.strOmit("operator", w.Operator)
	e.strOmit("member", w.Member)
	e.end(saved)
}

func (e *encoder) writtens(name string, ws []Written) {
	e.key(name)
	if ws == nil {
		e.null()
		return
	}
	e.b = append(e.b, '[')
	for i := range ws {
		e.comma(i)
		e.written(&ws[i])
	}
	e.b = append(e.b, ']')
}

func (e *encoder) notes(name string, notes []Note) {
	e.key(name)
	if notes == nil {
		e.null()
		return
	}
	e.b = append(e.b, '[')
	for i := range notes {
		e.comma(i)
		n := &notes[i]
		saved := e.begin()
		e.num("number", n.Number)
		e.str("kind", n.Kind)
		e.strOmit("anomaly", n.Anomaly)
		e.strOmit("claim", n.Claim)
		e.strOmit("construct", n.Construct)
		e.str("message", n.Message)
		e.str("source", n.Source)
		e.end(saved)
	}
	e.b = append(e.b, ']')
}

func (e *encoder) spans(name string, spans []Span) {
	e.key(name)
	if spans == nil {
		e.null()
		return
	}
	e.b = append(e.b, '[')
	for i := range spans {
		e.comma(i)
		s := &spans[i]
		saved := e.begin()
		e.str("text", s.Text)
		e.strOmit("mark", s.Mark)
		e.numOmit("note", s.Note)
		e.end(saved)
	}
	e.b = append(e.b, ']')
}

// ---- the answer of explain ----

func (e *encoder) explanation(x Explanation) {
	saved := e.begin()
	e.num("v", x.V)
	e.strOmit("error", x.Error)
	e.strOmit("unwrapped", x.Unwrapped)
	e.key("token")
	{
		saved := e.begin()
		e.strOmit("error", x.Token.Error)
		e.boolean("decoded", x.Token.Decoded)
		e.num("claims", x.Token.Claims)
		e.end(saved)
	}
	e.strOmit("result", x.Result)
	e.spans("heading", x.Heading)
	e.str("sentence", x.Sentence)
	e.spans("spans", x.Spans)
	e.key("grants")
	if x.Grants == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i := range x.Grants {
			e.comma(i)
			e.outcome(&x.Grants[i])
		}
		e.b = append(e.b, ']')
	}
	e.declarations(x.Declarations)
	e.bounds(x.Bounds)
	e.end(saved)
}

func (e *encoder) outcome(o *Outcome) {
	saved := e.begin()
	e.num("number", o.Number)
	e.num("statement", o.Statement)
	e.str("sid", o.Sid)
	e.str("issuer", o.Issuer)
	e.str("effect", o.Effect)
	e.boolean("exact", o.Exact)
	e.boolean("admitted", o.Admitted)
	e.boolean("witness", o.Witness)
	e.spans("heading", o.Heading)
	e.str("sentence", o.Sentence)
	e.spans("spans", o.Spans)
	e.key("excludes")
	if o.Excludes == nil {
		e.null()
	} else {
		saved := e.begin()
		e.str("claim", o.Excludes.Claim)
		e.str("constraint", o.Excludes.Constraint)
		e.end(saved)
	}
	e.key("named")
	if o.Named == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i, name := range o.Named {
			e.comma(i)
			e.quote(name)
		}
		e.b = append(e.b, ']')
	}
	e.key("claims")
	if o.Claims == nil {
		e.null()
	} else {
		e.b = append(e.b, '[')
		for i := range o.Claims {
			e.comma(i)
			e.claimOutcome(&o.Claims[i])
		}
		e.b = append(e.b, ']')
	}
	if len(o.Placement) > 0 {
		e.strings("placement", o.Placement)
	}
	e.strOmit("placementState", o.PlacementState)
	e.end(saved)
}

func (e *encoder) claimOutcome(c *ClaimOutcome) {
	saved := e.begin()
	e.str("claim", c.Claim)
	e.str("value", c.Value)
	e.strOmit("readFrom", c.ReadFrom)
	e.key("constraint")
	e.constraint(&c.Constraint)
	e.str("rendered", c.Rendered)
	e.strOmit("mark", c.Mark)
	e.str("result", c.Result)
	e.strOmit("why", c.Why)
	e.numOmit("note", c.Note)
	e.writtens("written", c.Written)
	e.end(saved)
}
