# escapes — a document that tries to rewrite the terminal it is printed on

**The document.** `internal/report/testdata/escapes.json`: an ESC and a BEL in a `Sid`, an
ESC inside a claim value, an ESC inside a condition key, and an ESC inside an operator's
name. Every byte of it is valid JSON — the escapes are written `\u001b`, which is how a
policy carrying one arrives from a console, a template or Terraform.

**What the golden pins.**

- `"Erase\x1b[2KThisLine\a"` in the head and on the evidence line: the Sid is quoted, so the
  ESC and the BEL are written as their escapes where they stand, and the rest of the Sid is
  intact. `ESC [2K` erases the line a terminal is on, which is how a grant that admits
  everyone could be made to leave no trace on the screen; left out, the two would make the
  Sid read as one it is not.
- `runner<U+001B>[1menvironment` as a claim name, and the sentence carrying the same named
  text as the spans: a control in the words is named as `<U+XXXX>` where it stands, as a
  hidden character is, never printed and never left out. A page that embeds the WebAssembly
  engine renders the spans and the command renders the sentence; if the naming happened in
  only one of them the two would print different words for the same grant, which is what
  `TestTheSentenceIsExactlyItsSpans` forbids.
- The `ADMITS` column showing `"repo:acme/\x1b[31minfra:…"`: the engine's canonical rendering
  quotes the value, so the escape is already six printable characters there and stays. The
  same is true of `\u001b` in the witness, which is JSON. Neither is a control byte, and
  `TestNoControlCharacterLeavesTheText` is the assertion that none reaches the output.
- The column widths, measured on the named text: the second column starts two spaces after
  `runner<U+001B>[1menvironment`, twenty-eight characters.
- Grant 2's table, which has one row and names no claim. The operator was not modelled, so
  the term constrains nothing, and the answer's term is empty; the row that survives says
  every claim is unconstrained, which is exactly what such a grant admits. Printed as
  nothing at all — as it was — the caption above it referred to a set the reader was never
  shown.

**Why this is the right answer.** Getting this wrong has a known consequence: terminal
escapes in a tag can rewrite CLI output, including making a dangerous finding look clean. The naming is done where the answer becomes words, so that
the JSON values, which escape them safely, keep carrying the document as written, and the words, in the JSON
as in the text, say each control where it stands rather than reading as a value without it.
