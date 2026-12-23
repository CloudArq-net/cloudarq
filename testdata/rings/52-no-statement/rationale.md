# 52 — a document that holds no statement

A policy whose `Statement` is an empty list: the statement block is written, and nothing is in it.

**Expected.** No grant and no ring. The headline says the document holds no statement, so who can
assume the role is not known; never *"Nothing outside your company can assume this role."* Nothing
follows it: no ring, no line beside the rings, no owners echoed and no bounds.

**Why.** The IAM grammar gives a policy a statement block, marked required where the version and the
id are marked optional, and the block is a list of statements. This document writes the block and
lists none, so it is read as a policy, and nothing in it can be placed in a ring. The parser says so
in the document's note: "Statement is an empty list, so the document grants nothing". The sentence
for an empty set of rings is the worst output this engine can print when it is wrong; said of a
document that holds no statement, it would be a finding drawn from nothing the engine read. Five
empty rings marked exact would say it row by row, whatever the headline says, so none is printed.

A document that writes no `Statement` member at all, as a paste cut short after its `Version` and
`Id` does, is not read as a policy: it gets no headline, only what it is and what to paste instead
(`testdata/given`).

> "policy  = {
>      <version_block?>,
>      <id_block?>,
>      <statement_block>
> }" — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html · read 2026-09-23
> "<statement_block> = "Statement" : [ <statement>, <statement>, ... ]" — the same page · read 2026-09-23
