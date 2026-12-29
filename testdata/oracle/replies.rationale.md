# The replies the score's tests read

**None of these was recorded from AWS.** They are written by hand from the shape AWS documents, so
they prove that the score reads that shape and counts it, and nothing about what AWS answers.

- `replies/fail.json` is the one reply AWS shows for `CheckNoNewAccess`, copied from the AWS CLI's
  reference: https://docs.aws.amazon.com/cli/latest/reference/accessanalyzer/check-no-new-access.html
- `replies/pass.json` is written by hand. No page shows a PASS for this call. The API's reference
  says that a reply holds `result`, "Valid Values: PASS | FAIL", `message` and `reasons`:
  https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoNewAccess.html
  The PASS shown for the sibling call `CheckAccessNotGranted` holds `result` and `message` and no
  `reasons`: https://docs.aws.amazon.com/cli/latest/reference/accessanalyzer/check-access-not-granted.html
  This one is laid out the same way, and its message says that it is not AWS's.
- `replies/refused.txt` is written by hand in the form the AWS CLI gives an error, naming
  `ThrottlingException`, one of the errors the API's reference lists for the call. The score looks
  for the error's name and repeats nothing else.

The score reads `result` of a reply, so a PASS that comes with a message, with `reasons` or with
neither reads the same: a reason is "the reasoning why a check for access passed or failed"
(https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_ReasonSummary.html). A reply that holds any member beside those three, as an error's
`__type`, or an error beside the reply, or `result` twice, or a `message` that is no text or `reasons`
that are no list of objects, is not of the shape AWS documents, and says nothing. The first replies
AWS gives are to be laid beside these: a reply of another shape is counted as not compared, never as
a pass.
