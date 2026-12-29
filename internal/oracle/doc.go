// Package oracle has AWS's own reasoner check the engine's answers about
// role trust policies. Write turns named policies, and the engine's answer
// to each, into one file of IAM Access Analyzer calls; a person makes those
// calls with the AWS CLI and their own credentials; Score reads the replies
// back and counts where the two disagree. The package holds no credential,
// reads no file and calls nobody.
//
// The calls are made in an AWS account of one's own that is kept for
// testing, never in a customer's.
//
// # What AWS is asked
//
// CheckNoNewAccess takes an existing policy and a new one: "If the result
// is PASS, no new access is allowed by the updated policy. If the result is
// FAIL, the updated policy might allow new access." Its policy type here is
// RESOURCE_POLICY: "Resource policies include trust policies for IAM roles"
// (https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoNewAccess.html).
// So a PASS says that the new policy lies inside the existing one, and each
// policy is asked about twice, once in each direction, beside the engine's
// answer written as a policy (report.AsPolicy):
//
//   - unsafe: the answer is the existing policy and the policy is the new
//     one. PASS says that the answer shows everyone the policy lets in.
//     FAIL is the count that must be 0: the engine shows fewer than AWS.
//   - over-report: the policy is the existing one and the answer the new
//     one. PASS says that the answer shows nobody the policy does not let
//     in. FAIL is safe, and counted.
//
// A policy whose two calls AWS both answers FAIL counts once, as unsafe.
//
// A FAIL is a difference or a question AWS did not settle: where the
// analyzer cannot decide "it errs on the side of declaring a false positive
// by failing the custom policy check"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-checks-validating-policies.html).
// The reply does not say which, so a FAIL is a case for a person to read. A
// PASS is "a high degree of assurance that a passed check means access
// wasn't granted by the policy" (the same page).
//
// What is checked is the answer as report.AsPolicy writes it, in AWS's
// terms. A pattern or an operator the engine reads another way than AWS,
// and writes back as the policy had it, agrees with the policy here. Whose an
// identity is, and whether its provider could ever issue it, is the engine's
// own reading: AWS is asked only which identities a policy lets in.
//
// A policy is not compared, and never counted as agreeing, where there is
// no such pair of replies: the engine did not read it, or says of any part
// of it that it did not read that, even where the part changes nothing of
// who gets in; it holds no statement; the file is not a trust policy by
// itself, as the output of aws iam get-role is not; it may grant an action
// to assume a role that a principal it names cannot use, which the answer
// leaves out and the check may count; a part of the answer rests on a key that
// an AWS service's request never carries, or on an empty audience being one no
// token carries, which no policy says; the answer holds identities no principal
// is written here for, a service the policy names in another case, or text the
// check may read otherwise than the engine did (report.AsPolicy); it holds a
// condition on a key AWS says the check cannot compare, or that the check was
// seen to refuse; it both lets in and refuses AWS accounts, roles or users
// (refusesAWS); or a reply is missing, is a refusal, cannot be read, or holds
// something else beside its result, or its line holds something else beside the
// reply. A FAIL of the unsafe question counts whatever became of the other
// question.
//
// AWS's pages do not say whether the check reads an identity provider's
// condition keys, or takes what this package adds of its own (otherActions
// and nobody). So the file opens with a few calls whose right
// answer is certain, from policies written here. If one of them is not
// answered as it must be, the replies prove nothing, and Score says so.
//
// # The calls file
//
// It is one JSON document, and it holds the policies given to Write word
// for word, since AWS cannot be asked about a policy without it. Write
// returns those bytes and its caller puts them only where a person said to.
// Nothing else here repeats a policy: a summary, a score and an error name
// policies, count them, and name condition keys.
//
//	{
//	  "format": "cloudarq.oracle.calls/v1",
//	  "digest": "<sha256 of the rest of this file>",
//	  "calls": [
//	    {
//	      "id": "<sha256 of the rest of this call>",
//	      "kind": "trust",
//	      "asks": "unsafe",
//	      "policy": "deploy.json",
//	      "operation": "access-analyzer:CheckNoNewAccess",
//	      "input": {
//	        "existingPolicyDocument": "<a policy, as a string>",
//	        "newPolicyDocument": "<a policy, as a string>",
//	        "policyType": "RESOURCE_POLICY"
//	      }
//	    }
//	  ],
//	  "not_asked": [
//	    {"policy": "partner.json", "why": "part-not-read"}
//	  ]
//	}
//
// asks is unsafe, over-report, or control for a call whose right answer is
// certain, which then carries it as "right". input is the operation's own
// request, its members named as the API names them. The id is a digest of
// everything else the call holds, so a reply to one question can never be
// read as the reply to another, and stays good for a file written again
// with the same question in it. The file's digest is of everything else in
// it, and a file is read only where it holds what this package writes and
// nothing more, so one with a call edited, or a policy taken out, is
// refused. That catches an accident and not a forger: the digest has no
// key, and whoever changes a file on purpose can write it again.
//
// kind is trust, or reach for a question about what a role can do: the same
// call with kind "reach", the operation that answers it, such as
// iam:SimulateCustomPolicy, and that operation's own request as input. Write
// writes none, and Score counts one as not compared, whatever its reply
// says. A kind it does not know is refused.
//
// # The replies file
//
// It is one JSON object a line, in any order, each the id of a call and
// either the reply as AWS gave it or the text of the error in its place:
//
//	{"id": "<the call's id>", "reply": {"result": "PASS"}}
//	{"id": "<the call's id>", "error": "<what the AWS CLI wrote>"}
//
// A line with any other name on it is no reply, whatever the name.
//
// The AWS CLI makes one call at a time, and takes a request as
// --cli-input-json
// (https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-skeleton.html).
// This loop, in sh, bash or zsh, with jq, makes every call of calls.json in
// turn:
//
//	jq -c '.calls[]' calls.json | while IFS= read -r call; do
//	  id=$(printf '%s' "$call" | jq -r .id)
//	  input=$(printf '%s' "$call" | jq -c .input)
//	  if reply=$(aws accessanalyzer check-no-new-access --output json --cli-input-json "$input" 2>refusal.txt </dev/null)
//	  then jq -cn --arg id "$id" --argjson reply "$reply" '{id: $id, reply: $reply}'
//	  else jq -cn --arg id "$id" --arg error "$(cat refusal.txt)" '{id: $id, error: $error}'
//	  fi
//	done > replies.jsonl
//
// A run with a question left open is not finished, and does not pass. To
// finish it, take out the lines that hold no PASS or FAIL, anything beside
// the reply or, in the reply, anything beside the result but a message and its
// reasons as AWS documents them, and make the calls no line is left of.
//
// Nothing the WebAssembly engine links imports this package.
package oracle
