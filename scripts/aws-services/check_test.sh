#!/usr/bin/env bash
# check_test.sh holds scripts/aws-services/check.py to what it says, against
# a folder that stands in for AWS's pages, written here from the sentences
# the engine cites:
#
#   - every sentence on its page, no name in a list, and the reference naming
#     the services it named: it ends with 0, and counts what it held;
#   - a sentence of the tables changed by a word, one of the readings gone, a
#     name that a list now holds, a service new in the reference and one gone
#     from it are each named, and it ends with 1;
#   - markup, a bullet and a line's end inside a sentence change nothing;
#   - a page that does not come is named, and so are a list that holds no
#     name it held, as one that moved, and a reference that names no service:
#     it ends with 2, never with 0;
#   - what the engine rests on held in part, as the readings of one service
#     alone or no service of the reference: 2 as well;
#   - arguments it does not know end with 2.
#
# usage: scripts/aws-services/check_test.sh
set -uo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
failed=0
cases=0

python3 -I -B - "$here" "$work" <<'PY' || exit 1
import importlib.util, json, pathlib, shutil, sys

here, work = map(pathlib.Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location("check", here / "check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

cited, handed, passed = check.held("cited.json"), check.held("handed.json"), check.held("passed.json")
readings = [r for s in handed["services"] for side in ("otherAccounts", "peopleAndStrangers") for r in s[side]["readings"]]
pages = {}
for r in cited["sentences"] + readings:
    pages.setdefault(r["source"], []).extend([r["quote"]] if "quote" in r else [])
for page, name in handed["lists"].items():
    pages[page].append(f"| {name} | Yes |")

index = passed["source"]
some, others = (index.rsplit("/", 1)[0] + f"/list_{name}.html" for name in ("some", "others"))
pages[index] = ["+ [Some](./list_some.html)", "+ [Others](./list_others.html)"]
def action(services):
    return (f"- **   StartSomething  **\n  - **IAM action:**  [iam:PassRole](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)"
            f"  / **Condition key:** iam:PassedToService / **Possible value(s):** {services} / **Access level:** Write")
pages[some] = [action(", ".join(passed["services"][:2]))]
pages[others] = [action(service) for service in passed["services"][2:]]

def folder(name, change):
    (work / name).mkdir()
    for page, quotes in pages.items():
        text = change(page, "\n\n".join(quotes))
        if text is not None:
            (work / name / (page.removeprefix(check.DOCS).removesuffix(".html").replace("/", "_") + ".md")).write_text(text)

batch = "https://docs.aws.amazon.com/batch/latest/userguide/security_iam_troubleshoot.html"
rds = "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_Monitoring.OS.Enabling.html"
people = "https://docs.aws.amazon.com/singlesignon/latest/userguide/awsapps-that-work-with-identity-center.html"
assert {batch, rds, people} <= set(pages), "a page the faults are planted on is no longer cited"
folder("same", lambda page, text: text)
folder("marked", lambda page, text: "+ " + text.replace("iam:PassRole", "`iam:PassRole`").replace(" role ", "\n**role** ") if page == batch else text)
folder("changed", lambda page, text: text.replace("AWS Batch", "AWS Bench") if page == batch else text)
folder("gone", lambda page, text: "Another page." if page == rds else text)
folder("listed", lambda page, text: text + "\n| [AWS Step Functions](x) | Yes |" if page == people else text)
folder("moved", lambda page, text: "This page has moved." if page == people else text)
folder("late", lambda page, text: None if page == batch else text)
folder("new", lambda page, text: text + "\n" + action("brandnew.amazonaws.com") if page == others else text)
folder("dropped", lambda page, text: action(passed["services"][0]) if page == some else text)
folder("half", lambda page, text: None if page == some else text)
folder("reworded", lambda page, text: text.replace("iam:PassedToService", "the service it is passed to") if page in (some, others) else text)
folder("noindex", lambda page, text: None if page == index else text)

def tree(name, file, change):
    data = work / name / "testdata/aws-services"
    shutil.copytree(check.HELD, data)
    (work / name / "scripts/aws-services").mkdir(parents=True)
    shutil.copy(here / "check.py", work / name / "scripts/aws-services")
    doc = json.loads((data / file).read_text())
    change(doc)
    (data / file).write_text(json.dumps(doc))

tree("one-reading", "handed.json", lambda doc: doc.update(services=doc["services"][:1]))
tree("no-table", "cited.json", lambda doc: doc.update(sentences=[]))
tree("no-services", "passed.json", lambda doc: doc.update(services=[]))
PY

expect() { # <check.py> <folder> <status> <words the output holds>...
  local out status check=$1 name=$2 want=$3
  shift 3
  cases=$((cases + 1))
  out=$(python3 -I "$check" --pages "$work/$name" 2>&1)
  status=$?
  if [ "$status" -ne "$want" ]; then
    echo "$check, $name: ended with $status, want $want: $out" >&2
    failed=1
  fi
  for words in "$@"; do
    case $out in
    *"$words"*) ;;
    *)
      echo "$check, $name: does not say '$words': $out" >&2
      failed=1
      ;;
    esac
  done
}

ours=$here/check.py
expect "$ours" same 0 " 0 differ, 0 pages did not come"
expect "$ours" marked 0 " 0 differ"
expect "$ours" changed 1 "no longer there" "pass a role to AWS Batch" "batch/latest/userguide/security_iam_troubleshoot.html" ": 1 differ"
expect "$ours" gone 1 "The user that enables Enhanced Monitoring must be granted the PassRole permission." "USER_Monitoring.OS.Enabling.html"
expect "$ours" listed 1 "now in the list: 'Step Functions'" "awsapps-that-work-with-identity-center.html" ": 1 differ"
expect "$ours" moved 2 "not the list it was, for 'AWS Glue' is not on it: https://docs.aws.amazon.com/singlesignon/latest/userguide/awsapps-that-work-with-identity-center.html" " 0 differ, 0 pages did not come, 1 are not the list they were"
expect "$ours" late 2 "did not come: https://docs.aws.amazon.com/batch/latest/userguide/security_iam_troubleshoot.html" "1 pages did not come"
expect "$ours" new 1 "new in AWS's reference, and not read: brandnew.amazonaws.com" ": 1 differ"
expect "$ours" dropped 1 "no longer in AWS's reference: " ": 1 differ"
expect "$ours" half 2 "did not come: https://docs.aws.amazon.com/service-authorization/latest/reference/list_some.html" " 0 differ, 1 pages did not come"
expect "$ours" reworded 2 "names no service a role is passed to" " 0 differ"
expect "$ours" noindex 2 "did not come: https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html" "names no service a role is passed to"
expect "$work/one-reading/scripts/aws-services/check.py" same 2 "handed a role, and nothing was read of who else can use it: batch.amazonaws.com" "is not all held"
expect "$work/no-table/scripts/aws-services/check.py" same 2 "is not all held"
expect "$work/no-services/scripts/aws-services/check.py" same 2 "is not all held"
python3 -I "$ours" --page "$work/same" >/dev/null 2>&1
if [ $? -ne 2 ]; then
  echo "an argument it does not know: not refused with 2" >&2
  failed=1
fi

if [ "$failed" -eq 0 ]; then
  echo "check.py: $((cases + 1)) cases as expected"
fi
exit "$failed"
