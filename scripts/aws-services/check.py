"""check.py reads AWS's pages again and says which no longer say what the engine rests on.

  python3 -I scripts/aws-services/check.py [--pages <folder>]

What the engine says of the services AWS runs rests on AWS's own sentences.
testdata/aws-services holds them:

- cited.json, those the engine's tables cite, written from the tables by their
  test, and the services a role is handed to;
- handed.json, those on who besides the account can make each of these act. A
  reading there is a sentence of its page, or a name that one of AWS's lists
  does not hold: the day the list holds it, the service has a new way in that
  nobody has read. A list that moved to another page holds no name at all, so
  each is known by one name it does hold ("lists"), and says nothing where that
  name is gone;
- passed.json, every service AWS's reference of actions says a role is passed
  to (iam:PassedToService): one that is new there has no row in the tables, so
  a role trusting it stays not known until its pages are read.

Reads public pages of docs.aws.amazon.com and nothing else, each as it is
served to a program, and compares the words alone, without the markup. With
--pages it reads the folder in their place, one file a page, for its test.

Exit status: 0 every sentence is on its page, no name is in a list it was not
in, and the reference names the services it named; 1 one differs, each named
with its page; 2 it could not tell, for a page that did not come, one that is
not the list it was, a reference that names no service, or a service a role is
handed to with no reading.
"""

import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HELD = pathlib.Path(__file__).resolve().parents[2] / "testdata/aws-services"
DOCS = "https://docs.aws.amazon.com/"


def words(text):
    """A page's words without their markup, or a sentence's."""
    text = re.sub(r"<a name=[^>]*></a>", "", text)
    text = re.sub(r"(?m)^\s*[+-] ", "", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[*`\\]", "", text).replace("\u2019", "'").replace("{{", "").replace("}}", "")
    return re.sub(r"\s+", " ", text)


def served(address):
    """A page as AWS serves it to a program, or None where it did not come."""
    for wait in (0, 2, 5):
        time.sleep(wait)
        try:
            with urllib.request.urlopen(address.removesuffix(".html") + ".md", timeout=40) as answer:
                return None if "html" in answer.headers.get("Content-Type", "") else answer.read().decode("utf-8")
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            continue
    return None


def kept(folder):
    """A reader of the pages a folder holds, each named by its address after the host, with _ for each slash."""
    def read(address):
        file = pathlib.Path(folder) / (address.removeprefix(DOCS).removesuffix(".html").replace("/", "_") + ".md")
        return file.read_text(encoding="utf-8") if file.is_file() else None
    return read


def held(name):
    return json.loads((HELD / name).read_text(encoding="utf-8"))


def listed(index, address):
    """The pages the reference's index lists, one for each group of AWS's actions."""
    folder = address.rsplit("/", 1)[0]
    return [f"{folder}/{name}.html" for name in sorted(set(re.findall(r"\b(list_[a-z0-9_-]+)\.(?:html|md)", index)))]


def passed_to(page):
    """The services a page of the reference says a role is passed to by one of its actions."""
    values = re.findall(r"iam:PassedToService\s*/\s*Possible value\(s\):\s*([^/]*)", words(page))
    return {service for value in values for service in re.split(r"[,\s]+", value) if service}


def main(arguments):
    if arguments and (len(arguments) != 2 or arguments[0] != "--pages"):
        print(__doc__.split("\n\n")[1].strip(), file=sys.stderr)
        return 2
    read = kept(arguments[1]) if arguments else served
    cited, handed, passed = held("cited.json"), held("handed.json"), held("passed.json")
    readings = [r for s in handed["services"] for side in ("otherAccounts", "peopleAndStrangers") for r in s[side]["readings"]]
    there = sorted({(r["quote"], r["source"]) for r in cited["sentences"] + readings if "quote" in r})
    absent = sorted({(r["absent"], r["source"]) for r in readings if "absent" in r})
    unread = sorted(set(cited["handed"]) - {s["service"] for s in handed["services"]})
    for service in unread:
        print(f"handed a role, and nothing was read of who else can use it: {service}", file=sys.stderr)
    if unread or not cited["handed"] or not cited["sentences"] or not absent or not passed["services"]:
        print("what the engine rests on is not all held in testdata/aws-services", file=sys.stderr)
        return 2

    index = read(passed["source"])
    reference = listed(index or "", passed["source"])
    addresses = sorted({page for _, page in there + absent} | set(reference))
    with ThreadPoolExecutor(16) as pool:
        pages = dict(zip(addresses, pool.map(read, addresses)))
    pages[passed["source"]] = index
    missing = sorted(address for address, page in pages.items() if page is None)
    for address in missing:
        print(f"did not come: {address}", file=sys.stderr)
    today = {service for address in reference if pages[address] is not None for service in passed_to(pages[address])}
    if not today:
        print(f"names no service a role is passed to: {passed['source']}", file=sys.stderr)

    text = {page: words(pages[page]) for _, page in there + absent if pages[page] is not None}
    moved = [page for page in sorted({page for _, page in absent}) if page in text and words(handed["lists"][page]) not in text[page]]
    for page in moved:
        print(f"not the list it was, for {handed['lists'][page]!r} is not on it: {page}", file=sys.stderr)
    wrong = [f"no longer there: {quote!r}\n  {page}" for quote, page in there if page in text and words(quote) not in text[page]]
    wrong += [f"now in the list: {name!r}\n  {page}" for name, page in absent if page in text and words(name) in text[page]]
    wrong += [f"new in AWS's reference, and not read: {service}" for service in sorted(today - set(passed["services"]))]
    if today and not missing:
        wrong += [f"no longer in AWS's reference: {service}" for service in sorted(set(passed["services"]) - today)]
    for line in wrong:
        print(line)
    print(f"{len(there)} sentences, {len(absent)} absences and {len(today)} services on {len(pages)} pages: "
          f"{len(wrong)} differ, {len(missing)} pages did not come, {len(moved)} are not the list they were")
    return 1 if wrong else 2 if missing or moved or not today else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
