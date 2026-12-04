package azure

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
)

// NamesNextPage reports whether a member of this name on a list names the
// page that follows it: Graph's "@odata.nextLink"
// (https://learn.microsoft.com/en-us/graph/paging) or Resource Manager's
// plain nextLink, with the odata. prefix or without it, alone or after the
// name of the member it is about, in any case. A list that names one is not
// whole, so a spelling neither API writes is refused, never passed over.
func NamesNextPage(name string) bool {
	return casefold.Wide(control(name)) == casefold.Wide("nextLink")
}

// NamesCount reports whether a member of this name on a list is OData's
// count of what the list holds, on every page of it. A plain count is no
// annotation, and says whatever its writer means by it.
func NamesCount(name string) bool {
	return control(name) != name && equalFoldASCII(control(name), "count")
}

// UnknownAnnotation reports whether a member of this name on a list is an
// annotation this package does not know, which may say that the list is not
// whole.
func UnknownAnnotation(name string) bool {
	return strings.Contains(name, "@") && !NamesNextPage(name) && !NamesCount(name) && !slices.Contains(answerAnnotations, name)
}

// answerAnnotations are the annotations Graph writes beside a list that are
// of the answer and say nothing of what the list holds: what its members
// are, and advice on the query.
var answerAnnotations = []string{"@odata.context", "@context", "@microsoft.graph.tips"}

// control is the control information a member's name names, without the
// member it annotates and the prefix OData lets a writer leave out, or the
// name itself where it is no annotation.
func control(name string) string {
	name = name[strings.LastIndexByte(name, '@')+1:]
	if n := len(odataPrefix); len(name) >= n && equalFoldASCII(name[:n], odataPrefix) {
		return name[n:]
	}
	return name
}

const odataPrefix = "odata."

// whole refuses a collection whose members say it may hold part of a list:
// the credentials it does not hold could let anyone in, and what is read
// from the rest would say less than the door admits. held is how many
// credentials its value holds.
func whole(ms []member, held int) error {
	for _, m := range ms {
		switch {
		case m.name == "value":
		case NamesNextPage(m.name):
			if m.value.kind != kindNull {
				return fmt.Errorf("the document names a next page in its member %s, so it holds part of a list of credentials, and the credentials on the pages it does not hold could let anyone in; give every page's credentials as one list", quote(m.name))
			}
		case NamesCount(m.name):
			if m.value.kind == kindNumber && m.value.text == strconv.Itoa(held) {
				continue
			}
			says := m.value.kind.String()
			if m.value.kind == kindNumber {
				says = truncated(m.value.text)
			}
			return fmt.Errorf("the document's member %s is %s and its value holds %d, so whether it holds the whole list of credentials is not known; give every page's credentials as one list", quote(m.name), says, held)
		case UnknownAnnotation(m.name):
			return fmt.Errorf("the document's list of credentials carries the annotation %s, which this parser does not know, so whether it is the whole list is not known; give every page's credentials as one list", quote(m.name))
		case !slices.Contains(answerAnnotations, m.name) && !slices.Contains(envelopeMembers, m.name):
			return fmt.Errorf("the document holds the member %s beside its list of credentials, which this parser does not know, so whether it is the whole list is not known; give every page's credentials as one list", quote(m.name))
		}
	}
	return nil
}
