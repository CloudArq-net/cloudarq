//go:build !tinygo

package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// What a bundle's refusals and limits are of. The collector writes a line
// beside a list it did not read whole, and names the list by its call and,
// for a door's, a subscription's or a principal's list, by the ID it asked
// it for. Every line is placed on the list it names, in any case and any
// punctuation, the call written with its placeholders or as it was asked,
// and a line that names a list, or the thing a list is of, without saying
// which list is every list it may be: passed over, it would leave a list
// Microsoft cut short read as whole.

// bundleLines is the bundle's refusals and limits, each placed once, so
// that a bundle of many doors finds each list's in one look.
type bundleLines struct {
	refused []AzureRefusal
	limits  []string
	// at is where each line is placed, its positions in the bundle's order.
	at map[lineName]*linesAt
}

// lineName is what a line names: a list of the whole tenant, by its call
// alone; one thing's list, by its call and the thing's ID, folded; a call
// of one thing's list and no thing, by the call alone; or a thing the
// bundle holds under no call the engine knows, by its ID alone.
type lineName struct{ call, id string }

type linesAt struct{ refused, limits []int }

// azureCall is a call of the collector's: the kind of thing a list read by
// it is of, and the name the bundle's top level gives the list, if it is
// the tenant's.
type azureCall struct {
	call, member string
	of           azureThing
}

type azureThing int

const (
	ofTenant azureThing = iota
	ofApplication
	ofIdentity
	ofPrincipal
	ofSubscription
	ofNothingRead // the engine reads no list by the call
)

// azureCalls are the calls the collector writes lines of, a call before one
// its placeholder could read as.
var azureCalls = []azureCall{
	{callBlueprints, "agent_identity_blueprints", ofTenant},
	{callAgentIdentities, "agent_identities", ofTenant},
	{callApplications, "applications", ofTenant},
	{callServicePrincipals, "service_principals", ofTenant},
	{callSubscriptions, "subscriptions", ofTenant},
	{callBlueprintCredentials, "", ofApplication},
	{callApplicationCredentials, "", ofApplication},
	{callAppRoleAssignments, "", ofPrincipal},
	{callPermissionGrants, "", ofPrincipal},
	{callServicePrincipal, "", ofPrincipal},
	{callIdentityCredentials, "", ofIdentity},
	{callIdentities, "", ofSubscription},
	{callRegistrationDefinitions, "", ofSubscription},
	{callRegistrationAssignments, "", ofSubscription},
	{callResourceGroups, "", ofSubscription},
	{callRoleDefinition, "", ofNothingRead},
}

// azureHosts are the hosts the calls are made to, as a line names them.
var azureHosts = [...]string{"graph.microsoft.com/", "management.azure.com/"}

// callIn finds the first call a folded line names, and where it ends.
func callIn(line string) (call azureCall, end int, named bool) {
	for from := 0; from < len(line); {
		at, host := len(line), ""
		for _, h := range azureHosts {
			if i := strings.Index(line[from:], h); i >= 0 && from+i < at {
				at, host = from+i, h
			}
		}
		from = at + len(host)
		for _, c := range azureCalls {
			if path, ok := strings.CutPrefix(c.call, "GET "+host); ok && host != "" {
				if n := pathAt(line[from:], foldASCII(path)); n >= 0 {
					return c, from + n, true
				}
			}
		}
	}
	return azureCall{}, 0, false
}

// callOrQuoted is a refusal's call as it is written where it is one the
// collector makes, and quoted otherwise.
func callOrQuoted(call string) string {
	if slices.ContainsFunc(azureCalls, func(c azureCall) bool { return c.call == call }) {
		return call
	}
	return quotedUpTo(call)
}

// codeOrQuoted is a refusal's code as it is written where it is one plain
// word, or the mark the strip of people leaves, and quoted otherwise.
func codeOrQuoted(code string) string {
	if code == azureRemoved || len(code) <= reasonBytes && plainOrQuoted(code) == code {
		return code
	}
	return quotedUpTo(code)
}

// pathAt is how much of s, folded, the call's path spans, its placeholders
// standing for what was asked, or -1 where s does not open on the path: at
// its end the path is followed by no more of a path and no more of an ID.
// Graph serves a list at v1.0 and at beta, and a line of either is the
// list's.
func pathAt(s, path string) int {
	at := 0
	for path != "" {
		literal, rest, placeholder := strings.Cut(path, "{")
		if !strings.HasPrefix(s[at:], literal) {
			other, versioned := strings.CutPrefix(literal, "v1.0/")
			if literal = "beta/" + other; !versioned {
				other, versioned = strings.CutPrefix(literal, "beta/beta/")
				literal = "v1.0/" + other
			}
			if !versioned || !strings.HasPrefix(s[at:], literal) {
				return -1
			}
		}
		at += len(literal)
		if !placeholder {
			break
		}
		name, after, _ := strings.Cut(rest, "}")
		path = after
		switch run := s[at:]; {
		case strings.HasPrefix(run, "{"+name+"}"):
			at += len(name) + len("{}")
		case name == "scope":
			n := strings.Index(run, after)
			if n <= 0 || strings.ContainsFunc(run[:n], isSpace) {
				return -1
			}
			at += n
		default:
			n := 0
			for n < len(run) && (after != "" && run[n] != '/' && !isSpace(rune(run[n])) || after == "" && inID(run[n])) {
				n++
			}
			// a path that ends on what it was asked for is asked for a GUID
			if n == 0 || after == "" && !isGUID(run[:n]) {
				return -1
			}
			at += n
		}
	}
	if end := s[at:]; end != "" && inID(end[0]) || len(end) > 1 && end[0] == '/' && (inID(end[1]) || end[1] == '{') {
		return -1
	}
	return at
}

// isSpace is whether r is a space or a control character of ASCII.
func isSpace(r rune) bool { return r <= ' ' || r == 0x7f }

// inID is whether a byte can be part of an ID, or of a name in one: an ID
// in a line ends at any other, or where the line does.
func inID(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_'
}

// azureThings is everything the bundle holds a list of, by the IDs a line
// could name it by.
type azureThings struct {
	tenant string
	// guids are the things each folded GUID names: an application or a
	// vendor under its appId too, which names it as well as its object ID.
	guids map[string][]azureNamed
	// identities are the managed identities' folded resource IDs, sorted,
	// so that one is found in a line by narrowing them byte by byte.
	identities []string
}

type azureNamed struct {
	of    azureThing
	id    string
	appID bool
}

// add names a thing by a GUID, once: two things of a kind on one ID, or on
// one appId, are a bundle that is refused where they are read. An ID that is
// not one names nothing a line could, and its bundle is refused there too.
func (t *azureThings) add(of azureThing, guid, id string) {
	if !isGUID(guid) || !isGUID(id) {
		return
	}
	named, guid := azureNamed{of, foldASCII(id), guid != id}, foldASCII(guid)
	if !slices.ContainsFunc(t.guids[guid], func(n azureNamed) bool { return n.of == of && n.appID == named.appID }) {
		t.guids[guid] = append(t.guids[guid], named)
	}
}

// things is what the bundle holds lists of.
func (c *collectedAzure) things() azureThings {
	t := azureThings{tenant: foldASCII(c.Tenant), guids: map[string][]azureNamed{}}
	for _, app := range c.Applications.Items {
		t.add(ofApplication, app.ID, app.ID)
		t.add(ofApplication, app.AppID, app.ID)
	}
	if c.ServicePrincipals != nil {
		for _, written := range c.ServicePrincipals.Vendors {
			var v struct {
				ID    string `json:"id"`
				AppID string `json:"appId"`
			}
			// one that does not decode is refused where the vendors are read
			if json.Unmarshal(written.RawMessage, &v) == nil {
				t.add(ofPrincipal, v.ID, v.ID)
				t.add(ofPrincipal, v.AppID, v.ID)
			}
		}
	}
	for _, r := range c.ResourcePrincipals {
		t.add(ofPrincipal, r.ID, r.ID)
	}
	for _, s := range c.Subscriptions.Items {
		t.add(ofSubscription, s.SubscriptionID, s.SubscriptionID)
		for _, identity := range s.Identities.Items {
			if _, ok := userAssignedIdentity(identity.ID); ok {
				t.identities = append(t.identities, foldASCII(identity.ID))
			}
		}
	}
	slices.Sort(t.identities)
	t.identities = slices.Compact(t.identities)
	return t
}

// in calls found with every thing a folded line names, and whether it names
// one of a kind the bundle lists and this is not one of: another tenant's
// GUID, say, or another identity.
func (t *azureThings) in(line string, found func(of azureThing, id, after string)) (others map[azureThing]bool) {
	others = map[azureThing]bool{}
	const identity = "/providers/microsoft.managedidentity/userassignedidentities/"
	for i := 0; i < len(line); {
		if n := t.identityAt(line[i:]); n > 0 {
			found(ofIdentity, line[i:i+n], line[i+n:])
			i += n
			continue
		}
		if strings.HasPrefix(line[i:], identity) && len(line) > i+len(identity) && inID(line[i+len(identity)]) {
			others[ofIdentity] = true
		}
		if len(line)-i < 36 || line[i+8] != '-' || !isGUID(line[i:i+36]) || len(line) > i+36 && isHex(line[i+36]) {
			i++
			continue
		}
		held, known := t.guids[line[i:i+36]]
		for _, n := range held {
			found(n.of, n.id, line[i+36:])
		}
		if !known && line[i:i+36] != t.tenant {
			for _, of := range []azureThing{ofApplication, ofPrincipal, ofSubscription} {
				others[of] = true
			}
		}
		i += 36
	}
	return others
}

func isHex(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' }

// identityAt is how long the managed identity's ID is that a folded line
// opens on, the longest where one opens another, or 0.
func (t *azureThings) identityAt(line string) int {
	if line[0] != '/' {
		return 0
	}
	ids, length := t.identities, 0
	for at := 0; len(ids) > 0; at++ {
		if len(ids[0]) == at {
			if at == len(line) || !inID(line[at]) {
				length = at
			}
			ids = ids[1:]
		}
		if at == len(line) || len(ids) == 0 {
			break
		}
		c := line[at]
		// the IDs that still agree open alike, so where the first and the
		// last of them go on with c every one does
		if ids[0][at] != c || ids[len(ids)-1][at] != c {
			from, _ := slices.BinarySearchFunc(ids, c, func(id string, c byte) int { return cmp.Compare(id[at], c) })
			to, _ := slices.BinarySearchFunc(ids, c, func(id string, c byte) int { return cmp.Or(cmp.Compare(id[at], c), -1) })
			ids = ids[from:to]
		}
	}
	return length
}

// underGroup ends the ID of a subscription's lines that are on one of its
// resource groups.
const underGroup = "/resourcegroups/"

// indexLines places the bundle's refusals and limits on what they name.
func indexLines(refused []AzureRefusal, limits []string, things azureThings) bundleLines {
	l := bundleLines{refused: refused, limits: limits, at: map[lineName]*linesAt{}}
	place := func(line string, call azureCall, named bool, add func(*linesAt)) {
		on := func(of lineName) {
			if l.at[of] == nil {
				l.at[of] = &linesAt{}
			}
			add(l.at[of])
		}
		switch {
		case named && call.of == ofNothingRead:
			return
		case named && call.of == ofTenant:
			on(lineName{call.call, ""})
			return
		}
		placed := false
		others := things.in(line, func(of azureThing, id, after string) {
			switch {
			case !named:
				on(lineName{"", id})
			case of == call.of:
				if placed = true; call.call == callRegistrationAssignments && strings.HasPrefix(after, underGroup) {
					id += underGroup
				}
				on(lineName{call.call, id})
			}
		})
		if named && !placed && !others[call.of] {
			on(lineName{call.call, ""})
		}
	}
	for i, r := range refused {
		text := foldASCII(r.Call)
		call, _, named := callIn(text)
		text += " " + foldASCII(r.On)
		if !named {
			text += " " + foldASCII(r.Code) + " " + foldASCII(r.Message)
		}
		place(text, call, named, func(at *linesAt) { at.refused = appendOnce(at.refused, i) })
	}
	for i, limit := range limits {
		text := foldASCII(limit)
		call, _, named := callIn(text)
		for _, c := range azureCalls {
			if rest, opens := strings.CutPrefix(text, c.member); !named && c.member != "" && opens && (rest == "" || !inID(rest[0])) {
				call, named = c, true
			}
		}
		place(text, call, named, func(at *linesAt) { at.limits = appendOnce(at.limits, i) })
	}
	return l
}

// appendOnce appends i to positions in order, unless it was the last.
func appendOnce(at []int, i int) []int {
	if len(at) > 0 && at[len(at)-1] == i {
		return at
	}
	return append(at, i)
}

// on is the refusals and limits placed on any of these, each in the
// bundle's order and once.
func (l bundleLines) on(names ...lineName) (refused []AzureRefusal, limits []string) {
	var at linesAt
	for _, name := range names {
		if placed := l.at[name]; placed != nil {
			at.refused, at.limits = append(at.refused, placed.refused...), append(at.limits, placed.limits...)
		}
	}
	slices.Sort(at.refused)
	slices.Sort(at.limits)
	for _, i := range slices.Compact(at.refused) {
		refused = append(refused, l.refused[i])
	}
	for _, i := range slices.Compact(at.limits) {
		limits = append(limits, l.limits[i])
	}
	return refused, limits
}

// ofDoor is the refusals and limits of these calls on the thing id, and
// those that name it under no call the engine knows.
func (l bundleLines) ofDoor(id string, calls ...string) ([]AzureRefusal, []string) {
	names := []lineName{{"", foldASCII(id)}}
	for _, call := range calls {
		names = append(names, lineName{call, foldASCII(id)})
	}
	return l.on(names...)
}

// ofList is the refusals and limits of a tenant-wide list's call.
func (l bundleLines) ofList(call string) ([]AzureRefusal, []string) { return l.on(lineName{call, ""}) }

// against is the first refusal and the first limit that may be of the list
// of these calls on on, which is empty for a tenant-wide list, whose lines
// its call alone names; nil where there is none. One line is on a list's
// call and leaves the list read: the depth bound's, which says which
// vendors' own lists were not read.
func (l bundleLines) against(on string, calls ...string) (refused *AzureRefusal, limit *string) {
	names := make([]lineName, 0, 2*len(calls)+1)
	for _, call := range calls {
		names = append(names, lineName{call, ""})
		if on != "" {
			names = append(names, lineName{call, foldASCII(on)})
		}
	}
	if on != "" {
		names = append(names, lineName{"", foldASCII(on)})
	}
	for _, name := range names {
		placed := l.at[name]
		if placed == nil {
			continue
		}
		if len(placed.refused) > 0 && refused == nil {
			refused = &l.refused[placed.refused[0]]
		}
		for _, i := range placed.limits {
			if limit == nil && !isDepthCap(l.limits[i]) {
				limit = &l.limits[i]
			}
		}
	}
	return refused, limit
}

// contradict refuses a list that says it was read beside a refusal or a
// limit that may be its own: the collector writes either only for a list
// that is refused or partial, so which of the two is so is not known.
func (l bundleLines) contradict(what, status, on string, calls ...string) error {
	if status != listRead {
		return nil
	}
	switch refused, limit := l.against(on, calls...); {
	case refused != nil:
		return fmt.Errorf("%s says read, and this bundle's refusals hold one %s, so whether it was read is not known; this bundle is not as cloudarq-collect wrote it%s", what, lineOn(refused.line()), ifNewer)
	case limit != nil:
		return fmt.Errorf("%s says read, and this bundle's limits hold one %s, so whether it was read whole is not known; this bundle is not as cloudarq-collect wrote it%s", what, lineOn(*limit), ifNewer)
	}
	return nil
}

// line is a refusal as one line: its call, what it was on, and its code,
// those the bundle wrote.
func (r AzureRefusal) line() string {
	return strings.Join(slices.DeleteFunc([]string{r.Call, r.On, r.Code}, func(s string) bool { return s == "" }), " ")
}

// lineOn is what a line is of and the line itself, as a refusal of its
// bundle says it.
func lineOn(line string) string {
	if call, _, named := callIn(foldASCII(line)); named {
		return "of its own call, " + call.call + ": " + nameUpTo(line)
	}
	return "that may be its own, " + nameUpTo(line)
}
