package main

import (
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/report"
	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// gate is what --fail-on and --fail-on-unknown ask of an answer, for a
// pipeline that reads the exit code rather than the answer. The ring is the
// user's threshold, not the command's ranking: the command still writes
// the whole answer, in the same words, and with neither flag it exits as
// it always has. What an answer reaches, and whether it is exact, is the
// engine's verdict (report.Answer.Verdict); the gate holds it to the
// threshold. A bundle's verdict is the engine's too (report.Bundle.Verdict
// and its Entra and Google Cloud kin), so a bundle is held to the gate as
// one answer is. A gate with neither flag set never trips.
type gate struct {
	// ring is the ring --fail-on names, and atRing whether it was given.
	ring   ring.Place
	atRing bool
	// unknown is --fail-on-unknown.
	unknown bool
}

// set reports whether either flag was given.
func (g gate) set() bool { return g.atRing || g.unknown }

// meets reports whether the engine's verdict, of an answer or a whole
// bundle, meets the gate.
func (g gate) meets(v report.Verdict) bool {
	return g.set() && v.Meets(g.ring, g.atRing, g.unknown)
}

// ringNamed is the ring --fail-on takes by its name, and whether it is one.
func ringNamed(name string) (ring.Place, bool) {
	for p := ring.Anyone; p.Ring(); p++ {
		if p.String() == name {
			return p, true
		}
	}
	return ring.Anyone, false
}

// ringWords lists the rings --fail-on takes, the engine's, from the
// outermost: anyone, platform, outsider, yours and people.
func ringWords() string {
	var names []string
	for p := ring.Anyone; p.Ring(); p++ {
		names = append(names, p.String())
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// verdict is the exit code of an answered command under the gate: code as
// the command would exit without it, exit 1 and 2 keeping their meanings
// before any verdict, and exitThreshold where the answer, or the bundle,
// met the gate.
func (g gate) verdict(code int, tripped bool) int {
	if code == exitAnswered && tripped {
		return exitThreshold
	}
	return code
}
