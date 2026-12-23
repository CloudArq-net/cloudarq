package arch

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// windowsEvents are the only events that start windows.yml: a schedule, a
// push of a release tag and a run started by hand. A Windows runner's
// minute costs more than a Linux one's, so a change is checked on Windows
// once a night and before a release, never on each push to main or on a
// pull request, where ci.yml checks it on Linux.
var windowsEvents = []string{"push", "schedule", "workflow_dispatch"}

var cronLine = regexp.MustCompile(`^-\s+cron:\s*'([^']*)'$`)

// cronFields are the bounds of a cron line's five fields, in order: the
// minute, the hour, the day of the month, the month and the day of the
// week, Sunday being 0.
var cronFields = []struct {
	name     string
	min, max int
}{{"minute", 0, 59}, {"hour", 0, 23}, {"day of the month", 1, 31}, {"month", 1, 12}, {"day of the week", 0, 6}}

// cronItem is one item of a field's comma-separated list: *, a number or
// a range, then a step, if any.
var cronItem = regexp.MustCompile(`^(?:\*|([0-9]+)(?:-([0-9]+))?)(?:/([0-9]+))?$`)

// TestWindowsRunsNightlyOnReleaseTagsAndByHandOnly holds windows.yml's on:
// to windowsTriggers, beside release.yml's.
func TestWindowsRunsNightlyOnReleaseTagsAndByHandOnly(t *testing.T) {
	dir := filepath.Join(moduleRoot(t), ".github", "workflows")
	windows, err := os.ReadFile(filepath.Join(dir, "windows.yml"))
	if err != nil {
		t.Fatal(err)
	}
	release, err := os.ReadFile(filepath.Join(dir, "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range windowsTriggers(string(windows), string(release)) {
		t.Error("windows.yml: " + problem)
	}
}

// windowsOn is an on: windowsTriggers accepts, which each fixture of
// TestEachWindowsTriggerFixtureIsRefusedForItsOwnReason changes in one way.
const windowsOn = `name: windows
on:
  schedule:
    - cron: '30 0 * * *'
  push:
    tags: ['v[0-9]*']
  workflow_dispatch:
permissions: {}
`

const releaseOn = `name: release
on:
  push:
    tags: ['v[0-9]*']
  workflow_dispatch:
permissions: {}
`

// TestEachWindowsTriggerFixtureIsRefusedForItsOwnReason: windowsOn is
// accepted, and each change of it is refused with a problem naming the
// reason, so a rule that stopped working would leave its fixture accepted.
func TestEachWindowsTriggerFixtureIsRefusedForItsOwnReason(t *testing.T) {
	if problems := windowsTriggers(windowsOn, releaseOn); len(problems) != 0 {
		t.Fatalf("the accepted on: is refused:\n%s", strings.Join(problems, "\n"))
	}
	for _, c := range []struct{ name, from, to, reason string }{
		{"a pull request", "  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n", "starts on"},
		{"a push of a branch", "    tags: ['v[0-9]*']\n", "    branches: [main]\n", "push filters on"},
		{"a push of a branch beside the tags", "    tags: ['v[0-9]*']\n", "    tags: ['v[0-9]*']\n    branches: [main]\n", "push filters on"},
		{"every tag", "    tags: ['v[0-9]*']\n", "    tags: ['**']\n", "release.yml's"},
		{"a tag release.yml does not build", "    tags: ['v[0-9]*']\n", "    tags: ['v*']\n", "release.yml's"},
		{"a minute past 59", "'30 0 * * *'", "'99 0 * * *'", "cron"},
		{"an hour past 23", "'30 0 * * *'", "'30 24 * * *'", "cron"},
		{"a day of the month of 0", "'30 0 * * *'", "'30 0 0 * *'", "cron"},
		{"a month past 12", "'30 0 * * *'", "'30 0 * 13 *'", "cron"},
		{"a weekday past 6", "'30 0 * * *'", "'30 0 * * 8'", "cron"},
		{"a range ending before it starts", "'30 0 * * *'", "'30 5-2 * * *'", "cron"},
		{"a step of 0", "'30 0 * * *'", "'*/0 0 * * *'", "cron"},
		{"four fields", "'30 0 * * *'", "'30 0 * *'", "cron"},
		{"no cron line", "    - cron: '30 0 * * *'\n", "", "names no cron line"},
	} {
		text := strings.Replace(windowsOn, c.from, c.to, 1)
		if text == windowsOn {
			t.Fatalf("%s: the fixture changes nothing", c.name)
		}
		problems := windowsTriggers(text, releaseOn)
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, c.reason) }) {
			t.Errorf("%s: want a problem naming %q, got %q", c.name, c.reason, problems)
		}
	}
}

// windowsTriggers returns what is wrong with windows's on:, release being
// release.yml's text: it starts on windowsEvents and nothing else; a push
// only of tags, never of a branch, and of exactly the tags release.yml
// builds; and a schedule of one cron line or more, each field in its
// bounds.
func windowsTriggers(windows, release string) (problems []string) {
	lines, unread := structure(windows)
	add := func(line int, rule, format string, args ...any) {
		problems = append(problems, violation{line, rule, fmt.Sprintf(format, args...)}.String())
	}
	for _, v := range unread {
		problems = append(problems, v.String())
	}
	on := topKey(lines, "on")
	if on < 0 {
		return append(problems, "no top-level on:")
	}
	events, read := triggers(lines, []int{on}, add)
	if !read {
		return append(problems, "on: is not read as a list of events")
	}
	got := slices.Sorted(slices.Values(events))
	if !slices.Equal(got, windowsEvents) {
		add(lines[on].n, "events", "starts on %s; want %s", strings.Join(got, ", "), strings.Join(windowsEvents, ", "))
	}

	body := blockAfter(lines, on)
	for _, i := range childrenOf(body, add) {
		k, _, _ := keyOf(body[i].text)
		event := blockAfter(body, i)
		switch k {
		case "push":
			var keys []string
			for _, j := range childrenOf(event, add) {
				key, _, _ := keyOf(event[j].text)
				keys = append(keys, key)
			}
			if !slices.Equal(keys, []string{"tags"}) {
				add(body[i].n, "push", "push filters on %v; want tags alone, so no push of a branch starts it", keys)
				continue
			}
			// A release.yml this reader cannot follow gives no tags, and is
			// refused for that.
			releaseLines, _ := structure(release)
			tags, ok := pushTags(lines)
			want, wantOK := pushTags(releaseLines)
			if !wantOK {
				add(0, "tags", "release.yml's push: tags: is not read as a list")
			} else if !ok || !slices.Equal(tags, want) {
				add(event[0].n, "tags", "push: tags: %q; want release.yml's, %q", tags, want)
			}
		case "schedule":
			crons := 0
			for _, l := range event {
				m := cronLine.FindStringSubmatch(l.text)
				if m == nil {
					add(l.n, "cron", "%q under schedule: is not a cron line", l.text)
					continue
				}
				if wrong := cronWrong(m[1]); wrong != "" {
					add(l.n, "cron", "%q: %s", m[1], wrong)
					continue
				}
				crons++
			}
			if crons == 0 {
				add(body[i].n, "cron", "schedule: names no cron line")
			}
		}
	}
	return problems
}

// cronWrong says what is wrong with a cron expression, or "": five fields,
// each a list of items cronItem reads, every number in its field's bounds,
// a range not ending before it starts, and no step of 0.
func cronWrong(expr string) string {
	fields := strings.Split(expr, " ")
	if len(fields) != len(cronFields) {
		return fmt.Sprintf("%d fields; want %d", len(fields), len(cronFields))
	}
	for f, field := range fields {
		bound := cronFields[f]
		for _, item := range strings.Split(field, ",") {
			m := cronItem.FindStringSubmatch(item)
			if m == nil {
				return fmt.Sprintf("the %s %q is not *, a number or a range, with a step or without", bound.name, item)
			}
			from, to, step := atoi(m[1]), atoi(m[2]), atoi(m[3])
			switch {
			case m[1] != "" && (from < bound.min || from > bound.max), m[2] != "" && (to < bound.min || to > bound.max):
				return fmt.Sprintf("the %s %q is outside %d-%d", bound.name, item, bound.min, bound.max)
			case m[2] != "" && to < from:
				return fmt.Sprintf("the %s %q ends before it starts", bound.name, item)
			case m[3] != "" && step == 0:
				return fmt.Sprintf("the %s %q steps by 0", bound.name, item)
			}
		}
	}
	return ""
}

// atoi is the number cronItem matched, digits alone; 0 for none, and one
// past any bound for digits too many to hold.
func atoi(digits string) int {
	if digits == "" {
		return 0
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return 100
	}
	return n
}

// pushTags reads a workflow's on: push: tags: as a flow list of patterns,
// split at each comma.
func pushTags(lines []yamlLine) (tags []string, ok bool) {
	on := topKey(lines, "on")
	if on < 0 {
		return nil, false
	}
	body := blockAfter(lines, on)
	for i, l := range body {
		if k, _, isKey := keyOf(l.text); !isKey || k != "push" || l.indent != body[0].indent {
			continue
		}
		for _, t := range blockAfter(body, i) {
			k, v, isKey := keyOf(t.text)
			if !isKey || k != "tags" {
				continue
			}
			// A pattern holds brackets of its own, as v[0-9]* does, so
			// the list is what lies between the first [ and the last ].
			inner, open := strings.CutPrefix(v, "[")
			inner, closed := strings.CutSuffix(inner, "]")
			if !open || !closed || strings.TrimSpace(inner) == "" {
				return nil, false
			}
			for _, item := range strings.Split(inner, ",") {
				tags = append(tags, unquote(strings.TrimSpace(item)))
			}
			return tags, true
		}
	}
	return nil, false
}

// topKey is the index of the top-level line holding key, or -1.
func topKey(lines []yamlLine, key string) int {
	for i, l := range lines {
		if k, _, ok := keyOf(l.text); ok && l.indent == 0 && k == key {
			return i
		}
	}
	return -1
}
