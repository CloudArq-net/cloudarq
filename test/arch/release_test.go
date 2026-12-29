package arch

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// appleSecrets are the only secrets release.yml may read: the six that
// scripts/release/mac-sign.sh signs and notarises the macOS files with. No
// other secret is read, so no PyPI token can be: PyPI takes the upload by
// trusted publishing, on the pypi job's own OIDC token.
var appleSecrets = []string{
	"APPLE_DEVELOPER_ID_P12",
	"APPLE_DEVELOPER_ID_P12_PASSWORD",
	"APPLE_TEAM_ID",
	"APPLE_NOTARY_KEY",
	"APPLE_NOTARY_KEY_ID",
	"APPLE_NOTARY_ISSUER_ID",
}

var (
	secretUse   = regexp.MustCompile(`secrets\s*\.\s*([A-Za-z0-9_]+)`)
	secretsWide = regexp.MustCompile(`secrets\s*\[|\(\s*secrets\s*\)`)
	secretEnv   = regexp.MustCompile(`^([A-Z0-9_]+): \$\{\{ secrets\.([A-Z0-9_]+) \}\}$`)
)

// TestTheReleaseSignsMacFilesAndPublishesToPyPIWithNoStoredToken holds
// release.yml to how its files leave it:
//
//   - the mac job, on a macOS runner, runs scripts/release/mac-sign.sh with
//     the six Apple secrets, each set by name into an environment variable
//     of that name; no other job, and no other line, reads a secret, and no
//     line reads secrets as a whole; the job is in the environment
//     macos-signing, whose secrets those are and whose rules name the refs
//     that may read them; it runs only on those refs, a v tag or main, and
//     on no other tag or branch, since GitHub fails, and does not skip, a job
//     whose environment refuses its ref, so a rehearsal started by hand from
//     another ref skips the job and goes on with the files unsigned;
//   - the wheels and install jobs run when the mac job is skipped, as in that
//     rehearsal, and not when it failed or was cancelled;
//   - the attest-mac job attests the signed files, and only when the mac
//     job says it signed them;
//   - a job builds the wheels with scripts/pypi/wheels.py, and the install
//     job installs them by pip, beside the one-line install, on Linux,
//     macOS and Windows;
//   - the pypi job publishes them by trusted publishing: in the pypi
//     environment, whose approval is the press, only for a tag's push,
//     after the wheels and the install job, through
//     pypa/gh-action-pypi-publish, with no password;
//   - the environments job runs scripts/release/environments.sh on the
//     repository, in every public copy, with no if of its own; the check job
//     needs it, and every other job comes after check, so nothing is built,
//     signed or published, and no environment is named, before both stand
//     with their rules.
func TestTheReleaseSignsMacFilesAndPublishesToPyPIWithNoStoredToken(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot(t), ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range releaseOutlets(string(raw)) {
		t.Error("release.yml: " + problem)
	}
}

// TestEachReleaseOutletChangeIsRefused: each change below, made to today's
// release.yml, is refused with a problem that names the reason, so a rule
// that stopped working would leave its change accepted.
func TestEachReleaseOutletChangeIsRefused(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot(t), ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	changes := []struct {
		name, old, new, want string
	}{
		{"a PyPI token as the upload's password",
			"          attestations: true\n",
			"          attestations: true\n          password: ${{ secrets.PYPI_API_TOKEN }}\n",
			"PYPI_API_TOKEN"},
		{"an Apple secret read by another job",
			"          path: wheels\n          if-no-files-found: error\n",
			"          path: wheels\n          if-no-files-found: error\n        env:\n          APPLE_TEAM_ID: ${{ secrets.APPLE_TEAM_ID }}\n",
			"outside the mac job"},
		{"every secret at once",
			"          APPLE_TEAM_ID: ${{ secrets.APPLE_TEAM_ID }}\n",
			"          APPLE_TEAM_ID: ${{ secrets.APPLE_TEAM_ID }}\n          ALL: ${{ toJSON(secrets) }}\n",
			"secrets as a whole"},
		{"a secret under another name",
			"          APPLE_TEAM_ID: ${{ secrets.APPLE_TEAM_ID }}\n",
			"          TEAM: ${{ secrets.APPLE_TEAM_ID }}\n",
			"under its own name"},
		{"the mac job outside the macos-signing environment",
			"    environment: macos-signing\n",
			"",
			"macos-signing environment"},
		{"the mac job without the signing script",
			"run: scripts/release/mac-sign.sh release",
			"run: echo nothing signed",
			"mac-sign.sh"},
		{"the pypi job outside the pypi environment",
			"      name: pypi\n",
			"      name: release\n",
			"pypi environment"},
		{"the pypi job on a run started by hand",
			"github.event_name == 'push' && github.ref_type == 'tag'",
			"github.ref_type == 'tag'",
			"tag's push"},
		{"the pypi job before the install job",
			"    needs: [wheels, install]\n",
			"    needs: [wheels]\n",
			"after the wheels and the install job"},
		{"the signed files attested whatever the mac job says",
			"    if: ${{ needs.mac.outputs.signed == 'true' && !github.event.repository.private }}\n",
			"    if: ${{ !github.event.repository.private }}\n",
			"when the mac job signed"},
		{"the mac job on every ref, so a rehearsal from a branch fails at it",
			"    if: ${{ startsWith(github.ref, 'refs/tags/v') || github.ref == 'refs/heads/main' }}\n",
			"",
			"refs the macos-signing environment allows"},
		{"the mac job on any tag, so a run started by hand from a tag that is no v tag fails at it",
			"    if: ${{ startsWith(github.ref, 'refs/tags/v') || github.ref == 'refs/heads/main' }}\n",
			"    if: ${{ github.ref_type == 'tag' || github.ref == 'refs/heads/main' }}\n",
			"runs on refs/tags/nightly"},
		{"the mac job skipped on main",
			"    if: ${{ startsWith(github.ref, 'refs/tags/v') || github.ref == 'refs/heads/main' }}\n",
			"    if: ${{ startsWith(github.ref, 'refs/tags/v') }}\n",
			"skips refs/heads/main"},
		{"the mac job's if in a form this test does not read",
			"    if: ${{ startsWith(github.ref, 'refs/tags/v') || github.ref == 'refs/heads/main' }}\n",
			"    if: ${{ contains(github.ref, 'refs/tags/v') || github.ref == 'refs/heads/main' }}\n",
			"cannot read"},
		{"the wheels job skipped whenever the mac job is",
			"    if: ${{ !cancelled() && needs.build.result == 'success' && (needs.mac.result == 'success' || needs.mac.result == 'skipped') }}\n",
			"",
			"the wheels job's if"},
		{"the install job after a failed mac job",
			"    if: ${{ !cancelled() && needs.build.result == 'success' && needs.wheels.result == 'success' && (needs.mac.result == 'success' || needs.mac.result == 'skipped') }}\n",
			"    if: ${{ !cancelled() && needs.build.result == 'success' && needs.wheels.result == 'success' }}\n",
			"the install job's if"},
		{"no look at the environments",
			"run: scripts/release/environments.sh \"$GITHUB_REPOSITORY\"",
			"run: echo not looked at",
			"environments.sh"},
		{"a look at the environments that lets the run go on",
			"        run: scripts/release/environments.sh",
			"        continue-on-error: true\n        run: scripts/release/environments.sh",
			"continue-on-error"},
		{"the look at the environments on a tag alone",
			"      - name: both environments stand with their rules\n        if: ${{ !github.event.repository.private }}\n",
			"      - name: both environments stand with their rules\n        if: ${{ github.ref_type == 'tag' }}\n",
			"in every public copy"},
		{"the check job before the environments job",
			"  check:\n    needs: environments\n",
			"  check:\n",
			"the check job needs"},
		{"a job after neither check nor the environments",
			"  build:\n    needs: check\n",
			"  build:\n",
			"the build job comes after nothing"},
		{"no macOS runner in the install job",
			"os: [ubuntu-24.04, macos-15, windows-2025]",
			"os: [ubuntu-24.04, windows-2025]",
			"macOS runner"},
	}
	for _, c := range changes {
		if strings.Count(text, c.old) != 1 {
			t.Errorf("%s: release.yml holds %q %d times, not once; this change no longer applies", c.name, c.old, strings.Count(text, c.old))
			continue
		}
		problems := releaseOutlets(strings.Replace(text, c.old, c.new, 1))
		found := false
		for _, p := range problems {
			if strings.Contains(p, c.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: accepted, or refused for another reason (want one naming %q): %q", c.name, c.want, problems)
		}
	}
}

// releaseJobs reads a workflow's jobs: each job's name and its lines.
func releaseJobs(lines []yamlLine) map[string][]yamlLine {
	jobs := map[string][]yamlLine{}
	in, current := false, ""
	for _, l := range lines {
		if l.indent == 0 {
			k, _, _ := keyOf(l.text)
			in, current = k == "jobs", ""
			continue
		}
		if !in {
			continue
		}
		if l.indent == 2 {
			k, _, _ := keyOf(l.text)
			current = k
			continue
		}
		if current != "" {
			jobs[current] = append(jobs[current], l)
		}
	}
	return jobs
}

// jobValue is the value of the job's own key (indented four) named key.
func jobValue(lines []yamlLine, key string) (string, bool) {
	for _, l := range lines {
		if k, v, ok := keyOf(l.text); ok && l.indent == 4 && k == key {
			return v, true
		}
	}
	return "", false
}

func jobHolds(lines []yamlLine, text string) bool {
	for _, l := range lines {
		if strings.Contains(l.text, text) {
			return true
		}
	}
	return false
}

// releaseOutlets returns what in release.yml's text breaks the rules
// TestTheReleaseSignsMacFilesAndPublishesToPyPIWithNoStoredToken names.
func releaseOutlets(text string) (problems []string) {
	lines, unread := structure(text)
	if len(unread) != 0 {
		return []string{"is not read as YAML reads it: " + listViolations(unread)}
	}
	jobs := releaseJobs(lines)
	inJob := map[int]string{}
	for name, ls := range jobs {
		for _, l := range ls {
			inJob[l.n] = name
		}
	}
	allowed := map[string]bool{}
	for _, s := range appleSecrets {
		allowed[s] = true
	}

	read := map[string]bool{}
	for _, l := range lines {
		if secretsWide.MatchString(l.text) {
			problems = append(problems, lineRef(l)+"reads secrets as a whole")
		}
		for _, m := range secretUse.FindAllStringSubmatch(l.text, -1) {
			name := m[1]
			switch {
			case !allowed[name]:
				problems = append(problems, lineRef(l)+"reads the secret "+name+", which is not one of the Apple secrets mac-sign.sh reads")
			case inJob[l.n] != "mac":
				problems = append(problems, lineRef(l)+"reads the secret "+name+" outside the mac job")
			default:
				e := secretEnv.FindStringSubmatch(strings.TrimSpace(l.text))
				if e == nil || e[1] != e[2] {
					problems = append(problems, lineRef(l)+"reads the secret "+name+" other than as an environment variable under its own name")
				}
				read[name] = true
			}
		}
	}

	mac, ok := jobs["mac"]
	if !ok {
		problems = append(problems, "has no mac job, which signs and notarises the macOS files")
	} else {
		if v, _ := jobValue(mac, "runs-on"); !strings.HasPrefix(v, "macos-") {
			problems = append(problems, "the mac job runs on '"+v+"', not on a macOS runner")
		}
		if v, _ := jobValue(mac, "environment"); v != "macos-signing" {
			problems = append(problems, "the mac job's environment is '"+v+"', not the macos-signing environment, whose secrets are the Apple ones and whose rules name the refs that may read them")
		}
		problems = append(problems, macRefs(mac)...)
		if !jobHolds(mac, "run: scripts/release/mac-sign.sh release") {
			problems = append(problems, "the mac job does not run scripts/release/mac-sign.sh on the release's files")
		}
		var unread []string
		for _, s := range appleSecrets {
			if !read[s] {
				unread = append(unread, s)
			}
		}
		if len(unread) != 0 {
			problems = append(problems, "the mac job does not give mac-sign.sh "+strings.Join(unread, ", "))
		}
	}

	if attest, ok := jobs["attest-mac"]; !ok {
		problems = append(problems, "has no attest-mac job, which attests the signed macOS files")
	} else {
		if v, _ := jobValue(attest, "if"); !strings.Contains(v, "needs.mac.outputs.signed == 'true'") {
			problems = append(problems, "the attest-mac job's if is '"+v+"': it must attest only when the mac job signed the files")
		}
		if !jobHolds(attest, "uses: actions/attest@") {
			problems = append(problems, "the attest-mac job does not attest with actions/attest")
		}
	}

	if wheels, ok := jobs["wheels"]; !ok || !jobHolds(wheels, "scripts/pypi/wheels.py") {
		problems = append(problems, "has no wheels job that builds the wheels with scripts/pypi/wheels.py")
	}
	// A job that needs a skipped job is skipped with it, unless its if says
	// otherwise: the wheels and the install go on when the mac job is
	// skipped, and only when every job they need succeeded or was skipped.
	macDone := "(needs.mac.result == 'success' || needs.mac.result == 'skipped')"
	for _, w := range []struct{ job, want string }{
		{"wheels", "${{ !cancelled() && needs.build.result == 'success' && " + macDone + " }}"},
		{"install", "${{ !cancelled() && needs.build.result == 'success' && needs.wheels.result == 'success' && " + macDone + " }}"},
	} {
		if ls, ok := jobs[w.job]; ok {
			if v, _ := jobValue(ls, "if"); v != w.want {
				problems = append(problems, "the "+w.job+" job's if is '"+v+"', not '"+w.want+"': it must go on when the mac job is skipped, as in a rehearsal from a branch, and not when a job it needs failed")
			}
		}
	}
	if install, ok := jobs["install"]; !ok {
		problems = append(problems, "has no install job")
	} else {
		if !jobHolds(install, "macos-") {
			problems = append(problems, "the install job has no macOS runner, so the macOS files are never installed")
		}
		if !jobHolds(install, "pip install") {
			problems = append(problems, "the install job does not install the wheels by pip")
		}
	}

	problems = append(problems, environmentsFirst(jobs)...)

	pypi, ok := jobs["pypi"]
	if !ok {
		problems = append(problems, "has no pypi job, which publishes the wheels by trusted publishing")
		return problems
	}
	env := false
	for i, l := range pypi {
		if k, _, _ := keyOf(l.text); l.indent == 4 && k == "environment" {
			for _, m := range pypi[i+1:] {
				if m.indent <= 4 {
					break
				}
				if k, v, _ := keyOf(m.text); k == "name" && v == "pypi" {
					env = true
				}
			}
		}
	}
	if !env {
		problems = append(problems, "the pypi job is not in the pypi environment, whose approval is the press PyPI's trusted publisher names")
	}
	if v, _ := jobValue(pypi, "if"); !strings.Contains(v, "github.event_name == 'push' && github.ref_type == 'tag'") {
		problems = append(problems, "the pypi job's if is '"+v+"': it must run only on a tag's push")
	}
	if v, _ := jobValue(pypi, "needs"); v != "[wheels, install]" {
		problems = append(problems, "the pypi job needs '"+v+"': it must run after the wheels and the install job, [wheels, install]")
	}
	if !jobHolds(pypi, "uses: pypa/gh-action-pypi-publish@") {
		problems = append(problems, "the pypi job does not publish through pypa/gh-action-pypi-publish")
	}
	for _, l := range pypi {
		if k, _, _ := keyOf(l.text); k == "password" || k == "user" {
			problems = append(problems, lineRef(l)+"gives the PyPI upload a "+k+"; trusted publishing needs none")
		}
	}
	sort.Strings(problems)
	return problems
}

// environmentsFirst returns what in release.yml's jobs lets one of them run
// before scripts/release/environments.sh has found both environments standing.
func environmentsFirst(jobs map[string][]yamlLine) (problems []string) {
	look, ok := jobs["environments"]
	if !ok {
		return []string{"has no environments job, which runs scripts/release/environments.sh before any other job"}
	}
	if !jobHolds(look, `run: scripts/release/environments.sh "$GITHUB_REPOSITORY"`) {
		problems = append(problems, "the environments job does not run scripts/release/environments.sh on the repository")
	}
	if jobHolds(look, "continue-on-error") {
		problems = append(problems, "the environments job holds a continue-on-error, so the run goes on when an environment does not stand")
	}
	if v, held := jobValue(look, "if"); held {
		problems = append(problems, "the environments job's if is '"+v+"': the jobs after it are skipped with it")
	}
	for _, l := range look {
		if k, v, _ := keyOf(l.text); l.indent > 4 && k == "if" && v != "${{ !github.event.repository.private }}" {
			problems = append(problems, lineRef(l)+"looks at the environments if '"+v+"': it must look in every public copy, whatever started the run")
		}
	}
	if v, _ := jobValue(jobs["check"], "needs"); v != "environments" {
		problems = append(problems, "the check job needs '"+v+"', not environments: it must wait for the look at them")
	}
	for name, lines := range jobs {
		if v, _ := jobValue(lines, "needs"); v == "" && name != "environments" && name != "check" {
			problems = append(problems, "the "+name+" job comes after nothing, so it runs before the environments are looked at")
		}
	}
	return problems
}

// The refs the mac job's if is held to: the macos-signing environment's
// deployment rules allow the v tags and main, and no other ref.
var (
	macAllowed = []string{"refs/tags/v0.8.0", "refs/heads/main"}
	macRefused = []string{"refs/tags/nightly", "refs/tags/release-0.8.0", "refs/heads/next", "refs/heads/mainline", "refs/pull/1/merge"}
)

// macRefs returns what in the mac job's if lets it run on a ref the
// macos-signing environment refuses, or skips one it allows.
func macRefs(mac []yamlLine) (problems []string) {
	v, _ := jobValue(mac, "if")
	for _, ref := range append(append([]string{}, macAllowed...), macRefused...) {
		run, ok := runsOn(v, ref)
		allowed := slices.Contains(macAllowed, ref)
		switch {
		case !ok:
			return []string{"the mac job's if is '" + v + "', which this test cannot read: it reads terms joined by ||, each github.ref == '…', startsWith(github.ref, '…') or github.ref_type == 'tag' or 'branch'"}
		case run && !allowed:
			problems = append(problems, "the mac job's if is '"+v+"': it runs on "+ref+", which is not a v tag or main: it must run only on the refs the macos-signing environment allows, since GitHub fails, and does not skip, a job whose environment refuses its ref, so a run from "+ref+" would stop there")
		case !run && allowed:
			problems = append(problems, "the mac job's if is '"+v+"': it skips "+ref+", which the macos-signing environment allows, so the files built from it go out unsigned")
		}
	}
	return problems
}

// runsOn says whether a job whose if is cond runs on ref, reading the one
// form these conditions take: terms joined by ||, each github.ref == '…',
// startsWith(github.ref, '…'), or github.ref_type == 'tag' or 'branch', in
// ${{ }} or bare. Strings compare as GitHub compares them, ignoring case. An
// empty if runs on every ref. ok is false for any other condition.
func runsOn(cond, ref string) (run, ok bool) {
	cond = strings.TrimSpace(cond)
	if cond == "" {
		return true, true
	}
	if inner, found := strings.CutPrefix(cond, "${{"); found {
		if cond, found = strings.CutSuffix(inner, "}}"); !found {
			return false, false
		}
	}
	refType := ""
	switch {
	case strings.HasPrefix(ref, "refs/tags/"):
		refType = "tag"
	case strings.HasPrefix(ref, "refs/heads/"):
		refType = "branch"
	}
	for _, term := range strings.Split(cond, "||") {
		m := refTerm.FindStringSubmatch(strings.TrimSpace(term))
		switch {
		case m == nil:
			return false, false
		case m[1] != "":
			run = run || strings.EqualFold(ref, m[2])
		case m[3] != "":
			run = run || strings.HasPrefix(strings.ToLower(ref), strings.ToLower(m[3]))
		default:
			run = run || strings.EqualFold(refType, m[4])
		}
	}
	return run, true
}

var refTerm = regexp.MustCompile(`^(?:(github\.ref == )'([^']*)'|startsWith\(github\.ref, '([^']+)'\)|github\.ref_type == '(tag|branch)')$`)

func lineRef(l yamlLine) string {
	return "line " + strconv.Itoa(l.n) + ": "
}
