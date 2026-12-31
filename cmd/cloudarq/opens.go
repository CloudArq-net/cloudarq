package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/parse/terraform"
	"github.com/CloudArq-net/cloudarq/internal/report"
	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// opens is the check of a pull request: it reads a Terraform plan and says
// who newly gets in once it is applied. It decides the exit code and nothing
// else; the answer and its words are the report's.
func opens(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("opens", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	var owners []string
	var wrote ownersWritten
	var refused *invalidValue
	refuse := func(flag, value, why string) {
		if why != "" && refused == nil {
			refused = &invalidValue{flag, value, why}
		}
	}
	flags.Func("owner", "an owner declared as yours", func(owner string) error {
		refuse("owner", owner, ownerRefused(owner))
		owners, wrote = append(owners, owner), append(wrote, ownerAt{"owner", owner, 0})
		return nil
	})
	flags.Func("owners", "a file of owners declared as yours, one a line", func(path string) error {
		lines, why := readOwners(path)
		refuse("owners", path, why)
		for i := range lines {
			wrote = append(wrote, ownerAt{"owners", path, i + 1})
		}
		owners = append(owners, lines...)
		return nil
	})
	at, given := ring.Yours, false
	flags.Func("fail-on", "the ring at or beyond which a new way in counts", func(value string) error {
		named, ok := ringNamed(value)
		switch {
		case given:
			refuse("fail-on", value, "--fail-on takes one ring, and was given one already")
		case !ok:
			refuse("fail-on", value, "the rings are "+ringWords())
		}
		at, given = named, true
		return nil
	})
	wrong := func(why string) int {
		if why != "" {
			fmt.Fprintln(stderr, "cloudarq opens: "+report.WithoutControls(why))
		}
		opensUsage(stderr)
		return exitUsage
	}
	paths, err := parse(flags, args)
	switch {
	case err == flag.ErrHelp:
		return wrong("")
	case err != nil:
		return wrong(err.Error())
	case len(paths) != 1:
		return wrong(fmt.Sprintf(`one plan, given as a path or as "-"; %d were given.`, len(paths)))
	}
	declared := []byte(strings.Join(owners, "\n"))
	if refused == nil {
		refused = wrote.refused(report.RefusedBeside(declared))
	}
	if refused != nil {
		refused.say(stderr)
		return wrong("")
	}
	unread := func(why string) int {
		fmt.Fprintf(stderr, "cloudarq opens: %+q was not read: %s. It reads what this prints: terraform show -json <plan>\n", paths[0], report.WithoutControls(why))
		return exitUnread
	}
	raw, err := readUpTo(paths[0], stdin, report.MaxBundleBytes)
	if err != nil {
		return unread(notRead(err))
	}
	if len(raw) > report.MaxBundleBytes {
		return unread(fmt.Sprintf("it is longer than %d bytes, the most that is read", report.MaxBundleBytes))
	}
	changes, err := terraform.ParseChanges(raw)
	if err != nil {
		return unread(err.Error())
	}
	check, err := report.CheckPlan(changes, declared, at)
	if err != nil {
		return wrong(err.Error())
	}
	io.WriteString(stdout, check.Text())
	switch {
	case check.Opens:
		return exitThreshold
	case check.CannotTell:
		return exitCannotTell
	}
	return exitAnswered
}

func opensUsage(w io.Writer) {
	fmt.Fprint(w, `usage: cloudarq opens <plan.json|-> [--owner <o>]... [--owners <f>]... [--fail-on <ring>]

opens reads a Terraform plan, as terraform show -json <plan> prints it, and
says who newly gets in once it is applied. It holds what each AWS role
trusts now against what it will trust, and prints each door that opens with
a caller that gets in after the change and not before it. It reads the plan
and nothing else: it opens no network connection and needs no credentials.
"-" reads standard input.

  --owner <o>    declare an owner as yours, as github:acme or
                 aws:111122223333; repeat it for each
  --owners <f>   declare as yours the owners in the file f, one a line
  --fail-on <ring>
                 count a new way in only at this ring or beyond it: anyone,
                 platform, outsider, yours or people. Without it, yours: a
                 new way in for a repository of your own counts too. One that
                 doesn't count is printed all the same

exit codes:
  0  the change opens no new door, proven for every role in the plan
  1  the plan was not read; the reason goes to standard error, and nothing
     to standard output
  2  this command line was not understood
  3  the change opens a door
  4  no new door was found, but something in the plan couldn't be checked
`)
}
