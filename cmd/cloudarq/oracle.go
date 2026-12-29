package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/oracle"
	"github.com/CloudArq-net/cloudarq/internal/report"
)

// exitNotProven is cloudarq oracle's own exit code, beside exitAnswered,
// exitUnread and exitUsage, which mean what they mean to admits: score read
// a run that does not prove what it was made for, or write found no policy
// to ask AWS about.
const exitNotProven = 3

// defaultMaxCalls is how many calls write puts in a file unless told
// otherwise: the public trust policies the engine is held to are 145, two
// calls each, and ten calls check the check.
const defaultMaxCalls = 300

// runOracle is the subcommand that has AWS's own reasoner check the
// engine's answers: `cloudarq oracle write` writes the calls to make, and
// `cloudarq oracle score` reads the replies back. It makes no call itself.
// It reads the files named and writes the file named with --out, and every
// word but its refusals is composed in internal/oracle.
func runOracle(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "write":
			return oracleWrite(args[1:], stdout, stderr)
		case "score":
			return oracleScore(args[1:], stdout, stderr)
		}
	}
	return oracleMisused(stderr, "cloudarq oracle: the first word is write or score.")
}

// oracleMisused is a command line not understood: the reason, and then the
// usage.
func oracleMisused(stderr io.Writer, reason string) int {
	if reason != "" {
		fmt.Fprintln(stderr, reason)
	}
	oracleUsage(stderr)
	return exitUsage
}

// oracleFlags reads a subcommand's flags wherever they appear, or says why
// they are not read, as admits does.
func oracleFlags(flags *flag.FlagSet, args []string, stderr io.Writer) (paths []string, ok bool) {
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	paths, err := parse(flags, args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		oracleMisused(stderr, "")
	case err != nil:
		oracleMisused(stderr, report.WithoutControls(err.Error()))
	}
	return paths, err == nil
}

// oracleWrite reads every policy of a directory and writes the calls file.
// How many calls it holds and what they cost is printed before the file is
// written, and a file past --max-calls is not written.
func oracleWrite(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("oracle write", flag.ContinueOnError)
	out := flags.String("out", "", "the file to write the calls to, which must not exist")
	most := flags.Int("max-calls", defaultMaxCalls, "the most calls to write")
	paths, ok := oracleFlags(flags, args, stderr)
	if !ok {
		return exitUsage
	}
	if len(paths) != 1 || *out == "" {
		return oracleMisused(stderr, "cloudarq oracle write: one directory of policies, and the file to write with --out.")
	}
	calls, others, err := callsAbout(paths[0])
	if err != nil {
		return oracleUnread(stderr, "write", err)
	}
	io.WriteString(stdout, calls.Summary())
	if others > 0 {
		fmt.Fprintf(stderr, "cloudarq oracle write: %d of the directory's entries are not files named *.json, and were not read\n", others)
	}
	switch {
	case calls.Asked == 0:
		fmt.Fprintln(stderr, "cloudarq oracle write: there is no policy to ask AWS about, so no file is written")
		return exitNotProven
	case calls.Count > *most:
		fmt.Fprintf(stderr, "cloudarq oracle write: that is more than %d calls, so no file is written; --max-calls %d allows it\n", *most, calls.Count)
		return exitUsage
	}
	if err := writeNew(*out, calls.File); err != nil {
		return oracleUnread(stderr, "write", err)
	}
	fmt.Fprintf(stdout, "written to %s, which holds the policies as given\n", strconv.QuoteToASCII(*out))
	return exitAnswered
}

// callsAbout is the calls about each file named *.json of a directory, read
// as one policy by the file's name, and how many other entries the
// directory holds. A file is read one byte past the bound the engine reads,
// which is enough for the engine to refuse it.
func callsAbout(directory string) (calls oracle.Calls, others int, err error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return oracle.Calls{}, 0, err
	}
	var policies []oracle.Policy
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			others++
			continue
		}
		text, err := readFileUpTo(filepath.Join(directory, e.Name()), report.MaxDocumentBytes)
		if err != nil {
			return oracle.Calls{}, 0, err
		}
		policies = append(policies, oracle.Policy{Name: e.Name(), Text: text})
	}
	calls, err = oracle.Write(policies)
	return calls, others, err
}

// writeNew writes a file where there was none, for its owner alone to
// read: a path given by mistake, a policy's own, is not written over.
func writeNew(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	return errors.Join(err, f.Close())
}

// oracleScore reads a calls file and the replies to it and prints the
// score.
func oracleScore(args []string, stdout, stderr io.Writer) int {
	paths, ok := oracleFlags(flag.NewFlagSet("oracle score", flag.ContinueOnError), args, stderr)
	if !ok {
		return exitUsage
	}
	if len(paths) != 2 {
		return oracleMisused(stderr, "cloudarq oracle score: the calls file, and then the file of replies.")
	}
	calls, err := os.ReadFile(paths[0])
	if err != nil {
		return oracleUnread(stderr, "score", err)
	}
	replies, err := os.ReadFile(paths[1])
	if err != nil {
		return oracleUnread(stderr, "score", err)
	}
	result, err := oracle.Score(calls, replies)
	if err != nil {
		return oracleUnread(stderr, "score", err)
	}
	io.WriteString(stdout, result.Text())
	if !result.Proven() {
		return exitNotProven
	}
	return exitAnswered
}

// oracleUnread is a file not read, or not written, and why.
func oracleUnread(stderr io.Writer, command string, err error) int {
	fmt.Fprintf(stderr, "cloudarq oracle %s: %s\n", command, report.WithoutControls(err.Error()))
	return exitUnread
}

// oracleUsage is the whole of the subcommand's surface.
func oracleUsage(w io.Writer) {
	fmt.Fprint(w, `usage: cloudarq oracle write <directory> --out <file> [--max-calls <n>]
       cloudarq oracle score <calls> <replies>

oracle has AWS's own policy reasoner, IAM Access Analyzer, check the
engine's answers. It makes no call and holds no credential: write writes
one file of calls, you make them with the AWS CLI and your own
credentials, and score reads the replies. The package documentation of
internal/oracle holds the two files' formats and a loop that makes the
calls.

Make the calls in an AWS account of your own that is kept for testing,
never in a customer's.

write reads each file named *.json in the directory as one AWS role trust
policy, prints how many calls it takes to check the engine's answers to
them and what AWS charges for them, and then writes the calls: two a
policy, one in each direction, and ten whose answer is certain. The file
holds the policies as given.

  --out <f>         the file to write, which must not exist
  --max-calls <n>   the most calls to write, 300 unless given; past it no
                    file is written

score prints three counts, each with its policies' names: unsafe, where
the engine may show fewer than AWS lets in; safe over-report, where it may
show more; and not compared, which is never a pass.
A policy whose two calls AWS both answers FAIL counts once, as unsafe.
A policy the engine did not read whole is not compared at all, even where
the part not read lets nobody in, as a condition it does not read on a
statement that grants sts:TagSession alone.

exit codes:
  0  write: the file was written. score: AWS answered every question, as
     it must where the answer is certain, and no answer compared is unsafe
  1  a file was not read or not written, or is not what it must be: calls
     changed after they were written, or a reply to none of them
  2  this command line was not understood, or asks for more calls than
     --max-calls
  3  write: there is no policy to ask AWS about. score: an answer is
     unsafe, nothing was compared, a question has no PASS or FAIL, or AWS
     did not answer as it must where the answer is certain
`)
}
