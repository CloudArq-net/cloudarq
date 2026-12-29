package report

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// agrees fails the test unless instant reads s as package time does: both
// refuse it, or both read the one moment, whose writings in UTC and
// whose nanoseconds are the same. It reports whether they read it.
func agrees(t *testing.T, s string) bool {
	t.Helper()
	want, err := time.Parse(time.RFC3339, s)
	got := instant(&s)
	if (err == nil) != (got != nil) {
		t.Fatalf("%+q: read %v, and package time reads it %v (%v)", s, got != nil, err == nil, err)
	}
	if err != nil {
		return false
	}
	same(t, s, *got, want)
	return true
}

// same fails the test unless got, which what describes, is the moment want.
func same(t *testing.T, what string, got Instant, want time.Time) {
	t.Helper()
	want = want.UTC()
	for _, w := range [][2]string{
		{got.stamp(), want.Format("2006-01-02T15:04:05Z")},
		{got.date(), want.Format("2006-01-02")},
		{got.minute(), want.Format("2006-01-02 at 15:04 UTC")},
		{got.second(), want.Format("2006-01-02 at 15:04:05 UTC")},
	} {
		if w[0] != w[1] {
			t.Fatalf("%+q: written %q, and package time writes it %q", what, w[0], w[1])
		}
	}
	if got.nanos != want.Nanosecond() {
		t.Fatalf("%+q: %d nanoseconds, and package time reads %d", what, got.nanos, want.Nanosecond())
	}
}

// What package time reads of a date and time with its offset, and what it
// refuses, in each way one can be written wrong.
func TestAnInstantIsReadAsPackageTimeReadsOne(t *testing.T) {
	read := []string{
		"2026-10-02T18:00:00Z", "2026-10-02T18:00:00+00:00", "2026-10-02T18:00:00-00:00",
		// an offset that moves the day, the month or the year
		"2026-10-02T23:30:00-05:00", "2026-03-01T00:30:00+01:00", "2024-03-01T00:30:00+01:00", "2026-12-31T23:59:59-00:01", "2027-01-01T00:00:00+00:01",
		// package time reads offsets to 24 hours and 60 minutes
		"2026-10-02T18:00:00+24:60", "2026-10-02T18:00:00-24:60", "2026-10-02T18:00:00+23:59",
		// a fraction after a point or a comma, of any length, cut at nine digits
		"2026-10-02T18:00:00.5Z", "2026-10-02T18:00:00,25Z", "2026-10-02T18:00:00.123456789Z", "2026-10-02T18:00:00.1234567899999999999999999Z", "2026-10-02T18:00:00.000000001-07:00",
		// an hour of one digit
		"2026-10-02T5:04:05Z", "2026-10-02T5:04:05.5+01:00",
		// leap days, and the first and last years, past which an offset can go
		"2024-02-29T00:00:00Z", "2000-02-29T00:00:00Z", "0000-02-29T12:00:00Z", "0000-01-01T00:00:00Z", "0000-01-01T00:00:00+24:60", "9999-12-31T23:59:59Z", "9999-12-31T23:59:59-24:60",
	}
	refused := []string{
		"", "Z", "2026-10-02", "2026-10-02T18:00:00", "2026-10-02T18:00Z", "2026-10-02 18:00:00Z", "2026-10-02t18:00:00Z", "2026-10-02T18:00:00z",
		" 2026-10-02T18:00:00Z", "2026-10-02T18:00:00Z ", "2026-10-02T18:00:00 Z", "2026-10-02T18:00:00Z\n", "2026-10-02T18:00:00ZZ",
		// no day of the month or time of the day, a leap second among them
		"2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2026-02-30T00:00:00Z", "2026-04-31T00:00:00Z", "2026-06-31T00:00:00Z", "2026-09-31T00:00:00Z", "2026-11-31T00:00:00Z",
		"2026-12-32T00:00:00Z", "2026-10-00T00:00:00Z", "2026-00-10T00:00:00Z", "2026-13-10T00:00:00Z", "2026-10-02T24:00:00Z", "2026-10-02T18:60:00Z", "2016-12-31T23:59:60Z",
		// a fraction of no digits
		"2026-10-02T18:00:00.Z", "2026-10-02T18:00:00,Z", "2026-10-02T18:00:00.", "2026-10-02T18:00:00.+01:00", "2026-10-02T18:00:00.02:00",
		// an offset that is not one
		"2026-10-02T18:00:00+25:00", "2026-10-02T18:00:00+01:61", "2026-10-02T18:00:00+0100", "2026-10-02T18:00:00+01", "2026-10-02T18:00:00 01:00", "2026-10-02T18:00:00+01-00",
		"2026-10-02T18:00:00+a1:00", "2026-10-02T18:00:00+01:0a", "2026-10-02T18:00:00+01:000", "2026-10-02T18:00:00UTC",
		// a number short of its digits, signed, or of other digits
		"226-10-02T18:00:00Z", "12026-10-02T18:00:00Z", "+026-10-02T18:00:00Z", "-026-10-02T18:00:00Z", "2026-1-02T18:00:00Z", "2026-10-2T18:00:00Z", "2026-10-02T:00:00Z", "2026-10-02T::00:00Z",
		"2026-10-02T18:0:00Z", "2026-10-02T18:00:0Z", "20a6-10-02T18:00:00Z", "2026-10-02T1a:00:00Z", "2026-10-02T018:00:00Z", "2026-10-02T5:0:00:00Z", "2026-10-02T18:00:00.\u0661Z",
		// each mark in its place
		"2026/10-02T18:00:00Z", "2026-10/02T18:00:00Z", "2026-10-02_18:00:00Z", "2026-10-02T18.00:00Z", "2026-10-02T18:00.00Z",
	}
	for _, s := range read {
		if !agrees(t, s) {
			t.Errorf("package time does not read %+q", s)
		}
	}
	for _, s := range refused {
		if agrees(t, s) {
			t.Errorf("package time reads %+q", s)
		}
	}
	if instant(nil) != nil {
		t.Error("an instant is read where the bundle writes none")
	}
}

// Every month of every year is as long as package time has it, and the days
// on both sides of its end are written as package time writes them.
func TestEveryMonthEndsWherePackageTimeEndsIt(t *testing.T) {
	for year := 0; year <= 9999; year++ {
		for month := 0; month <= 13; month++ {
			for _, day := range []int{0, 1, 28, 29, 30, 31, 32} {
				agrees(t, fmt.Sprintf("%04d-%02d-%02dT23:59:59Z", year, month, day))
			}
		}
	}
}

// writtenDate is a date and time with its offset, most of them one there
// is, with its parts at or just past their ends more often than not.
func writtenDate(r *rand.Rand) string {
	number := func(first, last int) int {
		switch r.Intn(24) {
		case 0:
			return first
		case 1:
			return last
		case 2:
			return last + 1
		}
		return first + r.Intn(last-first+1)
	}
	year := r.Intn(10000)
	if r.Intn(2) == 0 {
		year = []int{0, 1, 4, 1600, 1900, 1999, 2000, 2023, 2024, 2026, 2100, 9996, 9999}[r.Intn(13)]
	}
	s := fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02d", year, number(1, 12), number(1, 31), number(0, 23), number(0, 59), number(0, 59))
	if r.Intn(3) == 0 {
		s += string(".,"[r.Intn(2)])
		for range r.Intn(13) {
			s += string(rune('0' + r.Intn(10)))
		}
	}
	if r.Intn(2) == 0 {
		return s + "Z"
	}
	return s + fmt.Sprintf("%c%02d:%02d", "+-"[r.Intn(2)], number(0, 24), number(0, 60))
}

// mangled is s with a byte or two taken out, put in or written over.
func mangled(r *rand.Rand, s string) string {
	const bytes = "0123456789--::++..,,TtZz /\x00\xff"
	for range 1 + r.Intn(2) {
		at, b := r.Intn(len(s)), string(bytes[r.Intn(len(bytes))])
		switch r.Intn(3) {
		case 0:
			s = s[:at] + s[at+1:]
		case 1:
			s = s[:at] + b + s[at:]
		default:
			s = s[:at] + b + s[at+1:]
		}
	}
	return s
}

func TestRandomDatesAreReadAsPackageTimeReadsThem(t *testing.T) {
	const dates = 200_000
	r := rand.New(rand.NewSource(1))
	// how many were read and refused, as written and mangled
	var read, refused [2]int
	for range dates {
		s := writtenDate(r)
		for i, s := range []string{s, mangled(r, s)} {
			if agrees(t, s) {
				read[i]++
			} else {
				refused[i]++
			}
		}
	}
	for i := range read {
		if read[i] < dates/20 || refused[i] < dates/20 {
			t.Errorf("of %d dates, %d were read and %d refused: too few of one to compare", dates, read[i], refused[i])
		}
	}
}

// The order of two moments, the whole days from one to the other and a
// moment some hours away are what package time makes them, the days it stops
// counting at among them.
func TestInstantsAreCountedAsPackageTimeCountsThem(t *testing.T) {
	const day = 24 * time.Hour
	r := rand.New(rand.NewSource(2))
	counted := func(a, b string) {
		t.Helper()
		at, errA := time.Parse(time.RFC3339, a)
		bt, errB := time.Parse(time.RFC3339, b)
		if errA != nil || errB != nil {
			t.Fatalf("%q or %q is not a date", a, b)
		}
		i, j := *instant(&a), *instant(&b)
		if got, want := i.compare(j), at.Compare(bt); got != want {
			t.Fatalf("%s against %s: %d, and package time says %d", a, b, got, want)
		}
		if i.before(j) != at.Before(bt) || i.after(j) != at.After(bt) {
			t.Fatalf("%s against %s: before %v and after %v, and package time says %v and %v", a, b, i.before(j), i.after(j), at.Before(bt), at.After(bt))
		}
		if got, want := i.daysSince(j), int(max(at.Sub(bt), 0)/day); got != want {
			t.Fatalf("%s since %s: %d days, and package time counts %d", a, b, got, want)
		}
		hours := r.Intn(20_000) - 10_000
		same(t, fmt.Sprintf("%s and %d hours", a, hours), i.add(hours), at.Add(time.Duration(hours)*time.Hour))
	}
	counted("9999-12-31T23:59:59Z", "0000-01-01T00:00:00Z")
	counted("0000-01-01T00:00:00Z", "9999-12-31T23:59:59Z")
	counted("2292-04-10T00:00:00Z", "2000-01-01T00:00:00Z")
	counted("2292-04-11T00:00:00Z", "2000-01-01T00:00:00Z")
	counted("2292-04-12T00:00:00Z", "2000-01-01T00:00:00Z")
	for n := 0; n < 100_000; {
		a := writtenDate(r)
		at, err := time.Parse(time.RFC3339, a)
		if err != nil {
			continue
		}
		// a moment within days of it, a whole number of them away or a
		// nanosecond or a second to either side of that
		by := time.Duration(r.Intn(400)-200)*day + []time.Duration{0, 1, -1, time.Second, -time.Second, time.Duration(r.Int63n(int64(day)))}[r.Intn(6)]
		if b := at.UTC().Add(by); b.Year() >= 0 && b.Year() <= 9999 {
			counted(a, b.Format(time.RFC3339Nano))
			n++
		}
		if b := writtenDate(r); instant(&b) != nil {
			counted(a, b)
		}
	}
}

// The time the collector writes where IAM gave no date is package time's zero
// time, and each day AWS says it began to track a Region is one there is.
func TestADayBeginsWherePackageTimeBeginsIt(t *testing.T) {
	same(t, "no date", noDate, time.Time{})
	for _, r := range awsRegions {
		if r.since == "" {
			continue
		}
		began, err := time.Parse(time.DateOnly, r.since)
		if err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		same(t, r.name, dayBegan(r.since), began)
	}
}
