package report

import (
	"cmp"
	"strconv"
)

// Instant is a moment a bundle writes, as a date and time with its offset.
// It is read, counted from and written here and not with Go's package time,
// which nothing else in the browser's engine needs and which costs that
// engine more than all of this file does (web/engine/build.sh holds its
// size). Everything here answers as package time does, which its test holds.
type Instant struct {
	// seconds count from the start of 1 March of the year 400 before year 0,
	// in UTC: far enough back that no date a bundle can write, and none
	// counted back from one, is before it.
	seconds int64
	// nanos are the nanoseconds past that second.
	nanos int
}

const daySeconds = 24 * 60 * 60

// dayNumber is how many days after 1 March of the year 400 before year 0 a
// date is. A year is counted from its March, so that a leap day is its last,
// and the months from there: 13 is the January after month 12.
func dayNumber(year, month, day int) int {
	year += 400
	if month < 3 {
		year, month = year-1, month+12
	}
	return 365*year + year/4 - year/100 + year/400 + (153*(month-3)+2)/5 + day - 1
}

// twoDigits is the number the two digits of s at at write, and 100, which no
// part of a date reaches, where they are not two digits.
func twoDigits(s string, at int) int {
	tens, ones := s[at]-'0', s[at+1]-'0'
	if tens > 9 || ones > 9 {
		return 100
	}
	return int(tens)*10 + int(ones)
}

// instant reads a time the bundle writes, nil where it writes none or one
// that is not a date and time with its offset. It reads what package time
// reads as RFC 3339, which is a little more than RFC 3339 allows: an hour of
// one digit, a comma before a fraction, an offset of up to 24 hours and 60
// minutes. A fraction is cut at nanoseconds. A leap second is not read, nor
// a lower-case t or z.
func instant(s *string) *Instant {
	if s == nil {
		return nil
	}
	w := *s
	if len(w) > 12 && w[12] == ':' {
		w = w[:11] + "0" + w[11:]
	}
	if len(w) < len("2006-01-02T15:04:05Z") || w[4] != '-' || w[7] != '-' || w[10] != 'T' || w[13] != ':' || w[16] != ':' {
		return nil
	}
	century, year, month, day := twoDigits(w, 0), twoDigits(w, 2), twoDigits(w, 5), twoDigits(w, 8)
	hour, minute, second := twoDigits(w, 11), twoDigits(w, 14), twoDigits(w, 17)
	if century > 99 || year > 99 || month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59 {
		return nil
	}
	year += century * 100
	days := dayNumber(year, month, day)
	if day < 1 || days >= dayNumber(year, month+1, 1) {
		return nil
	}
	w = w[19:]
	nano := 0
	if w[0] == '.' || w[0] == ',' {
		const tenths = 100_000_000
		place := tenths
		for w = w[1:]; w != "" && '0' <= w[0] && w[0] <= '9'; w = w[1:] {
			nano += int(w[0]-'0') * place
			place /= 10
		}
		if place == tenths {
			return nil
		}
	}
	if w != "Z" {
		if len(w) != len("+07:00") || w[0] != '+' && w[0] != '-' || w[3] != ':' {
			return nil
		}
		hours, minutes := twoDigits(w, 1), twoDigits(w, 4)
		if hours > 24 || minutes > 60 {
			return nil
		}
		if w[0] == '+' {
			hours, minutes = -hours, -minutes
		}
		hour, minute = hour+hours, minute+minutes
	}
	return &Instant{int64(days)*daySeconds + int64((hour*60+minute)*60+second), nano}
}

// noDate is package time's zero time, which the collector writes for a role
// IAM listed with no date of its making.
var noDate = dayBegan("0001-01-01")

// dayBegan is when the day date, written as 2006-01-02, began in UTC.
func dayBegan(date string) Instant {
	date += "T00:00:00Z"
	return *instant(&date)
}

// add is the moment hours after i, or before it where hours is negative.
func (i Instant) add(hours int) Instant {
	i.seconds += int64(hours) * 60 * 60
	return i
}

// compare is negative where i is before o, 0 where they are one moment, and
// positive where i is after it.
func (i Instant) compare(o Instant) int {
	return cmp.Or(cmp.Compare(i.seconds, o.seconds), cmp.Compare(i.nanos, o.nanos))
}

func (i Instant) before(o Instant) bool { return i.compare(o) < 0 }
func (i Instant) after(o Instant) bool  { return i.compare(o) > 0 }

// beforeRead says when i was against a read that began at collected: how many
// whole days before it, or that it was after.
func (i Instant) beforeRead(collected Instant) string {
	if i.after(collected) {
		return "after this read began"
	}
	return daysPhrase(collected.daysSince(i)) + " before this read"
}

// daysSince is how many whole days i is after o, 0 where it is not after it.
// It counts no further than package time's longest duration, 292 years.
func (i Instant) daysSince(o Instant) int {
	seconds := i.seconds - o.seconds
	if i.nanos < o.nanos {
		seconds--
	}
	return int(min(max(seconds, 0)/daySeconds, 106751))
}

// stamp writes i in UTC, to the second, as 2006-01-02T15:04:05Z.
func (i Instant) stamp() string {
	days, second := int(i.seconds/daySeconds), int(i.seconds%daySeconds)
	year := days/366 - 400
	for dayNumber(year+1, 3, 1) <= days {
		year++
	}
	month := 3
	for dayNumber(year, month+1, 1) <= days {
		month++
	}
	day := days - dayNumber(year, month, 1) + 1
	if month > 12 {
		year, month = year+1, month-12
	}
	// an offset can put the first hours of year 0 in the year before it
	sign := ""
	if year < 0 {
		sign, year = "-", -year
	}
	return sign + padded(year, 4) + "-" + padded(month, 2) + "-" + padded(day, 2) +
		"T" + padded(second/3600, 2) + ":" + padded(second/60%60, 2) + ":" + padded(second%60, 2) + "Z"
}

// padded is n in at least width digits.
func padded(n, width int) string {
	s := strconv.Itoa(n)
	for len(s) < width {
		s = "0" + s
	}
	return s
}

// date writes the day of i in UTC, as 2006-01-02.
func (i Instant) date() string {
	s := i.stamp()
	return s[:len(s)-len("T15:04:05Z")]
}

// minute writes i in UTC to the minute, as 2006-01-02 at 15:04 UTC.
func (i Instant) minute() string { return i.inWords("15:04") }

// second writes i in UTC to the second, as 2006-01-02 at 15:04:05 UTC.
func (i Instant) second() string { return i.inWords("15:04:05") }

// inWords writes i in UTC, the time of day in as many places as clock has.
func (i Instant) inWords(clock string) string {
	s := i.stamp()
	at := len(s) - len("15:04:05Z")
	return i.date() + " at " + s[at:at+len(clock)] + " UTC"
}
