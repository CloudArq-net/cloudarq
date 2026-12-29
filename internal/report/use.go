package report

import (
	"cmp"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/errorf"
)

// Use is what a bundle says of when one of its roles was last used:
// iam:GetRole's RoleLastUsed, which the collector asks of each role it
// lists and keeps beside it. AWS records the last time anyone used the role
// and the Region it was used in, for the trailing 400 days only, a period
// AWS says can be shorter in a Region that began recording within the last
// year; an empty RoleLastUsed is no use recorded in that period, never a
// role never used. Who used it, and through which way in, is not read: that
// needs the account's CloudTrail events, which nothing reads.
//
// A role whose bundle carries no RoleLastUsed has no Use: its use was not
// read, and the findings write nothing for it.
type Use struct {
	// Status is what AWS answered. Values: used (it recorded a date),
	// none-recorded (it recorded none in the period it tracks).
	Status string
	// LastUsed is the date AWS recorded, in UTC, for used.
	LastUsed *Instant
	// Region is where AWS recorded the last use, when it names one.
	Region *string
	// DaysBefore is how many whole days before the read it was last used,
	// for used, where the bundle says when it was collected.
	DaysBefore *int
	// Unused90Days is whether the role went unused for the 90 days that end
	// four hours before the read (unusedSince): yes only where a date AWS
	// recorded is before them, or where AWS recorded none and the role was
	// made before them, AWS recorded it used with no service since (its
	// Services; where they were not read, the sentence says so), the
	// bundle lists the Regions its account has enabled, each one AWS
	// tracked for all of the 90 days (Regions), a last-accessed job of the
	// bundle shows AWS's own time (readFacts.counted), and no two facts of
	// the bundle contradict each other (contradiction); no where it was used
	// since, or made since; not-known where two do, where the bundle does
	// not say when it was collected or when the role was made, where no job
	// ended, or where a Region stands in the way. A yes leaves open what
	// LeftOpen says.
	// Values: yes, no, not-known.
	Unused90Days string
	// LeftOpen is what a yes leaves open, in the words of the sentence here,
	// and "" for any other answer: when the bundle says it was read, by
	// which a reader can see a clock that was wrong; that AWS records a role's
	// attempts to use a service and not its being assumed (attemptsOnly); the
	// Regions disabled now and not tracked by AWS for all of the 90 days
	// (Regions.leftOut), since a use there, had one been enabled then, may have
	// left no record; and that the role's services were not read
	// (servicesNotRead). The removal
	// of the role's trust says it in the same words, since a reader may act
	// on that alone. It is no member of its own in the findings.
	LeftOpen string
	// Gone is whether IAM no longer held the role when its last-accessed job
	// was asked for, as the bundle says on the role (roleGone): its trust
	// cannot then be removed.
	Gone bool
	// Sentence says it in words. The findings end it with the offer to
	// remove the role's trust, where they make one (encoder.use).
	Sentence string
}

// The statuses of a role's use, and the days a role must go unused before
// the findings say it was.
const (
	useUsed         = "used"
	useNoneRecorded = "none-recorded"
	UnusedDays      = 90
)

// recordingLag is how many hours AWS says a use usually takes to be recorded,
// which is no bound: "Recent activity usually appears within four hours"
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_GenerateServiceLastAccessedDetails.html,
// read on 2026-12-22). The 90 days a role is said unused for end that long
// before the read, since a use within it may not be recorded yet.
const recordingLag = 4

// unusedSince is when the 90 days a role is said unused for begin, for a
// read made at collected: they end recordingLag before it.
func unusedSince(collected Instant) Instant {
	return collected.add(-recordingLag - UnusedDays*24)
}

// recordedUse is RoleLastUsed as a bundle carries it: GetRole's answer's
// members, as GetRole names them.
type recordedUse struct {
	LastUsedDate *string `json:"LastUsedDate"`
	Region       *string `json:"Region"`
}

// regionMost is the longest Region name read: AWS's are far shorter.
const regionMost = 32

// aRegion reports whether s is a Region's name as AWS writes one: lower-case
// letters, digits and hyphens, beginning with a letter and ending with a
// digit, as eu-west-1 and us-gov-east-1 do.
func aRegion(s string) bool {
	if s == "" || len(s) > regionMost || !('a' <= s[0] && s[0] <= 'z') || !('0' <= s[len(s)-1] && s[len(s)-1] <= '9') {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// useOf reads a role's RoleLastUsed, refusing one GetRole never answers: a
// date that is not one with its offset, a Region that is not a Region's
// name, or a Region with no date. nil for a role the bundle carries none
// of. The status and the date are read here; what they say against the
// read's time is said once the bundle's time is read (said).
func useOf(arn string, r *recordedUse) (*Use, error) {
	if r == nil {
		return nil, nil
	}
	if r.Region != nil && !aRegion(*r.Region) {
		return nil, errorf.Errorf("the RoleLastUsed of %+q names a Region %+q that is not a Region's name, so GetRole did not answer it", arn, *r.Region)
	}
	if r.LastUsedDate == nil {
		if r.Region != nil {
			return nil, errorf.Errorf("the RoleLastUsed of %+q names a Region and no date, which GetRole never answers", arn)
		}
		return &Use{Status: useNoneRecorded}, nil
	}
	at := instant(r.LastUsedDate)
	if at == nil {
		return nil, errorf.Errorf("the RoleLastUsed of %+q has the date %+q, which is not a date and time with its offset as GetRole answers one", arn, *r.LastUsedDate)
	}
	return &Use{Status: useUsed, LastUsed: at, Region: r.Region}, nil
}

// said fills in what the use f holds says of the 90 days: not known where
// two facts of the bundle contradict each other (contradiction), or where it
// does not say when it was collected or when the role was made; no where AWS
// recorded the role used within them, or used with a service
// (usedWithAService), or where it was made within them, whatever else was
// recorded; not known where the account may have used it in a Region AWS did
// not track, or its Regions were not read whole (Regions.untracked), since
// there no record is not no use; and yes only then.
func (u *Use) said(f *roleFacts) {
	const notKnown = ", so whether it went unused for 90 days is not known."
	read := f.read
	collected := read.collected
	u.Unused90Days = inputNotKnown
	u.Sentence = "AWS recorded no use of this role in the period it tracks, up to 400 days before this read"
	if u.Status == useUsed {
		where := ""
		if u.Region != nil {
			where = ", in " + *u.Region
		}
		if collected == nil {
			u.Sentence = "AWS last recorded this role used on " + u.LastUsed.minute() + where
		} else {
			days := collected.daysSince(*u.LastUsed)
			u.DaysBefore = &days
			u.Sentence = "AWS last recorded this role used " + u.LastUsed.beforeRead(*collected) + where
		}
	}
	switch {
	case collected == nil && read.shaken != "":
		u.Sentence += ". " + read.shaken + ", so when this read was made is not known, and whether the role went unused for 90 days is not known."
		return
	case collected == nil && u.Status == useUsed:
		u.Sentence += "; when this read was made is not known, so the days since are not counted."
		return
	case collected == nil:
		u.Sentence += "; when this read was made is not known" + notKnown
		return
	}
	if why := f.ofTheRole(); why != "" {
		u.Sentence += ". " + why + notKnown
		return
	}
	start := unusedSince(*collected)
	recent := usedWithAService(*collected, f.services.latest())
	switch {
	case u.Status == useUsed && u.LastUsed.after(start):
		u.Unused90Days = inputNo
		u.Sentence += "."
		return
	case recent != "":
		u.Unused90Days = inputNo
		u.Sentence += "." + recent
		return
	}
	if why := f.ofItsRecord(); why != "" {
		u.Sentence += ". " + why + notKnown
		return
	}
	switch {
	case f.created == nil && u.Status == useUsed:
		u.Sentence += ". When it was made is not known" + notKnown
		return
	case f.created == nil:
		u.Sentence += "; when it was made is not known" + notKnown
		return
	case f.created.after(start):
		u.Unused90Days = inputNo
		u.Sentence = "AWS recorded no use of this role since it was made, " + f.created.beforeRead(*collected) + "."
		return
	}
	u.Sentence += "."
	if why := read.regions.untracked(&start); why != "" {
		u.Sentence += " " + why + notKnown
		return
	}
	if read.firstEnded == nil {
		// a clock ahead of AWS's makes a use within the 90 days look older;
		// read.counted, which follows, says why
		u.Sentence += " Whether it went unused for 90 days is not known."
		return
	}
	u.Unused90Days = inputYes
	u.Sentence += unusedWords
	u.leaveOpen(" This bundle says it was read on " + read.written.second() + "." + read.counted + attemptsOnly + leftOutWords(read.regions.leftOut(start)))
}

// leaveOpen adds to the sentence of a role said unused what that leaves open,
// and keeps it for the removal of its trust (LeftOpen).
func (u *Use) leaveOpen(words string) {
	u.Sentence += words
	u.LeftOpen += words
}

// readFacts are what a bundle says of its read as a whole, which every role's
// use is said against.
type readFacts struct {
	// collected is the time days are counted from: written, the time the
	// bundle says it was read, or firstEnded where that is earlier. A read
	// asks for its jobs after it begins, so a job AWS ended before then shows
	// a clock ahead of AWS's, from which a use within the 90 days can look
	// older. One AWS ended later may show a clock behind AWS's, or only that the
	// read went on; the days are still counted from written, so a use up to a
	// day before the 90 days can be said to be within them, and no sentence says
	// that they are counted from AWS's time. nil where the bundle does not say,
	// or where a fact of one of its roles contradicts what it says, and shaken is
	// then that contradiction in words.
	collected *Instant
	written   *Instant
	shaken    string
	// counted says from what the days of every sentence are counted, where it
	// is not the time the bundle says it was read with a job's end to bear it
	// out: from the end of a job, or from the bundle's time alone, where no
	// job ended to show AWS's. A bundle does not say whether its time is AWS's
	// or a machine's. A clock ahead of AWS's makes a use look older, so no
	// role is then said unused; behind it, a use before the 90 days can look
	// to be within them, so an answer of no can be wrong, and says this too.
	counted string
	regions *Regions
	// firstEnded is the earliest time AWS ended the job of one of its roles,
	// which the time of the read is held against, nil where the bundle holds
	// none.
	firstEnded *Instant
	// ids and names are how many roles the bundle lists under each unique ID,
	// and under each name, its ASCII letters in lower case.
	ids, names map[string]int
	// uses and services are how many roles AWS refused the calls of each for,
	// against how many the bundle lacks it of.
	uses, services shortfall
}

// shortfall is the least number of roles the collector says it did not read a
// thing of, and how many roles of the bundle lack it.
type shortfall struct{ said, lacking int }

// roleFacts are what a bundle says of one role that bears on its use: its
// name; its unique ID, "" where the bundle does not say; when it was made, nil
// where the bundle does not say; its use and its services, each nil where the
// bundle carries none, and why the collector says that it did not read each,
// "" where it does not say so (notRead); and the facts of the read.
type roleFacts struct {
	name, id                    string
	created                     *Instant
	use                         *Use
	services                    *Services
	useNotRead, servicesNotRead string
	read                        *readFacts
}

// contradiction ends the words of a pair of facts that cannot both be true,
// and this is the one rule for them: where a bundle holds both facts of a
// pair, one of them is wrong and nothing says which, so whether a role went
// unused for 90 days is not known, and never yes. The pairs stand in four
// functions, each asked before any yes, and the first pair in the order it
// stands there is the reason said: ofTheRead, ofTheRole and ofItsRecord of a
// role's facts, and ofTheRegions of the account's. Each answers what is wrong
// in the client's words, or "" where nothing is.
//
// Pairs that look like one and are harmless, each with why:
//   - A service used within the 90 days, beside a last use before them or
//     none recorded. A use on record within the 90 days is a use, whichever
//     record is behind, so the answer is no (usedWithAService). So it is
//     beside any pair of ofItsRecord or ofTheRegions.
//   - A service used after the last use by no more than recordingLag: either
//     record is often that late.
//   - A last use later than every service's date, or beside none: the job
//     lists only the services the role's own policies allow when it is run,
//     and a role may use another through a resource's own policy.
//   - A service used 400 days or more before the read, beside no use
//     recorded: AWS keeps a role's last use for 400 days and a service's for
//     at least 400.
//   - A use, a role made or a job ended up to a day after the read
//     (readSpan). The collector writes the time it began, and goes on reading.
//     Such a use, or role, is within the 90 days, and answers no. So is a use
//     recorded after the role's job ended, since that job ended no more than a
//     day before the read.
//   - A job ended up to a day before the read, which a clock a little ahead
//     makes. The days are then counted from that end, AWS's own time
//     (readFacts.collected).
//   - A last use longer before the read than the 400 days AWS reports one for,
//     beside a job that ended: the job shows that the clock was right to within
//     a day, so the use is before the 90 days whatever AWS keeps. With no job
//     the clock may be what is wrong (ofTheRead).
//   - A use with no Region, which AWS documents as "Required: No"
//     (https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleLastUsed.html,
//     read on 2026-12-22): one fact and not two.
//   - A use in a Region disabled now that AWS tracks: it was enabled then.
//   - A Region listed that AWS does not document yet: AWS adds Regions.
//     Enabled, it is one AWS does not track (Regions.untracked); disabled, it
//     is named as left open (Regions.leftOut).
//   - A use recorded of a role IAM no longer held when its job was asked for:
//     GetRole, asked after the job, still answered the role. Its use stands, and
//     its trust is not offered for removal (Use.Gone).
const contradiction = ", which cannot both be true"

// ofTheRead is the time the bundle says it was read against a time AWS gave
// for the role. One of any role leaves the time of the read not known for
// every role, so nothing is counted from it. The first can be from the clock
// of the collector's machine, and the second is always AWS's.
func (f *roleFacts) ofTheRead() string {
	collected := *f.read.collected
	if ended := f.services.endedAt(); ended != nil {
		if why := f.apart(*ended, "ended the last-accessed job of role "+f.name); why != "" {
			return why
		}
	}
	if f.created != nil && f.created.after(collected) {
		if why := f.apart(*f.created, "made role "+f.name); why != "" {
			return why
		}
	}
	used := f.lastUsed()
	if used != nil && used.after(collected) {
		if why := f.apart(*used, "last recorded role "+f.name+" used"); why != "" {
			return why
		}
	}
	if latest := f.services.latest(); latest != nil && latest.LastUsed.after(collected) {
		if why := f.apart(latest.LastUsed, "recorded role "+f.name+" used with "+latest.named()); why != "" {
			return why
		}
	}
	// "Activity is only reported for the trailing 400 days"
	// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleLastUsed.html,
	// read on 2026-12-22), so an older use says that the read was made
	// earlier than the bundle says. The time a job ended says when the read
	// was made better than that, so it is asked only where the bundle holds
	// none.
	if f.read.firstEnded == nil && used != nil && used.before(collected.add(-roleTracked-readSpan)) {
		return f.saidRead() + "last recorded role " + f.name + " used on " + used.second() + ", longer before than the 400 days AWS reports a role's last use for" + contradiction
	}
	return ""
}

// ofTheRole is the roles listed against each other, and when the role was
// made and what the collector says it did not read against what the bundle
// carries of the role: what it carries may be another role's, one deleted
// and made again under the name among them, so nothing of it is said, a use
// within the 90 days included.
func (f *roleFacts) ofTheRole() string {
	switch {
	// "When IAM creates a user, user group, role, policy, instance profile,
	// or server certificate, it assigns a unique ID to each resource"
	// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html,
	// read on 2026-12-22)
	case f.id == "" || f.read.ids[f.id] > 1:
		return "This bundle lists this role under no unique ID, or under another role's, and IAM gives each role its own" + contradiction
	// "IAM user, group, role, and policy names must be unique within the
	// account. Names are not distinguished by case"
	// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateRole.html,
	// read on 2026-12-22). A role deleted and made again on another path
	// while the roles were listed is one way to two of a name.
	case f.read.names[foldASCII(f.name)] > 1:
		return "This bundle lists another role under this role's name, and IAM gives no two roles of an account one name, whatever its case" + contradiction
	}
	if created := f.created; created != nil {
		ended, did, at := f.services.endedAt(), "", Instant{}
		services := f.services.used()
		switch {
		case f.use.LastUsed != nil && f.use.LastUsed.before(*created):
			did, at = "recorded this role used", *f.use.LastUsed
		case len(services) > 0 && services[len(services)-1].LastUsed.before(*created):
			earliest := &services[len(services)-1]
			did, at = "recorded this role used with "+earliest.named(), earliest.LastUsed
		case ended != nil && ended.before(*created):
			did, at = "ended this role's last-accessed job", *ended
		}
		if did != "" {
			return "AWS " + did + " on " + at.second() + ", before it was made, on " + created.second() + contradiction
		}
	}
	switch {
	case f.useNotRead != "":
		return "The collector says that it did not read this role's last use, and this bundle carries one" + contradiction
	case f.services != nil && f.servicesNotRead != "":
		return "The collector says that it did not read which services this role was used with, and this bundle carries them" + contradiction
	}
	// which of the roles it did not read is not said, so it may be any that
	// carries an answer
	why := f.read.uses.fewer("the last use of", "", "that")
	if why == "" && f.services != nil {
		why = f.read.services.fewer("which services", " were used with", "those")
	}
	return why
}

// ofItsRecord is what AWS recorded of the role, and how it answered the
// role's job, each against itself, or against the Regions AWS records in. It
// is asked where no use is on record within the 90 days.
func (f *roleFacts) ofItsRecord() string {
	// AWS's answer against itself: a job it calls completed, with an Error,
	// which is "details about the reason the operation failed", or without
	// what a completed one has
	// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetails.html,
	// read on 2026-12-22). The collector keeps none of its services, and says
	// on the role how it ended.
	if strings.HasPrefix(f.servicesNotRead, jobCompleted) {
		why := f.servicesNotRead
		if said, ok := strings.CutSuffix(why, recordedLater); ok {
			why = strings.TrimSuffix(said, ",")
		}
		return "This role's" + why[len("its"):] + contradiction
	}
	used, latest := f.use.LastUsed, f.services.latest()
	if latest != nil {
		with := ", and recorded it used with " + latest.named() + " on " + latest.LastUsed.second()
		switch {
		case used != nil && latest.LastUsed.after(used.add(recordingLag)):
			return "AWS last recorded this role used on " + used.second() + with + ", later by more than the four hours AWS says a use usually takes to be recorded" + contradiction
		case used == nil && latest.LastUsed.after(f.read.collected.add(-roleTracked)):
			return "AWS recorded no use of this role in the 400 days before this read" + with + ", within them" + contradiction
		}
	}
	why := f.read.regions.unrecordable(f.use.Region, used, "")
	for i := 0; why == "" && i < len(f.services.used()); i++ {
		s := &f.services.Used[i]
		why = f.read.regions.unrecordable(s.Region, &s.LastUsed, " with "+s.named())
	}
	return why
}

// lastUsed is when AWS last recorded the role used, nil where it recorded no
// use or the last use was not read.
func (f *roleFacts) lastUsed() *Instant {
	if f.use == nil {
		return nil
	}
	return f.use.LastUsed
}

// readSpan is how many hours a time AWS gives may be from the time a bundle
// says it was read and still be of that read: the collector stamps the time it
// begins, which can be by its machine's clock, and reads for minutes after.
const readSpan = 24

// roleTracked is how many hours before it is asked AWS reports a role's last
// use for: "Activity is only reported for the trailing 400 days"
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleLastUsed.html,
// read on 2026-12-22).
const roleTracked = 400 * 24

// fewer says that the bundle lacks what and used of fewer roles than the
// collector says it did not read it of, and is "" where it does not. lacked is
// the word for what, after its first use.
func (s shortfall) fewer(what, used, lacked string) string {
	if s.lacking >= s.said {
		return ""
	}
	return "The collector says that it did not read " + what + " at least " + strconv.Itoa(s.said) + " of the roles" + used +
		", and this bundle lacks " + lacked + " of " + strconv.Itoa(s.lacking) + contradiction
}

// saidRead begins the words of a contradiction of the time of the read.
func (f *roleFacts) saidRead() string {
	return "This bundle says it was read on " + f.read.collected.second() + ", and AWS "
}

// apart says that AWS did what did says at a time more than readSpan from the
// one the bundle says it was read at, and is "" where it is no more.
func (f *roleFacts) apart(at Instant, did string) string {
	side := "before"
	switch {
	case at.after(f.read.collected.add(readSpan)):
		side = "after"
	case !at.before(f.read.collected.add(-readSpan)):
		return ""
	}
	return f.saidRead() + did + " on " + at.second() + ", more than a day " + side + contradiction
}

// sayUse fills in what the bundle says of the use and the services of each
// role of roles, which stand in the order listed, against the read as a
// whole: its time, collected, nil where the bundle does not say; the Regions
// it lists; and the calls AWS refused. What one role says of the time of the
// read, or of the account's Regions, is asked of every role before anything is
// said of one.
func sayUse(roles []roleFacts, collected *Instant, regions *Regions, refused []BundleRefusal) {
	read := &readFacts{collected: collected, written: collected, regions: regions, ids: map[string]int{}, names: map[string]int{}}
	for i := range roles {
		f := &roles[i]
		f.read = read
		read.ids[f.id]++
		read.names[foldASCII(f.name)]++
		if f.use == nil {
			read.uses.lacking++
		}
		if f.services == nil {
			read.services.lacking++
		} else if read.firstEnded == nil || f.services.ended.before(*read.firstEnded) {
			read.firstEnded = f.services.ended
		}
	}
	// each line of a call AWS refused is of one role, which it left not read
	for _, r := range refused {
		switch r.Call {
		case getRoleCall:
			read.uses.said++
		case startJobCall, readJobCall:
			read.services.said++
		}
	}
	regions.holdTo(roles)
	for i := 0; collected != nil && read.shaken == "" && i < len(roles); i++ {
		read.shaken = roles[i].ofTheRead()
	}
	switch {
	case read.shaken != "":
		read.collected = nil
	case collected != nil && read.firstEnded != nil && read.firstEnded.before(*collected):
		read.collected = read.firstEnded
		read.counted = " AWS ended a last-accessed job of this read on " + read.firstEnded.second() + ", before the time this bundle says it was read, so days are counted from then."
	case collected != nil && read.firstEnded == nil:
		read.counted = " No last-accessed job in this bundle shows AWS's own time, so days are counted from the time this bundle says it was read, which may be wrong."
	}
	for i := range roles {
		f := &roles[i]
		if f.services != nil {
			f.services.said(read.collected, read.regions)
			if strings.Contains(f.services.Sentence, "this read") {
				f.services.Sentence += read.counted
			}
		}
		if f.use == nil {
			continue
		}
		f.use.said(f)
		if f.use.Unused90Days != inputYes {
			f.use.Sentence += read.counted
		}
		f.use.Gone = f.servicesNotRead == roleGone
		if f.services == nil {
			f.use.servicesNotRead(cmp.Or(f.servicesNotRead, noReason))
		}
	}
}

// usedWithAService is the words that keep a role from being said unused
// where AWS recorded it used with a service, at latest, since the 90 days
// before a read made at collected began (unusedSince); "" where it
// recorded none then.
func usedWithAService(collected Instant, latest *ServiceUse) string {
	if latest == nil || !latest.LastUsed.after(unusedSince(collected)) {
		return ""
	}
	return " AWS recorded it used with a service " + latest.LastUsed.beforeRead(collected) + ", so it was used within the 90 days."
}

// unusedWords say that a role went unused for 90 days. What follows them
// says what they leave open (Use.LeftOpen).
const unusedWords = " It was not used in the 90 days that end four hours before this read, the time AWS says a use usually takes to be recorded," +
	" in any Region this account has enabled now, all of which AWS tracks."

// attemptsOnly is what no record of a role leaves open whatever was read: "The
// date of the role last activity includes the last attempt to access any
// service in AWS"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_manage_delete.html,
// read on 2026-12-22), and no page says that assuming the role is one.
const attemptsOnly = " AWS records a role's attempts to use a service: one that was assumed and made none may have left no record."

// trustRemovable ends the sentence of a role said unused whose trust the
// findings offer to remove.
const trustRemovable = " This role's trust can be removed if nothing needs it."

func daysPhrase(days int) string {
	switch days {
	case 0:
		return "less than a day"
	case 1:
		return "1 day"
	}
	return strconv.Itoa(days) + " days"
}

// used is what the findings of a role whose use is u say of whether their
// way in was used: no where the role went unused for 90 days, since no way
// into it was used then; not known where it was used, since through which
// way in is not read, and where AWS recorded no use of a role made since the
// 90 days began, made when is not known, read when is not known, or whose
// account may use a Region AWS does not track, since AWS reports activity
// hours late and records it only in the Regions it tracks, so no record is
// not no use, or where two facts of the bundle contradict each other; not
// read where its use was not.
func (u *Use) used() string {
	switch {
	case u == nil:
		return inputNotRead
	case u.Unused90Days == inputYes:
		return inputNo
	}
	return inputNotKnown
}

// markUsed writes whether the way in was used into every finding of an
// answer to one of a bundle's roles. Where the answer has no finding and the
// role's use was read, it is kept beside the owners declared, for a re-mark
// that meets one (Declarations.Used). An answer that read no statement
// declares nothing and can meet none.
func (a *Answer) markUsed(used string) {
	met := false
	for i := range a.Grants {
		for _, p := range a.Grants[i].Populations {
			if p.Finding != nil {
				p.Finding.Inputs.Used, met = used, true
			}
		}
	}
	if !met && used != inputNotRead && a.Declarations != nil {
		a.Declarations.Used = used
	}
}

// use writes a role's use, and nothing for a role whose use was not read.
// Its sentence says that the role's trust can be removed only where offered,
// what the findings say of removing it, is proven: not over a policy that
// already lets no one in, one AWS manages, one of a role IAM no longer held,
// or one whose replacement the engine cannot prove.
func (e *encoder) use(u *Use, offered *Removal) {
	if u == nil {
		return
	}
	e.key("use")
	saved := e.begin()
	e.str("status", u.Status)
	if u.LastUsed != nil {
		e.str("last_used", u.LastUsed.stamp())
	}
	if u.Region != nil {
		e.str("region", *u.Region)
	}
	if u.DaysBefore != nil {
		e.num("days_before_read", *u.DaysBefore)
	}
	e.str("unused_90_days", u.Unused90Days)
	said := u.Sentence
	if offered != nil && offered.Status == fixProven {
		said += trustRemovable
	}
	e.str("sentence", said)
	e.end(saved)
}
