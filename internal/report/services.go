package report

import (
	"cmp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/errorf"
	"github.com/CloudArq-net/cloudarq/internal/eval"
)

// Services is what a bundle says of which services one of its roles was
// used with: the answer of IAM's service last-accessed job,
// which the collector runs for each role it lists and keeps beside it. The
// job lists every service the role's own policies allow, each with when
// AWS last recorded the role used with it and in which Region, for the
// period AWS tracks (trackedPeriod); a service with no date is one AWS recorded no
// use of in that period, never one never used. A use AWS records is an
// attempt, allowed or denied, and a service a resource's own policy lets
// the role use is not listed.
//
// A role whose bundle carries no ServiceLastAccessedDetails has no
// Services: which services it was used with was not read, and the findings
// write nothing for it.
type Services struct {
	// Listed is how many services the job listed: those the role's own
	// policies allow.
	Listed int
	// Used are the services AWS recorded the role used with, the most
	// recent first.
	Used []ServiceUse
	// ended is when AWS says the job ended, nil where the bundle does not
	// say: AWS's own time for the read, which the bundle's is held against
	// (contradiction).
	ended *Instant
	// Sentence says it in words.
	Sentence string
}

// ServiceUse is one service AWS recorded a role used with.
type ServiceUse struct {
	Namespace string
	Name      string
	// LastUsed is the date AWS recorded, in UTC.
	LastUsed Instant
	// Region is where AWS recorded the last use, when it names one.
	Region *string
	// DaysBefore is how many whole days before the read it was last used,
	// where the bundle says when it was collected.
	DaysBefore *int
}

// recordedServices is ServiceLastAccessedDetails as a bundle carries it,
// its members named as GetServiceLastAccessedDetails names them.
type recordedServices struct {
	JobCompletionDate    *string            `json:"JobCompletionDate"`
	ServicesLastAccessed *[]recordedService `json:"ServicesLastAccessed"`
}

type recordedService struct {
	ServiceNamespace        *string `json:"ServiceNamespace"`
	ServiceName             *string `json:"ServiceName"`
	LastAuthenticated       *string `json:"LastAuthenticated"`
	LastAuthenticatedRegion *string `json:"LastAuthenticatedRegion"`
}

// The most services one role's job is read with, far more than AWS has,
// and the longest service name read.
const (
	maxServices     = 2000
	serviceNameMost = 256
)

// aNamespace reports whether s is a service's namespace as IAM writes one:
// lower-case letters, digits and hyphens, as s3 and execute-api are.
func aNamespace(s string) bool {
	if s == "" || len(s) > regionMost*2 {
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

// servicesUsedOf reads a role's ServiceLastAccessedDetails, refusing what the
// job never answers: no list, a service with no namespace or name or one
// that is not, a namespace twice, no date the job ended at, a date that is not
// one with its offset, a Region that is not a Region's name, or a Region with
// no date. nil for a role the bundle carries none of. What the dates say
// against the read's time is said once the bundle's time is read (said).
func servicesUsedOf(arn string, r *recordedServices) (*Services, error) {
	if r == nil {
		return nil, nil
	}
	refuse := func(what string) error {
		return errorf.Errorf("the ServiceLastAccessedDetails of %+q %s, which the last-accessed job never answers", arn, what)
	}
	switch {
	case r.ServicesLastAccessed == nil:
		return nil, refuse("names no ServicesLastAccessed")
	case len(*r.ServicesLastAccessed) > maxServices:
		return nil, refuse(errorf.Sprintf("lists more than %d services", maxServices))
	}
	s := &Services{Listed: len(*r.ServicesLastAccessed), Used: []ServiceUse{}, ended: instant(r.JobCompletionDate)}
	if r.JobCompletionDate == nil {
		// "This field is null if the job is still in progress"
		// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetails.html,
		// read on 2026-12-22)
		return nil, refuse("names no JobCompletionDate")
	}
	if s.ended == nil {
		return nil, refuse(errorf.Sprintf("has the JobCompletionDate %+q, not a date and time with its offset", *r.JobCompletionDate))
	}
	seen := map[string]bool{}
	for _, listed := range *r.ServicesLastAccessed {
		namespace, name := listed.ServiceNamespace, listed.ServiceName
		switch {
		case namespace == nil || !aNamespace(*namespace):
			return nil, refuse("lists a service whose namespace is missing or not one")
		case seen[*namespace]:
			return nil, refuse(errorf.Sprintf("lists the service %+q twice", *namespace))
		case name == nil || *name == "" || len(*name) > serviceNameMost || !utf8.ValidString(*name):
			return nil, refuse(errorf.Sprintf("lists the service %+q with its name missing or not one", *namespace))
		case listed.LastAuthenticatedRegion != nil && !aRegion(*listed.LastAuthenticatedRegion):
			return nil, refuse(errorf.Sprintf("lists the service %+q in a Region %+q that is not a Region's name", *namespace, *listed.LastAuthenticatedRegion))
		case listed.LastAuthenticated == nil && listed.LastAuthenticatedRegion != nil:
			return nil, refuse(errorf.Sprintf("lists the service %+q with a Region and no date", *namespace))
		}
		seen[*namespace] = true
		if listed.LastAuthenticated == nil {
			continue
		}
		at := instant(listed.LastAuthenticated)
		if at == nil {
			return nil, refuse(errorf.Sprintf("lists the service %+q with the date %+q, not a date and time with its offset", *namespace, *listed.LastAuthenticated))
		}
		s.Used = append(s.Used, ServiceUse{Namespace: *namespace, Name: *name, LastUsed: *at, Region: listed.LastAuthenticatedRegion})
	}
	eval.Sort(s.Used, func(a, b ServiceUse) int {
		return cmp.Or(b.LastUsed.compare(a.LastUsed), strings.Compare(a.Namespace, b.Namespace))
	})
	return s, nil
}

// used are the services AWS recorded the role used with, the most recent
// first, and none where the services were not read.
func (s *Services) used() []ServiceUse {
	if s == nil {
		return nil
	}
	return s.Used
}

// endedAt is when AWS says the job ended, nil where the bundle does not say
// or the services were not read.
func (s *Services) endedAt() *Instant {
	if s == nil {
		return nil
	}
	return s.ended
}

// latest is the service AWS last recorded the role used with, nil where it
// recorded none or the services were not read.
func (s *Services) latest() *ServiceUse {
	if len(s.used()) == 0 {
		return nil
	}
	return &s.Used[0]
}

// named is the service in words, by its name and its namespace.
func (u *ServiceUse) named() string { return u.Name + " (" + u.Namespace + ")" }

// said fills in the days before the read, collected, nil where it is not
// known (readFacts), and the sentence. Where the account may use a Region AWS
// does not track, or its Regions were not read (Regions.untracked), a
// service with no date is not said to be unused.
func (s *Services) said(collected *Instant, regions *Regions) {
	var each []string
	for i := range s.Used {
		u := &s.Used[i]
		when := "on " + u.LastUsed.date()
		if collected != nil {
			days := collected.daysSince(u.LastUsed)
			u.DaysBefore = &days
			when = u.LastUsed.beforeRead(*collected)
		}
		each = append(each, u.named()+", last "+when)
	}
	allowed := strconv.Itoa(s.Listed) + " service"
	if s.Listed != 1 {
		allowed += "s"
	}
	// the Regions over the 90 days before the read (unusedSince), or, with
	// no time read, whether AWS lists them at all
	var start *Instant
	if collected != nil {
		at := unusedSince(*collected)
		start = &at
	}
	why := regions.untracked(start)
	// AWS records a role's attempt to use a service whether it was allowed
	// or denied ("not just the successful attempts")
	const attempts = " AWS records an attempt whether it was allowed or denied."
	tracks := trackedPeriod(collected, regions)
	switch {
	// the job lists what the role's own policies allow, and AWS says
	// "Access allowed by other policy types is not included in your
	// report", a resource's own policy among them
	case s.Listed == 0:
		s.Sentence = "AWS's last-accessed job listed no service this role's own policies allow; it does not list a service that a resource's own policy lets the role use."
	case why != "":
		s.Sentence = why + ", so a service of the " + allowed + " its policies allow with no use recorded is not known to be unused."
		if len(each) > 0 {
			s.Sentence = "AWS recorded this role used with " + strings.Join(each, "; ") + "." + attempts + " " + s.Sentence
		}
	case len(each) == 0:
		s.Sentence = "AWS recorded this role used with none of the " + allowed + " its policies allow, " + tracks + "."
	default:
		s.Sentence = "AWS recorded this role used with " + strconv.Itoa(len(each)) + " of the " + allowed +
			" its policies allow, " + tracks + ": " + strings.Join(each, "; ") + "." + attempts
	}
}

// trackedPeriod says how far back AWS's record of the services goes, for a
// read made at collected of an account each of whose enabled Regions AWS
// lists (Regions.untracked). The IAM User Guide's "Where AWS tracks last
// accessed information", read on 2026-12-21, says: "The tracking period for
// services is at least 400 days, or less if your Region began tracking this
// feature within the last 400 days." So it says 400 days only where every
// enabled Region was tracked that long before the read (tracked); otherwise
// it names each that was not with the date AWS gives. With no collected
// there is no read to count from, so it names no length.
func trackedPeriod(collected *Instant, regions *Regions) string {
	const period, whole = "in the period it tracks", "at least 400 days before this read"
	if collected == nil {
		return period
	}
	start := collected.add(-400 * 24)
	late := notTracked(regions.Enabled, &start)
	if len(late) == 0 {
		return period + ", " + whole
	}
	var began []string
	for _, name := range late {
		began = append(began, "on "+trackedSince(name)+" in "+name)
	}
	if len(late) < len(regions.Enabled) {
		began = append(began, whole+" in the other Regions this account has enabled now")
	}
	return period + ", which began " + prose(began)
}

// servicesNotRead adds to the sentence of a role said unused, and to no
// other, that its services were not read, so that the answer rests on its
// RoleLastUsed alone, and why. The answer stays as it is.
func (u *Use) servicesNotRead(why string) {
	if u.Unused90Days == inputYes {
		u.leaveOpen(" Which services this role was used with was not read, so they do not confirm that it went unused: " + why + ".")
	}
}

// The calls the last use and the services are read with, as a bundle's
// refusals name them.
const (
	getRoleCall  = "iam:GetRole"
	startJobCall = "iam:GenerateServiceLastAccessedDetails"
	readJobCall  = "iam:GetServiceLastAccessedDetails"
)

// The words a reason says that the engine reads: that IAM no longer held the
// role (Use.Gone), and that its job ended with an answer that contradicts
// itself (ofItsRecord), both as the collector writes them.
const (
	roleGone     = "IAM no longer held this role when its last-accessed job was asked for"
	jobCompleted = "its last-accessed job completed "
	noReason     = "the bundle does not say why"
	// recordedLater ends such an answer where the job recorded a use later than
	// the last use the role carries. It is no part of the contradiction.
	recordedLater = " and recorded it used later than iam:GetRole answered"
)

// notRead is the reason a role of a bundle gives for its last use, or its
// services, not being read, "" where it gives none, and one that says nothing
// is still one. The collector puts AWS's own words in some, so each is read
// through the strip, as a refusal's are.
func notRead(why *string) string {
	switch {
	case why == nil:
		return ""
	case *why == "":
		return noReason
	}
	return withoutPeople(*why)
}

// services writes a role's services, and nothing for a role whose services
// were not read.
func (e *encoder) services(s *Services) {
	if s == nil {
		return
	}
	e.key("services")
	saved := e.begin()
	e.num("listed", s.Listed)
	e.key("used")
	e.b = append(e.b, '[')
	for i := range s.Used {
		u := &s.Used[i]
		e.comma(i)
		inner := e.begin()
		e.str("namespace", u.Namespace)
		e.str("name", u.Name)
		e.str("last_used", u.LastUsed.stamp())
		if u.Region != nil {
			e.str("region", *u.Region)
		}
		if u.DaysBefore != nil {
			e.num("days_before_read", *u.DaysBefore)
		}
		e.end(inner)
	}
	e.b = append(e.b, ']')
	e.str("sentence", s.Sentence)
	e.end(saved)
}
