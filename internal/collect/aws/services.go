package aws

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// The bounds on reading last-accessed jobs: the wait between reads of a job
// still running, the reads of a part's jobs (rolesAtOnce) that those waits lie
// between, after which what still runs is read once and given up, the
// services asked for in one answer (the most IAM gives), the answers of one
// job read before it is, and the services of one job kept, the most the
// engine reads of a role.
const (
	JobPollEvery = 2 * time.Second
	JobPolls     = 30
	jobPageSize  = 1000
	jobPages     = 10
	jobServices  = 2000
)

// servicesUsed runs IAM's service last-accessed job for the roles from from
// to to: it starts one job per role, in the order listed, then reads each
// until it completes, and puts its answer beside the role, for lastUse to
// keep where GetRole answers the role listed. Every use an answer names is
// recorded (record), whatever becomes of its job. AWS runs the jobs at once, so
// the waits are one count for all of them, and jobs that never end cost a part
// no more than one of them would.
//
// A role IAM no longer holds, deleted since it was listed, is passed
// over with the reason on it, as is a job that failed, was still running
// once the part had waited, or gave no whole answer, and one AWS named for two
// roles, since an answer that records no use does not say whose it is. Any
// other refusal is a line in refused and the role's reason, and the rest are
// started, or read, still, until one refusal too many (refused): each role
// after it then has that for its reason. A role with no
// ServiceLastAccessedDetails in the bundle is not read, never one used with
// no service.
//
// What AWS says of a job that did not finish goes into the role's reason
// without the people an ARN in it names, or the caller, as withoutTheCaller
// takes them out of a refusal (words).
func (u *reading) servicesUsed(ctx context.Context, from, to int) {
	type started struct {
		at  int
		job string
	}
	var jobs []started
	twice := map[string]bool{}
	for at := from; at < to && u.jobs; at++ {
		role := u.roles[at]
		u.explain(startJob, fmt.Sprintf("which services role %d of %d was used with", at+1, len(u.roles)))
		answer, err := u.IAM.GenerateServiceLastAccessedDetails(ctx, &iam.GenerateServiceLastAccessedDetailsInput{
			Arn: sdk.String(role.Arn), Granularity: types.AccessAdvisorUsageGranularityTypeServiceLevel,
		})
		var gone *types.NoSuchEntityException
		why, no := "", Refused{}
		switch {
		case errors.As(err, &gone):
			// the engine offers no change to the trust of a role that says so
			// (internal/report/services.go)
			why = "IAM no longer held this role when its last-accessed job was asked for"
		case err != nil:
			no = refusal(startJob, err)
			why = u.refusedWhy(no)
		case sdk.ToString(answer.JobId) == "":
			no = Refused{Call: startJob, Code: unanswered, Message: "AWS answered without a job"}
			why = startJob + " answered without a job"
		default:
			job := *answer.JobId
			if first := u.roleOf[job]; first != nil && first.Arn != role.Arn {
				twice[job] = true
				withoutServices(first, jobOfTwo)
			}
			u.roleOf[job], u.jobOf[role] = role, job
			jobs = append(jobs, started{at, job})
		}
		if why != "" {
			notRead(&role.ServicesNotRead, why)
		}
		switch {
		case no.Call == "":
			u.inARow[startJob] = 0
		case u.refused(ctx, no):
			u.jobsStopped(at+1, unasked(ctx, startJob))
		}
	}
	u.waits = JobPolls - 1
	for _, job := range jobs {
		role := u.roles[job.at]
		if twice[job.job] {
			notRead(&role.ServicesNotRead, jobOfTwo)
			continue
		}
		details, err := u.jobAnswer(ctx, job.job, fmt.Sprintf("the services of role %d of %d", job.at+1, len(u.roles)), role)
		var unfinished jobUnfinished
		if err != nil && !errors.As(err, &unfinished) {
			no := refusal(readJob, err)
			notRead(&role.ServicesNotRead, u.refusedWhy(no))
			if u.refused(ctx, no) {
				u.jobsStopped(job.at+1, unasked(ctx, readJob))
				return
			}
			continue
		}
		u.inARow[readJob] = 0
		role.ServiceLastAccessedDetails = details
		if unfinished != "" {
			notRead(&role.ServicesNotRead, itsJob+" "+string(unfinished))
		}
	}
}

// jobOfTwo is the reason of each role of a job AWS named for two.
const jobOfTwo = "AWS named its last-accessed job for another role too"

// withoutServices takes from role the services of its job, for the reason why.
func withoutServices(role *Role, why string) {
	role.ServiceLastAccessedDetails = nil
	notRead(&role.ServicesNotRead, why)
}

// WithoutServices takes from every role the services of its last-accessed job,
// for a bundle that they alone make larger than the engine reads: the way in
// is what a bundle is for, and which services a role was used with an extra.
// Each role says so. It keeps its permissions boundary, always, and its last
// use: that goes only where the services recorded a later one, and then the
// role says that, as it does of a later one that its last use stays beside.
func (b *Bundle) WithoutServices() {
	for _, page := range b.Pages {
		for i := range page.Roles {
			role := &page.Roles[i]
			job := recorded{latest: role.ServiceLastAccessedDetails.latest()}
			withoutServices(role, tooLarge)
			withoutAnEarlierUse(role, itsJob, job, b.CollectedAt)
		}
	}
}

// tooLarge is the reason of each role of a bundle WithoutServices.
const tooLarge = "the services of every role would have made the bundle larger than the 64 MB cloudarq reads, so it holds none"

// WithoutLastUse takes from the bundle everything that Reader.LastUse adds to
// it, for one larger than the engine reads WithoutServices too: what is left is,
// byte for byte, the bundle of a run without it. Nothing of last use is a limit,
// so the limits stay as they are.
func (b *Bundle) WithoutLastUse() {
	b.Regions = nil
	b.Refused = slices.DeleteFunc(b.Refused, func(line Refused) bool {
		return line.Call == regionsCall || line.Call == startJob || line.Call == readJob || line.Call == getRole
	})
	for _, page := range b.Pages {
		for i := range page.Roles {
			role := &page.Roles[i]
			role.RoleLastUsed, role.PermissionsBoundary, role.ServiceLastAccessedDetails = nil, nil, nil
			role.LastUseNotRead, role.ServicesNotRead = "", ""
		}
	}
}

// jobsStopped gives every role from the one at on, once a call of the jobs is
// asked no more, why for its services.
func (u *reading) jobsStopped(at int, why string) {
	u.jobs = false
	for _, role := range u.roles[at:] {
		notRead(&role.ServicesNotRead, why)
	}
}

// recorded is what the answers of last-accessed jobs named of one role's use:
// the latest date, zero for none, and whether they named one with no date.
type recorded struct {
	latest  time.Time
	undated bool
}

// source is whose uses are recorded together: of is the role they name
// (named), or the job, by its name, where they name no one, and job says in
// words which job named them.
type source struct{ of, job string }

const (
	itsJob      = "its last-accessed job"
	anothersJob = "another role's last-accessed job"
	// recordedLater is what either says of a use later than GetRole's.
	recordedLater = "recorded it used later than " + getRole + " answered"
)

// record keeps every use that an answer of job, asked for role, names, dated or
// not, of a service or of an action of one, for withoutAnEarlierUse to hold
// every role against at the end: under the role it names, whichever role the
// job was asked for, or under the job where it names no one, since it is then
// of each role AWS named the job for. One listed with no date while the job ran
// is one with no date, though the whole answer dates that service: nothing says
// that the two are one use.
func (u *reading) record(job string, role *Role, services []types.ServiceLastAccessed) {
	use := func(entity *string, at *time.Time) {
		by := source{cmp.Or(named(sdk.ToString(entity)), job), itsJob}
		if by.of != job && by.of != named(role.Arn) {
			by.job = anothersJob
		}
		uses := u.recorded[by]
		uses.undated = uses.undated || sdk.ToTime(at).IsZero()
		if sdk.ToTime(at).After(uses.latest) {
			uses.latest = *at
		}
		u.recorded[by] = uses
	}
	for _, s := range services {
		if s.LastAuthenticated != nil || usedUndated(s) {
			use(s.LastAuthenticatedEntity, s.LastAuthenticated)
		}
		for _, a := range s.TrackedActionsLastAccessed {
			if a.LastAccessedTime != nil || sdk.ToString(a.LastAccessedEntity)+sdk.ToString(a.LastAccessedRegion) != "" {
				use(a.LastAccessedEntity, a.LastAccessedTime)
			}
		}
	}
}

// named is who an ARN names, as uses are recorded by: a role by its account and
// its name, in lower case, whichever path or case the ARN writes it with and
// whether it is the role's or a session's, since IAM gives no two roles of an
// account one name, whatever its case
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateRole.html,
// read on 2026-12-22); anyone else by the ARN; and "" where it names no one or
// is no ARN.
func named(arn string) string {
	arn = strings.Map(func(c rune) rune {
		if 'A' <= c && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return c
	}, arn)
	member := strings.SplitN(arn, ":", 6)
	if len(member) < 6 {
		return ""
	}
	kind, name, _ := strings.Cut(member[5], "/")
	switch kind {
	case "role":
		name = name[strings.LastIndex(name, "/")+1:]
	case "assumed-role":
		name, _, _ = strings.Cut(name, "/")
	default:
		return arn
	}
	if member[4] == "" || name == "" {
		return ""
	}
	return member[4] + "/" + name
}

// latest is the latest use of a service the job lists, zero for none or for no
// job.
func (d *ServiceLastAccessedDetails) latest() time.Time {
	var latest time.Time
	if d != nil {
		for _, service := range d.ServicesLastAccessed {
			if at := sdk.ToTime(service.LastAuthenticated); at.After(latest) {
				latest = at
			}
		}
	}
	return latest
}

// The days before the read that the engine asks of a role's use
// (internal/report/use.go), and the most it may count from: those days end four
// hours before the read, or before a job that ended up to a day before it.
const (
	daysAsked   = 90 * 24 * time.Hour
	daysCounted = daysAsked + 2*24*time.Hour
	// behind is how far the two records of one use may lie apart: AWS says
	// "Recent activity usually appears within four hours"
	// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_GenerateServiceLastAccessedDetails.html,
	// read on 2026-12-22).
	behind = 4 * time.Hour
)

// withoutAnEarlierUse takes from role the last use GetRole answered where a job,
// whose says which, recorded the role used later than its bundle says, or used
// where it says no use, or used and not when, and gives that for its reason:
// kept, GetRole's would read as a role unused since. What the bundle says is
// GetRole's date and those of the services kept. A use it says within the days
// asked of it, read at read, stays, since a role used then is used whatever
// came after; and so does one that is behind the job's by no more than AWS's
// records are, where the job's is from more than daysCounted before the read.
// A use from before the role was made, to the second, is of one that had its
// name. One with no date takes nothing from a role whose own job contradicts
// itself, since the engine does not call that one unused (contradiction).
//
// Where GetRole's stays beside a later use that a job run for this role alone
// recorded, and whose services are not kept, nothing else in the bundle shows
// that use, so the reason they have ends with it, once.
func withoutAnEarlierUse(role *Role, whose string, job recorded, read time.Time) {
	if role.RoleLastUsed == nil {
		return
	}
	last := sdk.ToTime(role.RoleLastUsed.LastUsedDate)
	if kept := role.ServiceLastAccessedDetails.latest(); kept.After(last) {
		last = kept
	}
	later := job.latest.After(last) && !job.latest.Before(role.CreateDate.Truncate(time.Second))
	unkept := whose == itsJob && role.ServiceLastAccessedDetails == nil
	why := recordedLater
	switch before := last.Before(read.Add(-daysAsked)); {
	case before && later && (last.IsZero() || job.latest.After(last.Add(behind)) || !job.latest.Before(read.Add(-daysCounted))):
	case before && job.undated && !strings.HasPrefix(role.ServicesNotRead, itsJob+" completed "):
		why = "recorded it used and not when"
	default:
		if later && unkept && !strings.HasSuffix(role.ServicesNotRead, recordedLater) {
			also := ", and "
			if !strings.HasPrefix(role.ServicesNotRead, itsJob) {
				also += itsJob + " "
			}
			// an ARN that ends AWS's words takes the comma, as the engine reads it
			role.ServicesNotRead = withoutPeople(role.ServicesNotRead + also + recordedLater)
		}
		return
	}
	if unkept {
		whose += ", which is not kept,"
	}
	role.RoleLastUsed = nil
	notRead(&role.LastUseNotRead, whose+" "+why)
}

// jobUnfinished is a job that ended without its services: what happened
// to it, in words that follow "its last-accessed job" and name no person in
// an ARN, nor the caller by their principal ID.
type jobUnfinished string

func (j jobUnfinished) Error() string { return string(j) }

// jobAnswer reads the job started for role until it completes, and every page
// of its answer, naming each call before it is made: reads says what the job
// is read for. A job that failed, was still running with no wait left,
// completed with an Error beside it, or whose answer is still truncated
// after jobPages pages is a jobUnfinished, as is an answer that lacks what
// IAM always gives, contradicts itself, is of another (contradiction) or lacks
// a use the job listed while it ran, or holds a service the engine would
// refuse the whole bundle for (notAService); any other error is the call's.
// What a jobUnfinished quotes of AWS's words is what u.words gives of them,
// taken before anything of ours stands beside them, since an ARN runs on into
// whatever follows it without a space.
func (u *reading) jobAnswer(ctx context.Context, job, reads string, role *Role) (*ServiceLastAccessedDetails, error) {
	details := &ServiceLastAccessedDetails{ServicesLastAccessed: []ServiceLastAccessed{}}
	var marker *string
	seen := map[string]bool{}
	// early are the services the job listed as used while it ran, each with
	// its latest date, zero for none, until its whole answer lists a use as late
	early := map[string]time.Time{}
	for call, pages := 1, 0; ; call++ {
		if call > 1 {
			u.explain(readJob, fmt.Sprintf("%s, read %d of it", reads, call))
		} else {
			u.explain(readJob, reads)
		}
		answer, err := u.IAM.GetServiceLastAccessedDetails(ctx, &iam.GetServiceLastAccessedDetailsInput{
			JobId: sdk.String(job), Marker: marker, MaxItems: sdk.Int32(jobPageSize),
		})
		if err != nil {
			return nil, err
		}
		u.record(job, role, answer.ServicesLastAccessed)
		for _, s := range answer.ServicesLastAccessed {
			if answer.JobStatus == types.JobStatusTypeInProgress && (s.LastAuthenticated != nil || usedUndated(s)) {
				namespace := sdk.ToString(s.ServiceNamespace)
				if last, listed := early[namespace]; !listed || sdk.ToTime(s.LastAuthenticated).After(last) {
					early[namespace] = sdk.ToTime(s.LastAuthenticated)
				}
			}
		}
		switch answer.JobStatus {
		case types.JobStatusTypeCompleted:
		case types.JobStatusTypeInProgress:
			if u.waits == 0 {
				return nil, jobUnfinished(fmt.Sprintf("was still running after %s of waiting", (JobPolls-1)*JobPollEvery))
			}
			if err := u.wait(ctx, JobPollEvery); err != nil {
				return nil, err
			}
			u.waits--
			continue
		case types.JobStatusTypeFailed:
			if answer.Error == nil {
				return nil, jobUnfinished("failed, and AWS said no more")
			}
			return nil, jobUnfinished("failed" + u.inAWSWords(answer.Error))
		default:
			return nil, jobUnfinished("answered a status IAM does not document: " + cmp.Or(u.words(string(answer.JobStatus)), "none"))
		}
		// IAM documents the Error as "details about the reason the operation
		// failed", and says of the completion date "This field is null if the
		// job is still in progress"
		// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetails.html,
		// read on 2026-12-22); the SDK's own ServicesLastAccessed says "This
		// member is required", and an empty list is read as one, not as
		// none. A completed job that answers otherwise was not read whole.
		switch {
		case answer.Error != nil:
			return nil, jobUnfinished("completed" + u.inAWSWords(answer.Error))
		case answer.JobCompletionDate == nil:
			return nil, jobUnfinished("completed without the date it completed")
		case answer.ServicesLastAccessed == nil:
			return nil, jobUnfinished("completed without a list of services")
		}
		if why := contradiction(answer, details.JobCompletionDate, role, seen); why != "" {
			return nil, jobUnfinished("completed " + why)
		}
		if len(details.ServicesLastAccessed)+len(answer.ServicesLastAccessed) > jobServices {
			return nil, jobUnfinished(fmt.Sprintf("listed more than %d services", jobServices))
		}
		completed := answer.JobCompletionDate.UTC()
		details.JobCompletionDate = &completed
		for _, s := range answer.ServicesLastAccessed {
			kept := ServiceLastAccessed{
				ServiceNamespace: sdk.ToString(s.ServiceNamespace),
				ServiceName:      sdk.ToString(s.ServiceName),
			}
			if why := notAService(s); why != "" {
				return nil, jobUnfinished(why)
			}
			if s.LastAuthenticated != nil {
				at := s.LastAuthenticated.UTC()
				kept.LastAuthenticated, kept.LastAuthenticatedRegion = &at, s.LastAuthenticatedRegion
				if !early[kept.ServiceNamespace].After(at) {
					delete(early, kept.ServiceNamespace)
				}
			}
			details.ServicesLastAccessed = append(details.ServicesLastAccessed, kept)
		}
		pages++
		switch {
		case !answer.IsTruncated && len(early) > 0:
			return nil, jobUnfinished("completed without a use it listed while it ran")
		case !answer.IsTruncated:
			return details, nil
		case pages == jobPages:
			return nil, jobUnfinished(fmt.Sprintf("answered more than %d pages of services", jobPages))
		}
		marker = answer.Marker
	}
}

// inAWSWords is a job's Error in words that follow what became of it. A space
// or the end follows each of AWS's own, since an ARN in them runs on to it.
func (u *reading) inAWSWords(e *types.ErrorDetails) string {
	return " with the error code " + u.words(sdk.ToString(e.Code)) + " and the message " + u.words(sdk.ToString(e.Message))
}

// contradiction is what of a completed answer of role's job cannot be true
// together, or is not of that role, in words that follow "completed", and ""
// where nothing is: ended is when the page before said that the job ended,
// nil for the first, and seen the services listed before, to which it adds
// the page's. The engine reads a reason so begun as an answer that contradicts
// itself, and does not call the role unused on the rest
// (internal/report/use.go).
//
// IAM says of the marker "When IsTruncated is true, this element is present"
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetails.html,
// read on 2026-12-22). An element left empty is read as one not there, as the
// example on that page leaves those of an action never used.
func contradiction(answer *iam.GetServiceLastAccessedDetailsOutput, ended *time.Time, role *Role, seen map[string]bool) string {
	marker := sdk.ToString(answer.Marker) != ""
	switch completed := *answer.JobCompletionDate; {
	case completed.Before(sdk.ToTime(answer.JobCreationDate)):
		return "before it was made"
	case ended != nil && !completed.Equal(*ended):
		return "at two times"
	case answer.IsTruncated && !marker:
		return "with a page truncated and no marker for the next"
	case marker && !answer.IsTruncated:
		return "with a marker for a next page and no more to come"
	}
	for _, s := range answer.ServicesLastAccessed {
		namespace, service := sdk.ToString(s.ServiceNamespace), "a service"
		if aNamespace(namespace) {
			service = "the service " + namespace
			if seen[namespace] {
				return "with " + service + " listed twice"
			}
			seen[namespace] = true
		}
		if why := ofAnother(s, role); why != "" {
			return "with a use of " + service + why
		}
		if usedUndated(s) {
			return "with a use of " + service + " and no date"
		}
		for _, action := range s.TrackedActionsLastAccessed {
			if sdk.ToTime(action.LastAccessedTime).After(sdk.ToTime(s.LastAuthenticated)) {
				return "with a use of an action of " + service + " later than of the service"
			}
		}
		switch {
		case s.LastAuthenticated == nil:
		case sdk.ToString(s.LastAuthenticatedEntity) == "":
			return "with a use of " + service + " and not whose it was"
		case s.TotalAuthenticatedEntities != nil && *s.TotalAuthenticatedEntities < 1:
			return "with a use of " + service + " and a count of none who used it"
		case s.LastAuthenticated.After(*answer.JobCompletionDate):
			return "with a use of " + service + " after the job ended"
		}
	}
	return ""
}

// ofAnother is why the use a job for role lists of the service s is not that
// role's, in words that follow the service, and "" where nothing says so. IAM
// says that it answers "the date and time of the role's last attempt and the
// ARN of the role"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed-view-data.html,
// read on 2026-12-22): the ARN the job was asked for, and no session's. A use
// from before the role was made, to the second, is of one that had its name.
func ofAnother(s types.ServiceLastAccessed, role *Role) string {
	switch entity := sdk.ToString(s.LastAuthenticatedEntity); {
	case entity != "" && entity != role.Arn:
		return " by another than this role"
	case s.LastAuthenticated != nil && s.LastAuthenticated.Before(role.CreateDate.Truncate(time.Second)):
		return " from before the role was made"
	}
	return ""
}

// usedUndated reports whether a job says that the service s was used and not
// when. IAM documents each of the entity, the Region and the count as "null
// if no" principals "attempted to access the service within the tracking
// period"
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_ServiceLastAccessed.html,
// read on 2026-12-22), and the example on GetServiceLastAccessedDetails' page
// counts 0 beside a service never used, so any other value is of a use.
func usedUndated(s types.ServiceLastAccessed) bool {
	return s.LastAuthenticated == nil &&
		(sdk.ToString(s.LastAuthenticatedEntity) != "" || sdk.ToString(s.LastAuthenticatedRegion) != "" || sdk.ToInt32(s.TotalAuthenticatedEntities) != 0)
}

// aNamespace reports whether s is a service's namespace as the engine reads
// one (internal/report/services.go).
func aNamespace(s string) bool {
	return s != "" && len(s) <= 64 && strings.Trim(s, lowerDigitsHyphen) == ""
}

// notAService is why the engine would refuse a whole bundle for the service
// s, in words that follow "its last-accessed job", and "" where it would
// not: a namespace or a name missing or not one, or a Region that is
// not a Region's name. The bounds are the engine's own
// (internal/report/services.go). What it quotes is a namespace alone, once
// read as one.
func notAService(s types.ServiceLastAccessed) string {
	namespace, name := sdk.ToString(s.ServiceNamespace), sdk.ToString(s.ServiceName)
	switch {
	case !aNamespace(namespace):
		return "listed a service with no namespace, or one that is not a service's"
	case name == "" || len(name) > 256:
		return "listed the service " + namespace + " with no name, or one longer than 256 bytes"
	case s.LastAuthenticated != nil && s.LastAuthenticatedRegion != nil && !aRegion(*s.LastAuthenticatedRegion):
		return "listed the service " + namespace + " in a Region that is not a Region's name"
	}
	return ""
}

// wait is r.Wait, or the clock's.
func (r Reader) wait(ctx context.Context, d time.Duration) error {
	if r.Wait != nil {
		return r.Wait(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
