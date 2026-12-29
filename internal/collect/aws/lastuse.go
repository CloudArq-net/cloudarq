package aws

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// mostRefused is how many refusals of one call in a row end its asking. One
// role's, which a policy can keep from the reader alone, says nothing of the
// next, and as many as this say that the reader lacks the permission or that
// AWS throttles, which would refuse the rest.
const mostRefused = 10

// rolesAtOnce is how many roles have their jobs started before the first of
// them is read, and are asked of GetRole before the next are begun: enough
// that the waits of a part are few beside its calls, and few enough that a run
// whose time ends amid a large account has read most roles whole.
const rolesAtOnce = 100

// The calls a role's last use and its services are read with, as refused and
// a role's reasons name them.
const (
	getRole  = "iam:GetRole"
	startJob = "iam:GenerateServiceLastAccessedDetails"
	readJob  = "iam:GetServiceLastAccessedDetails"
)

// reading is one reading of the uses of the roles a bundle lists.
type reading struct {
	Reader
	bundle *Bundle
	roles  []*Role
	// words are AWS's words without the people they name.
	words func(string) string
	// jobs is whether jobs are still started and read (refused).
	jobs bool
	// waits is how many more waits the jobs of this part are given.
	waits int
	// inARow is how many times each call was refused since AWS last answered
	// it.
	inARow map[string]int
	// roleOf is the role each job was last started for, by the job's name, and
	// jobOf the job of each role.
	roleOf map[string]*Role
	jobOf  map[*Role]string
	// recorded is every use the jobs' answers named (record).
	recorded map[source]recorded
}

// uses reads the last use of every role the pages list and which services it
// was used with, in the order listed, rolesAtOnce at a time: each one's job
// (servicesUsed), and then GetRole (lastUse).
//
// A job is asked for by the role's ARN, which a role deleted and made again
// under its name has too, and its answer names no RoleId. So GetRole is asked
// last: a RoleId is one role's alone, so the role that had it when it was
// listed and has it after its job was read had it throughout, and the job is
// that role's. What a job answered is kept nowhere else.
//
// Once no more is asked, however the reading ended, every role is held against
// every use the jobs named (withoutAnEarlierUse): one read in the first part can
// be named by a job of the last.
//
// Every role leaves with an answer or a reason for each of the two: its last
// use or LastUseNotRead, its services or ServicesNotRead. A call AWS refused
// is a line in refused too, and nothing of either is a limit: a limit says
// that the bundle may lack a way in, and when a role was used is none.
func (r Reader) uses(ctx context.Context, bundle *Bundle, words func(string) string) {
	u := reading{
		Reader: r, bundle: bundle, jobs: true, inARow: map[string]int{}, roleOf: map[string]*Role{}, jobOf: map[*Role]string{}, recorded: map[source]recorded{},
		words: words,
	}
	for p := range bundle.Pages {
		for i := range bundle.Pages[p].Roles {
			u.roles = append(u.roles, &bundle.Pages[p].Roles[i])
		}
	}
	for from := 0; from < len(u.roles); from += rolesAtOnce {
		to := min(from+rolesAtOnce, len(u.roles))
		if u.jobs {
			u.servicesUsed(ctx, from, to)
		}
		if !u.lastUse(ctx, from, to) {
			break
		}
	}
	for _, role := range u.roles {
		for _, by := range [...]source{{named(role.Arn), itsJob}, {u.jobOf[role], itsJob}, {named(role.Arn), anothersJob}} {
			withoutAnEarlierUse(role, by.job, u.recorded[by], bundle.CollectedAt)
		}
	}
}

// notRead gives member, the reason a role carries for an answer it lacks, the
// reason why, unless it holds one: what happened first is why.
func notRead(member *string, why string) {
	if *member == "" {
		*member = why
	}
}

// refused adds a line to the bundle's refusals and reports whether its call is
// asked no more: at the last of mostRefused in a row, or once the run ended.
func (u *reading) refused(ctx context.Context, line Refused) bool {
	u.bundle.Refused = append(u.bundle.Refused, line)
	u.inARow[line.Call]++
	return u.inARow[line.Call] == mostRefused || ctx.Err() != nil
}

// refusedWhy is line as the reason of the role it was a call for. AWS's code
// ends it, since an ARN in one runs on to the next space.
func (u *reading) refusedWhy(line Refused) string { return refusedWhy(line, u.words) }

// refusedWhy is line as the reason of what it was a call for, words giving
// AWS's words without the people they name.
func refusedWhy(line Refused, words func(string) string) string {
	if line.Code == unanswered {
		return line.Call + " was not answered"
	}
	return "AWS refused " + line.Call + " with the code " + words(line.Code)
}

// unasked is why call was not asked of a role after the one it ended at
// (refused).
func unasked(ctx context.Context, call string) string {
	if ctx.Err() != nil {
		return "the run ended before " + call + " was asked of this role"
	}
	return fmt.Sprintf("%s failed for %d roles in a row before this one, so it was not asked of this role", call, mostRefused)
}

// lastUse asks iam:GetRole of the roles from from to to, and keeps its
// RoleLastUsed beside the role, with the permissions boundary the same answer
// carries, which reach reads: that one is kept whatever became of the last use.
// ListRoles does not answer RoleLastUsed, as its page says, and GetRole does
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRoles.html, read
// on 2026-12-23).
//
// GetRole is asked by name, and a role deleted and made again under its
// name since it was listed is another role, so nothing of an answer is kept
// that is not the role listed (notTheRole), nor the services its job
// answered.
//
// A role IAM no longer holds, deleted since it was listed, is passed over
// with the reason on it, as is an answer that is not the role listed or whose
// RoleLastUsed is not one GetRole answers. Any other refusal is a line in
// refused and the role's reason, whose services are not kept either, since
// nothing says that its job was of the role listed, and the rest are asked
// still, until one refusal too many (refused): each role after it then has
// that for its reason, and lastUse answers false. A role with no RoleLastUsed
// in the bundle is not read, never unused.
func (u *reading) lastUse(ctx context.Context, from, to int) bool {
	for at := from; at < to; at++ {
		role := u.roles[at]
		u.explain(getRole, fmt.Sprintf("when role %d of %d was last used", at+1, len(u.roles)))
		answer, err := u.IAM.GetRole(ctx, &iam.GetRoleInput{RoleName: sdk.String(role.RoleName)})
		var gone *types.NoSuchEntityException
		why, no := "", Refused{}
		switch {
		case errors.As(err, &gone):
			why = "IAM no longer held this role when " + getRole + " was asked of it"
		case err != nil:
			no = refusal(getRole, err)
			why = u.refusedWhy(no)
		case answer.Role == nil:
			no = Refused{Call: getRole, Code: unanswered, Message: "AWS answered without a role"}
			why = getRole + " answered without a role"
		default:
			why = notTheRole(*role, *answer.Role)
		}
		if why != "" {
			notRead(&role.LastUseNotRead, why)
			role.ServiceLastAccessedDetails = nil
			notRead(&role.ServicesNotRead, getRole+" did not answer the role listed, so what its last-accessed job answered is not kept")
		}
		if no.Call != "" {
			if u.refused(ctx, no) {
				u.stopped(at+1, unasked(ctx, getRole))
				return false
			}
			continue
		}
		u.inARow[getRole] = 0
		if why != "" {
			continue
		}
		if b := answer.Role.PermissionsBoundary; b != nil {
			role.PermissionsBoundary = &PermissionsBoundary{
				PermissionsBoundaryType: string(b.PermissionsBoundaryType),
				PermissionsBoundaryArn:  sdk.ToString(b.PermissionsBoundaryArn),
			}
		}
		used := answer.Role.RoleLastUsed
		switch {
		case used == nil:
			// an answer with no RoleLastUsed at all says nothing of the
			// role's use, which is not the same as an empty one
			why = getRole + " answered no RoleLastUsed"
		// the engine refuses a whole bundle for either of these
		case used.Region != nil && !aRegion(*used.Region):
			why = getRole + " answered a last use in a Region that is not a Region's name"
		case used.Region != nil && used.LastUsedDate == nil:
			why = getRole + " answered a last use with a Region and no date"
		}
		if why != "" {
			notRead(&role.LastUseNotRead, why)
			continue
		}
		kept := &RoleLastUsed{Region: used.Region}
		if used.LastUsedDate != nil {
			date := used.LastUsedDate.UTC()
			kept.LastUsedDate = &date
		}
		role.RoleLastUsed = kept
	}
	return true
}

// stopped gives every role from the one at on, once GetRole is asked no more,
// why for its last use, and takes from it the services of a job read.
func (u *reading) stopped(at int, why string) {
	for _, role := range u.roles[at:] {
		role.ServiceLastAccessedDetails = nil
		notRead(&role.LastUseNotRead, why)
		notRead(&role.ServicesNotRead, why+", and nothing a last-accessed job answers is kept without its answer")
	}
}

// notTheRole is why GetRole's answer is not known to be the role listed, as
// that role's reason, and "" where it is: both name one RoleId, and the
// same name, ARN, path and date of making with it. The RoleId alone tells a
// role from one that has its name after it: "The unique ID can provide a
// unique identifier for each IAM user or role you create. This is the case
// when you have IAM users or roles that reuse a name"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html,
// read on 2026-12-22). IAM documents each of the five as always in a role
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_Role.html, read
// the same day), and the one call that changes a role itself "Updates the
// description, maximum session duration, or maximum sign-in session duration
// of a role"
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateRole.html,
// read the same day). So two answers that differ in any of the five, or lack
// one, are not known to be of one role. Each is compared as written, its
// case included.
func notTheRole(listed Role, answered types.Role) string {
	for _, member := range [...]struct{ name, listed, answered string }{
		{"RoleId", listed.RoleId, sdk.ToString(answered.RoleId)},
		{"RoleName", listed.RoleName, sdk.ToString(answered.RoleName)},
		{"Arn", listed.Arn, sdk.ToString(answered.Arn)},
		{"Path", listed.Path, sdk.ToString(answered.Path)},
		{"CreateDate", madeAt(listed.CreateDate), madeAt(sdk.ToTime(answered.CreateDate))},
	} {
		switch {
		case member.listed == "":
			return "it is listed without a " + member.name + ", so whether " + getRole + " answered the same role is not known"
		case member.listed == member.answered:
		case member.name == "RoleId" && member.answered != "":
			return getRole + " answered another role than the one listed"
		default:
			return getRole + " answered without the " + member.name + " this role is listed with"
		}
	}
	return ""
}

// madeAt is when a role was made, to the second, since AWS writes a date
// with a fraction of one or without, and "" for no date, which
// Role.CreateDate holds as the zero time.
func madeAt(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// aRegion reports whether s is a Region's name as the engine reads one, by
// the rule of its own aRegion (internal/report/use.go): lower-case letters,
// digits and hyphens, no more than 32, beginning with a letter and ending
// with a digit. The engine refuses a whole bundle for a Region that is not,
// so what names one is not kept.
func aRegion(s string) bool {
	return s != "" && len(s) <= 32 && 'a' <= s[0] && s[0] <= 'z' && '0' <= s[len(s)-1] && s[len(s)-1] <= '9' &&
		strings.Trim(s, lowerDigitsHyphen) == ""
}

// lowerDigitsHyphen are the characters of a Region's name and of a
// service's namespace, as the engine reads them.
const lowerDigitsHyphen = "abcdefghijklmnopqrstuvwxyz0123456789-"

// regionsAsAnswered drops the bundle's list of Regions, with a line in
// refused, where the engine would refuse the whole bundle for it: a Region
// with no name or one that is not a Region's, one listed twice, an opt
// status missing or not one AWS writes, or no Region the account may use.
// None is an answer account:ListRegions gives, so the Regions were not read.
func (b *Bundle) regionsAsAnswered() {
	if b.Regions == nil {
		return
	}
	seen, usable, wrong := map[string]bool{}, false, ""
	for _, region := range *b.Regions {
		status := region.RegionOptStatus
		switch {
		case wrong != "":
		case !aRegion(region.RegionName):
			wrong = "AWS answered a Region with no name, or one that is not a Region's"
		case seen[region.RegionName]:
			wrong = "AWS answered the Region " + region.RegionName + " twice"
		case status == "" || len(status) > 64 || strings.Trim(status, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") != "":
			wrong = "AWS answered the Region " + region.RegionName + " with no opt status, or one that is not a word of capitals"
		}
		seen[region.RegionName] = true
		usable = usable || status != "DISABLED"
	}
	if wrong == "" && !usable {
		wrong = "AWS answered no Region the account may use"
	}
	if wrong != "" {
		b.Regions = nil
		b.Refused = append(b.Refused, Refused{Call: regionsCall, Code: unanswered, Message: wrong})
	}
}
