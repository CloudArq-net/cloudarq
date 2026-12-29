package report

import (
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/errorf"
	"github.com/CloudArq-net/cloudarq/internal/eval"
)

// Regions is what a bundle says of the Regions its account may use:
// account:ListRegions's answer, which the collector keeps as "regions".
// AWS records a role's use only in the Regions it tracks (trackedSince), so
// a role is said unused for 90 days only where every Region its account
// may have used it in is one AWS tracked for all of them. A bundle that
// carries no regions did not read them, which is never an account with
// none.
type Regions struct {
	// Partition is the partition of the account, as the bundle names it.
	Partition string
	// Status is what the bundle says. Values: read, not-whole (a list that
	// cannot be the account's whole one, for the reason NotWhole gives, so
	// nothing of last use is said from it), refused (a refusal of
	// account:ListRegions says why), not-read.
	Status string
	// NotWhole is what a not-whole list lacks or wrongly holds, in words
	// (ofTheRegions), and "" for every other status.
	NotWhole string
	// Enabled are the Regions the account may use, in byte order: every
	// Region ListRegions answered with an opt status other than DISABLED,
	// since one enabled, enabled by default, being enabled or being
	// disabled is one a role may be used in.
	Enabled []string
	// Disabled are the Regions it answered as DISABLED, in byte order. The
	// call says how a Region stands at the read and nothing of before.
	Disabled []string
}

// The statuses of a bundle's Regions.
const (
	regionsRead     = "read"
	regionsNotWhole = "not-whole"
	regionsRefused  = "refused"
	regionsNotRead  = "not-read"
)

// regionsCall is the call a bundle lists as refused when the collector
// could not read the account's Regions.
const regionsCall = "account:ListRegions"

// MaxRegions bounds the Regions read of a bundle. AWS documents 34 for its
// largest partition (awsRegions) and adds a few a year, and each is held to
// every role's use, so a longer list is none of AWS's and would cost minutes.
const MaxRegions = 100

// regionDisabled is the opt status of a Region the account has not enabled.
const regionDisabled = "DISABLED"

// partitionAWS is AWS's own name for the partition of its commercial Regions.
const partitionAWS = "aws"

// awsRegion is one Region AWS documents.
type awsRegion struct {
	partition string
	// always is whether every account of the partition has the Region and may
	// use it, where another may be used only once an account enables it.
	always bool
	name   string
	// since is the date AWS began to track last accessed information in it,
	// and "" where AWS does not list it as tracking any.
	since string
}

// awsRegions are the Regions AWS documents, by which a bundle's list of them
// is told whole, those of a partition every account has and the others each in
// byte order.
//
// Those of aws are the two tables of the AWS Account Management Reference
// Guide's "Enable or disable AWS Regions in your account",
// https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-regions.html:
// "Default Regions are enabled automatically and cannot be disabled, while
// opt-in Regions must be manually enabled before you can use them". The
// default ones stand under "The following Regions are enabled by default and
// cannot be disabled:", and the others under "The following Regions are
// opt-in Regions that must be enabled before you can use them:". "Regions
// launched before March 20, 2019 are enabled by default" and "Regions
// launched after March 20, 2019 are disabled by default", so AWS adds to the
// second alone. account:ListRegions answers both: "Lists all the Regions for
// a given account and their respective opt-in statuses"
// (https://docs.aws.amazon.com/accounts/latest/APIReference/API_ListRegions.html),
// so a list that lacks one of either is not whole. A bundle read before AWS
// launched a Region of the second lacks it too, and nothing tells the two
// apart; that only withholds an "unused".
//
// Those of aws-us-gov and aws-cn are named in "AWS Regions",
// https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html:
// "An AWS GovCloud (US) account provides access to the AWS GovCloud (US-West)
// Region and the AWS GovCloud (US-East) Region", and "An Amazon AWS (China)
// account provides access to the Beijing and Ningxia Regions only". Their
// codes are in
// https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/using-govcloud-arns.html,
// "For the AWS GovCloud (US-West) Region, use us-gov-west-1" and "For AWS
// GovCloud (US-East) Region, use us-gov-east-1", and in
// https://docs.amazonaws.cn/en_us/aws/latest/userguide/ARNs.html, "For the
// China (Beijing) Region, use cn-north-1" and "For the China (Ningxia)
// Region, use cn-northwest-1". No page names an opt-in Region of either.
//
// No list of any other partition's was read, the European Sovereign Cloud's,
// aws-eusc, among them, so it has none here, and a list of its Regions is
// never taken as whole.
//
// The dates are of every Region AWS lists as tracking last accessed
// information, a role's last use among it, read on 2026-12-21 from the IAM
// User Guide's "Where AWS tracks last accessed information",
// https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed.html#last-accessed_tracking-period,
// which says: "If a Region is not listed in the previous table, then that
// Region does not yet provide last accessed information." GetRole's
// RoleLastUsed points to the same table. A Region AWS adds to it is read as
// untracked until its date is added here, which only withholds an "unused".
var awsRegions = []awsRegion{
	{partitionAWS, true, "ap-northeast-1", "2015-10-01"},
	{partitionAWS, true, "ap-northeast-2", "2016-01-06"},
	{partitionAWS, true, "ap-northeast-3", "2018-02-11"},
	{partitionAWS, true, "ap-south-1", "2016-06-27"},
	{partitionAWS, true, "ap-southeast-1", "2015-10-01"},
	{partitionAWS, true, "ap-southeast-2", "2015-10-01"},
	{partitionAWS, true, "ca-central-1", "2017-10-28"},
	{partitionAWS, true, "eu-central-1", "2015-10-01"},
	{partitionAWS, true, "eu-north-1", "2018-12-12"},
	{partitionAWS, true, "eu-west-1", "2015-10-01"},
	{partitionAWS, true, "eu-west-2", "2017-10-28"},
	{partitionAWS, true, "eu-west-3", "2017-12-18"},
	{partitionAWS, true, "sa-east-1", "2015-12-11"},
	{partitionAWS, true, "us-east-1", "2015-10-01"},
	{partitionAWS, true, "us-east-2", "2017-10-27"},
	{partitionAWS, true, "us-west-1", "2015-10-01"},
	{partitionAWS, true, "us-west-2", "2015-10-01"},
	{partitionAWS, false, "af-south-1", "2020-04-22"},
	{partitionAWS, false, "ap-east-1", "2019-04-24"},
	{partitionAWS, false, "ap-east-2", ""},
	{partitionAWS, false, "ap-south-2", "2022-11-22"},
	{partitionAWS, false, "ap-southeast-3", "2021-12-13"},
	{partitionAWS, false, "ap-southeast-4", "2023-01-23"},
	{partitionAWS, false, "ap-southeast-5", ""},
	{partitionAWS, false, "ap-southeast-6", ""},
	{partitionAWS, false, "ap-southeast-7", ""},
	{partitionAWS, false, "ca-west-1", ""},
	{partitionAWS, false, "eu-central-2", "2022-11-08"},
	{partitionAWS, false, "eu-south-1", "2020-04-28"},
	{partitionAWS, false, "eu-south-2", "2022-11-15"},
	{partitionAWS, false, "il-central-1", "2023-08-01"},
	{partitionAWS, false, "me-central-1", "2022-08-30"},
	{partitionAWS, false, "me-south-1", "2019-07-29"},
	{partitionAWS, false, "mx-central-1", ""},
	{"aws-us-gov", true, "us-gov-east-1", "2023-07-01"},
	{"aws-us-gov", true, "us-gov-west-1", "2023-07-01"},
	{"aws-cn", true, "cn-north-1", ""},
	{"aws-cn", true, "cn-northwest-1", ""},
}

// documented are the names of the Regions AWS documents of a partition: those
// every account of it has, or the others. A partition with none of the first
// is one whose Regions are not known.
func documented(partition string, always bool) []string {
	var names []string
	for i := range awsRegions {
		if r := &awsRegions[i]; r.partition == partition && r.always == always {
			names = append(names, r.name)
		}
	}
	return names
}

// trackedSince is the date AWS began to track last accessed information in a
// Region, "" where it does not list the Region as tracking any.
func trackedSince(region string) string {
	for i := range awsRegions {
		if awsRegions[i].name == region {
			return awsRegions[i].since
		}
	}
	return ""
}

// mayHold reports whether a Region of that name may be one of the partition:
// of aws, where it is written as one (ofPartitionAWS), since AWS adds Regions
// to it; of another whose Regions AWS documents, where it is one of them; and
// of any other partition always.
func mayHold(partition, region string) bool {
	if partition == partitionAWS {
		return ofPartitionAWS(region)
	}
	always := documented(partition, true)
	return always == nil || slices.Contains(always, region)
}

// ofPartitionAWS reports whether name, a Region's name (aRegion), is
// written as partition aws writes one: three parts, the last a number, and
// the first not cn. That is AWS's own rule, read on 2026-12-21 from the
// partitions its SDK for Go resolves endpoints with
// (github.com/aws/aws-sdk-go-v2 v1.47.1,
// internal/endpoints/awsrulesfn/partitions.json): the regionRegex of aws is
// "^(us|eu|ap|sa|ca|me|af|il|mx)\\-\\w+\\-\\d+$", that of aws-cn
// "^cn\\-\\w+\\-\\d+$", and that of every other partition has four parts, as
// us-gov-west-1, us-iso-east-1, eu-isoe-west-1 and eusc-de-east-1 do. The
// first part is not held to the ones aws has now, since AWS adds to them:
// a Region of a new one reads as one AWS does not track.
func ofPartitionAWS(name string) bool {
	parts := strings.Split(name, "-")
	if len(parts) != 3 || parts[0] == "cn" || parts[1] == "" || parts[2] == "" {
		return false
	}
	return madeOf(parts[2], "0123456789")
}

// tracked reports whether AWS tracked region from start on: it lists the
// Region, and its date is two days or more before start, since AWS gives a
// date and neither the hour nor the time zone it began in; with no start,
// whether it lists the Region at all.
func tracked(region string, start *Instant) bool {
	since := trackedSince(region)
	if since == "" || start == nil {
		return since != ""
	}
	return !start.before(dayBegan(since).add(48))
}

// untracked is why no role of the bundle can be said unused for a period
// beginning at start, "" where nothing stands in the way: the Regions were
// not read, account:ListRegions was refused, the list is not whole, or the
// account may use a Region AWS did not track from start on, each named.
// With no start, a Region AWS lists is one it tracks.
func (r *Regions) untracked(start *Instant) string {
	const only = "AWS records a role's use only in the Regions it lists as tracking it"
	switch r.Status {
	case regionsNotRead:
		return "Which Regions this account has enabled was not read, and " + only
	case regionsRefused:
		return "AWS refused " + regionsCall + ", which says which Regions this account has enabled, and " + only
	case regionsNotWhole:
		return "The list of this account's Regions cannot be relied on: " + r.NotWhole
	}
	not := notTracked(r.Enabled, start)
	if len(not) == 0 {
		return ""
	}
	which := "which AWS does not list as tracking a role's use"
	if start != nil {
		which += " from " + start.date() + " on"
	}
	return "This account has enabled " + prose(not) + ", " + which
}

// leftOut are the Regions disabled now that AWS did not track from start
// on, in byte order: each may have been enabled then, and a role used there
// may have left no record. It is asked only of Regions with nothing in the
// way (untracked), so of a list that lacks none AWS documents (ofTheRegions).
func (r *Regions) leftOut(start Instant) []string { return notTracked(r.Disabled, &start) }

// leftOutWords say what the Regions of names (Regions.leftOut) leave open
// of a role said unused, after a sentence that names the 90 days; "" where
// there are none.
func leftOutWords(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return " A use in " + names[0] + " may have left no record, since AWS does not list that Region as tracked for all of those 90 days." +
			" The Region is disabled now, and whether it was enabled then was not read."
	}
	return " A use in these " + strconv.Itoa(len(names)) + " Regions may have left no record, since AWS does not list them as tracked for all of those 90 days: " + prose(names) +
		". They are disabled now, and whether they were enabled then was not read."
}

// notTracked are the Regions of names AWS did not track from start on.
func notTracked(names []string, start *Instant) []string {
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return tracked(name, start) })
}

// recordedRegion is one Region as the bundle carries account:ListRegions's
// answer, its members named as ListRegions names them.
type recordedRegion struct {
	RegionName      *string `json:"RegionName"`
	RegionOptStatus *string `json:"RegionOptStatus"`
}

// regionFacts are what bears on whether a bundle's list of Regions is the
// account's whole one: the Regions listed, the Regions AWS recorded a role of
// the bundle used in, in byte order and each once.
type regionFacts struct {
	*Regions
	usedIn []string
}

// lacks are the Regions of names that the list does not hold.
func (l *regionFacts) lacks(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool {
		_, enabled := slices.BinarySearch(l.Enabled, name)
		return enabled || l.isDisabled(name)
	})
}

// isDisabled reports whether the list holds the Region name as disabled.
func (r *Regions) isDisabled(name string) bool {
	_, disabled := slices.BinarySearch(r.Disabled, name)
	return disabled
}

// each is the Regions of names in words, few of them, followed by one where
// there is one and by more where there are more; "" where there are none.
func each(names []string, one, more string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0] + one
	}
	return few(names) + more
}

// ofTheRegions is the list of the account's Regions against what AWS
// documents of them and the Regions uses were recorded in: everything that shows that the list is not the account's
// whole one, in words, for every role, and "" where nothing does.
func (l *regionFacts) ofTheRegions() string {
	unknown := ""
	always, others := documented(l.Partition, true), documented(l.Partition, false)
	if always == nil {
		unknown = "which Regions partition " + l.Partition + " has is not known"
	}
	is := "every account of partition " + l.Partition + " has"
	if l.Partition == partitionAWS {
		is = "AWS enables by default and no account can disable"
	}
	off := slices.DeleteFunc(slices.Clone(always), func(name string) bool { return !l.isDisabled(name) })
	foreign := slices.DeleteFunc(slices.Concat(l.Enabled, l.Disabled), func(name string) bool { return mayHold(l.Partition, name) })
	eval.SortOrdered(foreign)
	// one AWS documents is named above as missing, whether used in or not
	used := slices.DeleteFunc(l.lacks(l.usedIn), func(name string) bool { return slices.Contains(always, name) || slices.Contains(others, name) })
	why := []string{
		unknown,
		each(l.lacks(always), " is missing, a Region "+is, " are missing, Regions "+is),
		each(l.lacks(others), " is missing, a Region AWS lists for every account, enabled or not", " are missing, Regions AWS lists for every account, enabled or not"),
		each(off, " is given as disabled, a Region "+is, " are given as disabled, Regions "+is),
		each(foreign, " is listed, which is not a Region of this account's partition, "+l.Partition, " are listed, which are not Regions of this account's partition, "+l.Partition),
		each(used, " is missing, a Region AWS recorded a use in", " are missing, Regions AWS recorded a use in"),
	}
	return strings.Join(slices.DeleteFunc(why, func(wrong string) bool { return wrong == "" }), "; ")
}

// holdTo holds the Regions to what AWS documents of them, to the uses
// recorded of every role of the bundle: they are not-whole where a list read
// contradicts one of them (ofTheRegions).
func (r *Regions) holdTo(roles []roleFacts) {
	if r.Status != regionsRead {
		return
	}
	l := &regionFacts{Regions: r}
	seen := map[string]bool{}
	recorded := func(region *string) {
		if region != nil && !seen[*region] {
			seen[*region] = true
			l.usedIn = append(l.usedIn, *region)
		}
	}
	for i := range roles {
		f := &roles[i]
		if f.use != nil {
			recorded(f.use.Region)
		}
		for i := range f.services.used() {
			recorded(f.services.Used[i].Region)
		}
	}
	eval.SortOrdered(l.usedIn)
	if why := l.ofTheRegions(); why != "" {
		r.Status, r.NotWhole = regionsNotWhole, why
	}
}

// unrecordable says that AWS recorded a role used in region at a time it
// records no use there: region is of another partition than the account's, or
// AWS began to track it later (trackedSince), or does not list it, and it is
// disabled in the list. "" where it is none, and where region is nil. A Region
// AWS does not list that is not disabled is no such pair, since it is enabled,
// which untracked says, or missing from the list, which ofTheRegions does. with
// is what the role was used with, in words, for a service. The date a Region
// began is held to a day before it, since AWS gives no time zone.
func (r *Regions) unrecordable(region *string, at *Instant, with string) string {
	if region == nil {
		return ""
	}
	recorded := "AWS recorded this role used" + with + " in " + *region + " on " + at.second()
	if !mayHold(r.Partition, *region) {
		return recorded + ", and " + *region + " is not a Region of this account's partition, " + r.Partition + contradiction
	}
	since := trackedSince(*region)
	if since == "" && !r.isDisabled(*region) || since != "" && !at.before(dayBegan(since).add(-24)) {
		return ""
	}
	return recorded + ", and does not list that Region as tracking a role's use then" + contradiction
}

// few is names in prose, only the first three named where there are more,
// and the rest counted.
func few(names []string) string {
	const most = 3
	if len(names) <= most {
		return prose(names)
	}
	return strings.Join(names[:most], ", ") + " and " + strconv.Itoa(len(names)-most) + " more"
}

// regionsOf reads the Regions of a bundle of partition, refusing what the
// collector never writes: the list beside a refusal of account:ListRegions,
// a list with no Region the account may use (AWS enables some by default,
// and they cannot be disabled), a Region whose name is missing or not one,
// a Region twice, or an opt status missing or not a word of capitals and
// underscores, as AWS writes ENABLED_BY_DEFAULT. A status AWS adds later
// reads, as one the account may use. With no list, a refusal says the call
// was refused, and nothing says it was not read. A list that cannot be the
// account's whole one is no refusal of the bundle: once the roles are read it
// is held to them (holdTo), and nothing of last use is said from it.
func regionsOf(list *[]recordedRegion, partition string, refused []BundleRefusal) (*Regions, error) {
	r := &Regions{Partition: partition, Status: regionsRead, Enabled: []string{}}
	listed := slices.ContainsFunc(refused, func(r BundleRefusal) bool { return r.Call == regionsCall })
	switch {
	case list == nil && listed:
		r.Status = regionsRefused
		return r, nil
	case list == nil:
		r.Status = regionsNotRead
		return r, nil
	case listed:
		return nil, errorf.Errorf("this bundle's regions are listed beside a refusal of %s, so this bundle is not as cloudarq-collect wrote it", regionsCall)
	}
	if len(*list) > MaxRegions {
		return nil, errorf.Errorf("this bundle's regions list %d Regions, and AWS has fewer than %d, so this bundle is not as cloudarq-collect wrote it", len(*list), MaxRegions)
	}
	seen := map[string]bool{}
	for _, region := range *list {
		switch {
		case region.RegionName == nil || !aRegion(*region.RegionName):
			return nil, errorf.Errorf("this bundle's regions list a Region whose name is missing or not a Region's name, which %s never answers", regionsCall)
		case seen[*region.RegionName]:
			return nil, errorf.Errorf("this bundle's regions list %+q twice, which %s never answers", *region.RegionName, regionsCall)
		case region.RegionOptStatus == nil || !featureSet(*region.RegionOptStatus):
			return nil, errorf.Errorf("this bundle's regions list %+q with an opt status missing or not one AWS writes, a word of capitals and underscores such as ENABLED", *region.RegionName)
		}
		seen[*region.RegionName] = true
		if *region.RegionOptStatus == regionDisabled {
			r.Disabled = append(r.Disabled, *region.RegionName)
		} else {
			r.Enabled = append(r.Enabled, *region.RegionName)
		}
	}
	if len(r.Enabled) == 0 {
		return nil, errorf.Errorf("this bundle's regions list no Region the account may use, which %s never answers: AWS enables some Regions by default, and they cannot be disabled", regionsCall)
	}
	eval.SortOrdered(r.Enabled)
	eval.SortOrdered(r.Disabled)
	return r, nil
}
