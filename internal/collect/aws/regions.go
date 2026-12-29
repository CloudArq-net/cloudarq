package aws

import (
	"context"
	"fmt"
	"slices"
)

// RegionLister answers which Regions the account has, each with its opt
// status, as account:ListRegions answers them through every page of its
// answer, and an error as the SDK gives AWS's refusal, or the words of a
// call never answered. AWS records a role's use only in the Regions it
// tracks, so the Regions the account may use decide whether a role's
// record can say it went unused.
type RegionLister interface {
	ListRegions(ctx context.Context) ([]Region, error)
}

// regionsCall is the call the Regions are read with, as the bundle names it.
const regionsCall = "account:ListRegions"

// mostRegions is the most Regions the engine reads of a bundle, its own
// MaxRegions (internal/report/regions.go).
const mostRegions = 100

// regions asks Reader.Regions which Regions the account has, and keeps
// every one it answers, in the order answered, as "regions". A refusal, or
// an answer AWS never gives, with no Region, since every account has the
// Regions AWS enables by default, or with more than AWS can have, is a line in
// refused, and the bundle carries no regions, which a reader takes for not
// read.
func (r Reader) regions(ctx context.Context, bundle *Bundle) {
	if r.Regions == nil {
		return
	}
	r.explain(regionsCall, "which Regions the account has enabled, since AWS records a role's use only in the Regions it tracks")
	regions, err := r.Regions.ListRegions(ctx)
	switch {
	case err != nil:
		bundle.Refused = append(bundle.Refused, refusal(regionsCall, err))
	case len(regions) == 0:
		bundle.Refused = append(bundle.Refused, Refused{Call: regionsCall, Code: unanswered, Message: "AWS answered without a Region"})
	case len(regions) > mostRegions:
		bundle.Refused = append(bundle.Refused, Refused{Call: regionsCall, Code: unanswered, Message: fmt.Sprintf("AWS answered %d Regions, more than it can have", len(regions))})
	default:
		kept := slices.Clone(regions)
		bundle.Regions = &kept
	}
}
