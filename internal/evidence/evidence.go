// Package evidence defines the provenance record a grant carries: the call
// or the read that produced it, with the response verbatim.
//
// The rule it enforces: a statement about a system that no response
// supports is a defect, not an answer. Nothing in this repository calls a
// cloud API. Where a comment says collector, it means any program that
// reads cloud APIs and builds these records; the readers here build them
// for the documents they are handed.
package evidence

import (
	"encoding/json"
	"time"

	"github.com/CloudArq-net/cloudarq/internal/evidence/sha256"
)

// Status is a first-class outcome, not an error channel.
//
// StatusDenied in particular is a FACT, not an absence. A reader that reports
// "no external principals" because a call was refused is worse than one that
// reports nothing at all.
type Status string

const (
	StatusOK            Status = "ok"
	StatusDenied        Status = "denied"
	StatusThrottled     Status = "throttled"
	StatusUnsupported   Status = "unsupported"
	StatusNotConfigured Status = "not_configured"
)

// Conclusive reports whether this record can support an answer. Anything else
// must surface as Unknown in the evaluator, never as a clean result.
func (s Status) Conclusive() bool { return s == StatusOK || s == StatusNotConfigured }

// Record is one API call and its verbatim response.
//
// Bytes is never re-marshalled. Round-tripping through a decoder destroys
// evidence -- notably duplicate condition keys, of which Terraform's
// jsonencode keeps the last before any provider sees the policy
// (testdata/terraform/01-aws-plan). The user's source of truth and the
// deployed bytes can disagree, and only the bytes settle it.
type Record struct {
	API       string          `json:"api"`
	Params    string          `json:"params"` // canonical JSON, sorted keys
	Status    Status          `json:"status"`
	Bytes     json.RawMessage `json:"bytes,omitempty"`
	SHA256    string          `json:"sha256"`
	FetchedAt time.Time       `json:"fetched_at"` // deliberately NOT part of any hash
}

// New builds a Record and seals its digest.
func New(api, params string, status Status, body []byte, at time.Time) Record {
	sum := sha256.Sum256(body)
	return Record{
		API:       api,
		Params:    params,
		Status:    status,
		Bytes:     json.RawMessage(body),
		SHA256:    hex(sum[:]),
		FetchedAt: at,
	}
}

const hexdigits = "0123456789abcdef"

func hex(b []byte) string {
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexdigits[c>>4]
		out[i*2+1] = hexdigits[c&0x0f]
	}
	return string(out)
}
