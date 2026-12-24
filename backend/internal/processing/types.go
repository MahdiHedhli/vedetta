// Package processing owns the single event-processing contract used by every
// production ingestion adapter.
package processing

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/store"
	"github.com/vedetta-network/vedetta/backend/internal/threatintel"
)

type IngressEnvelope struct {
	Event      models.Event
	Origin     string
	SensorID   string
	ReceivedAt time.Time
	SourceMeta map[string]any

	// receivedAnswers is set by the processor when it shortens an event's answers.
	receivedAnswers []models.Observable
	// metadata is the event's decoded metadata, set when its limits are checked.
	metadata map[string]any
}

type ProcessRecordResult struct {
	EventID    string   `json:"event_id"`
	FindingIDs []string `json:"finding_ids"`
	Inserted   bool     `json:"inserted"`
	Duplicate  bool     `json:"duplicate"`
	// Rejected means that the event can never be stored as sent. It is a terminal
	// disposition, distinct from Err, which a sender may retry.
	Rejected     bool   `json:"rejected"`
	RejectReason string `json:"reject_reason,omitempty"`
	// TruncatedFields names what was shortened to its limit before storage.
	TruncatedFields []string `json:"truncated_fields,omitempty"`
	Err             error    `json:"-"`
}

// Reasons an event or a whole request is refused.
const (
	RejectDomainTooLong        = "domain_too_long"
	RejectFieldTooLong         = "field_too_long"
	RejectMetadataTooLarge     = "metadata_too_large"
	RejectMissingClient        = "missing_client"
	RejectMissingDomain        = "missing_domain"
	RejectUnsupportedEventType = "unsupported_event_type"
	RejectMissingEventIdentity = "missing_event_identity"
	RejectMalformedRecord      = "malformed_record"
	RejectRequestTooLarge      = "request_too_large"
)

// BatchAccounting gives every received record exactly one disposition:
// Received = Inserted + Duplicates + Rejected + Merged + Failed. Truncated
// counts stored events that were shortened and is not part of that sum.
type BatchAccounting struct {
	Received, Inserted, Duplicates, Rejected, Merged, Failed, Truncated int

	RejectReasons    map[string]int
	LastRejectReason string
	FirstError       error
}

// AccountResults summarizes ProcessBatch results. Every ingestion adapter should
// use it, so that a rejected event is never mistaken for a retryable failure.
func AccountResults(results []ProcessRecordResult) BatchAccounting {
	accounting := BatchAccounting{Received: len(results)}
	for _, result := range results {
		switch {
		case result.Err != nil:
			accounting.fail(result.Err)
		case result.Rejected:
			accounting.Reject(result.RejectReason, 1)
		case result.Duplicate:
			accounting.Duplicates++
		case result.Inserted:
			accounting.Inserted++
			if len(result.TruncatedFields) > 0 {
				accounting.Truncated++
			}
		default:
			accounting.fail(errors.New("processor returned no disposition"))
		}
	}
	return accounting
}

func (a *BatchAccounting) fail(err error) {
	a.Failed++
	if a.FirstError == nil {
		a.FirstError = err
	}
}

// Reject gives count already received records a terminal disposition.
func (a *BatchAccounting) Reject(reason string, count int) {
	if count <= 0 {
		return
	}
	if a.RejectReasons == nil {
		a.RejectReasons = map[string]int{}
	}
	a.Rejected += count
	a.RejectReasons[reason] += count
	a.LastRejectReason = reason
}

// AddDispositions adds the outcome of records that a already counts as received.
func (a *BatchAccounting) AddDispositions(processed BatchAccounting) {
	a.Inserted += processed.Inserted
	a.Duplicates += processed.Duplicates
	a.Merged += processed.Merged
	a.Failed += processed.Failed
	a.Truncated += processed.Truncated
	for reason, count := range processed.RejectReasons {
		a.Reject(reason, count)
	}
	if processed.LastRejectReason != "" {
		a.LastRejectReason = processed.LastRejectReason
	}
	if a.FirstError == nil {
		a.FirstError = processed.FirstError
	}
}

// CounterDelta converts the accounting for store.DB.AddCollectionCounters.
func (a BatchAccounting) CounterDelta() store.CollectionCounterDelta {
	return store.CollectionCounterDelta{
		Received: int64(a.Received), Inserted: int64(a.Inserted), Duplicates: int64(a.Duplicates),
		Rejected: int64(a.Rejected), Merged: int64(a.Merged), Failed: int64(a.Failed),
		Truncated: int64(a.Truncated), LastRejectReason: a.LastRejectReason,
	}
}

// IdentityResolution is authoritative only when returned by the configured
// timestamp-aware resolver. Adapters cannot set these values directly.
type IdentityResolution struct {
	DeviceID   string
	Confidence float64
	Reason     string
	Evidence   json.RawMessage
}

type IdentityContext struct {
	Origin     string
	SensorID   string
	Segment    string
	ObservedAt time.Time
	SourceMeta map[string]any
}

type IdentityResolver interface {
	ResolveEventIdentity(context.Context, models.Event, IdentityContext) (IdentityResolution, error)
}

type IdentityResolverFunc func(context.Context, models.Event, IdentityContext) (IdentityResolution, error)

func (f IdentityResolverFunc) ResolveEventIdentity(ctx context.Context, event models.Event, in IdentityContext) (IdentityResolution, error) {
	return f(ctx, event, in)
}

type SuppressionInput struct {
	Event            models.Event
	DeviceID         string
	FallbackIdentity string
	Origin           string
	SensorID         string
	Evidence         []models.DetectionEvidence
	Observables      []models.Observable
}

type SuppressionDecision struct {
	// Suppressed is reserved for legacy event-wide rules. Typed finding rules are
	// recorded per evidence ID so one detector cannot hide an unrelated finding
	// emitted by the same raw event.
	Suppressed bool
	RuleID     string
	Reason     string
	Evidence   map[string]SuppressionMatch
}

type SuppressionMatch struct {
	RuleID string `json:"rule_id"`
	Reason string `json:"reason"`
}

type SuppressionEvaluator interface {
	EvaluateSuppression(context.Context, SuppressionInput) (SuppressionDecision, error)
}

type SuppressionEvaluatorFunc func(context.Context, SuppressionInput) (SuppressionDecision, error)

func (f SuppressionEvaluatorFunc) EvaluateSuppression(ctx context.Context, in SuppressionInput) (SuppressionDecision, error) {
	return f(ctx, in)
}

// EventEnricher is satisfied by dnsintel.Enricher and makes the processor easy
// to test with deterministic enrichers.
type EventEnricher interface {
	Enrich(*models.Event)
}

// TransactionalEventEnricher lets a stateful detector hold its mutation guard
// from checkpoint through durable persistence. The returned enrich function is
// the guarded variant; exactly one of commit or rollback must be called.
type TransactionalEventEnricher interface {
	BeginEventState(models.Event) (enrich func(*models.Event), commit func(), rollback func())
}

type ThreatLookup interface {
	Lookup(string) threatintel.LookupResult
}

// ThreatLookupAll is optional for compatibility, but production ThreatIntelDB
// implements it so one source cannot eclipse another source for the same IOC.
type ThreatLookupAll interface {
	LookupAll(string) []threatintel.LookupResult
}

type SourceHasher interface {
	SourceHash(context.Context, string) (string, error)
}

type SourceHasherFunc func(context.Context, string) (string, error)

func (f SourceHasherFunc) SourceHash(ctx context.Context, value string) (string, error) {
	return f(ctx, value)
}

// DeviceContext is a privacy-bounded, Core-owned projection used for scoring
// explanations. It intentionally excludes IP, MAC, hostname, notes, and other
// sensitive identity values.
type DeviceContext struct {
	DeviceID           string    `json:"device_id,omitempty"`
	Vendor             string    `json:"vendor,omitempty"`
	DeviceType         string    `json:"device_type,omitempty"`
	Model              string    `json:"model,omitempty"`
	Segment            string    `json:"segment,omitempty"`
	RiskCategory       string    `json:"risk_category,omitempty"`
	RiskModel          string    `json:"risk_model,omitempty"`
	EOLRisk            bool      `json:"eol_risk"`
	FirstSeen          time.Time `json:"first_seen,omitempty"`
	IsNew              bool      `json:"is_new"`
	IsVeryNew          bool      `json:"is_very_new"`
	IdentityConfidence float64   `json:"identity_confidence"`
	IdentityStatus     string    `json:"identity_status,omitempty"`
}

type DeviceContextResolver interface {
	ResolveDeviceContext(context.Context, string, time.Time) (DeviceContext, error)
}

type DeviceContextResolverFunc func(context.Context, string, time.Time) (DeviceContext, error)

func (f DeviceContextResolverFunc) ResolveDeviceContext(ctx context.Context, deviceID string, observedAt time.Time) (DeviceContext, error) {
	return f(ctx, deviceID, observedAt)
}
