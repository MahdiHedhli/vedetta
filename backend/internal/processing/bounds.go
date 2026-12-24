package processing

import (
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// Per-event limits, in bytes unless they count items. A value that identifies or
// classifies an event is rejected over its limit, because a shortened one would
// be a different value. Lists and raw log text are shortened instead: the event
// is still useful without the rest. They are shortened further when their encoding
// takes the metadata over its own limit.
const (
	// MaxDomainBytes applies to the text received. A name has at most 253 bytes on
	// the wire, but one that is not UTF-8 arrives as U+FFFD (3 bytes) or as a "\DDD"
	// escape (4 bytes), so a legal name can be up to 1012 bytes of text.
	MaxDomainBytes        = 1024
	MaxScalarBytes        = 64
	MaxProcessBytes       = 256
	MaxAnswers            = 32
	MaxAnswerBytes        = 255
	MaxAnswerRecords      = 16
	MaxTags               = 32
	MaxTagBytes           = 64
	MaxRawLogBytes        = 8 << 10
	MaxEventMetadataBytes = 64 << 10

	// maxMatchedAnswers is how many different answers of one event are looked up in
	// threat intelligence, stored or not.
	maxMatchedAnswers = 1024
)

// BoundResult says what BoundEvent did to one event.
type BoundResult struct {
	RejectReason string   // empty when the event is within limits
	Truncated    []string // fields that were shortened

	// received holds the observables of answers that were shortened, taken from
	// what the source sent.
	received []models.Observable
	// metadata is what event.Metadata decodes to, or nil when that is empty.
	metadata map[string]any
}

// BoundEvent enforces the per-event limits on untrusted input. It shortens event
// in place; when it returns a reason, the event must not be stored.
func BoundEvent(event *models.Event) BoundResult {
	if reason := CheckEventScalars(*event); reason != "" {
		return BoundResult{RejectReason: reason}
	}
	var truncated []string
	var received []models.Observable
	var metadata map[string]any
	if tags, cut := boundStrings(event.Tags, MaxTags, MaxTagBytes); cut {
		event.Tags = tags
		truncated = append(truncated, "tags")
	}
	// The resolved value is the first answer, so it follows the answer limit.
	if value, cut := truncateUTF8(event.ResolvedIP, MaxAnswerBytes); cut {
		event.ResolvedIP = value
		truncated = append(truncated, "resolved_ip")
	}
	// Core discards these caller-supplied verdicts but keeps them as source audit
	// material, so they count toward the same allowance as the metadata.
	budget := MaxEventMetadataBytes - (len(event.ThreatDesc) + len(event.DeviceVendor) + len(event.MatchedIndicator) +
		len(event.MatchType) + len(event.AckReason) + len(event.DeviceID) + len(event.IdentityReason) +
		len(event.IdentityEvidence) + len(event.Origin) + len(event.SensorID) + len(event.Disposition) +
		len(event.SuppressionRuleID) + len(event.Outcome))
	if budget < 0 {
		return BoundResult{RejectReason: RejectMetadataTooLarge}
	}
	if strings.TrimSpace(event.Metadata) != "" {
		metadata = decodeObject(event.Metadata)
		if process, ok := metadata["process"].(string); ok && len(process) > MaxProcessBytes {
			return BoundResult{RejectReason: RejectFieldTooLong}
		}
		answers, records := metadata["dns_answers"], metadata["dns_answer_records"]
		fields := boundMetadata(metadata)
		if len(fields) > 0 || len(event.Metadata) > budget {
			event.Metadata, fields = fitMetadata(metadata, fields, budget)
			truncated = append(truncated, fields...)
		}
		if metadata[answersCutKey] == true && len(fields) > 0 {
			received = answerObservables(*event, answers, records)
		}
	}
	if len(event.Metadata) > budget {
		return BoundResult{RejectReason: RejectMetadataTooLarge}
	}
	return BoundResult{Truncated: truncated, received: received, metadata: metadata}
}

// CheckEventScalars reports why an event's identifying fields are unusable, or
// "". It parses nothing, so adapters can call it before any other work.
func CheckEventScalars(event models.Event) string {
	if len(strings.TrimSuffix(strings.TrimSpace(event.Domain), ".")) > MaxDomainBytes {
		return RejectDomainTooLong
	}
	for _, value := range []string{
		event.EventType, event.SourceIP, event.ServerIP, event.QueryType,
		event.Geo, event.NetworkSegment, event.DNSSource,
	} {
		if len(value) > MaxScalarBytes {
			return RejectFieldTooLong
		}
	}
	// Times outside this range cannot be represented in RFC 3339.
	if year := event.Timestamp.UTC().Year(); year < 1 || year > 9999 {
		return RejectMalformedRecord
	}
	return ""
}

// applyIngressBounds is the processor's enforcement point for every adapter.
func applyIngressBounds(event *models.Event, envelope *IngressEnvelope, result *ProcessRecordResult) bool {
	bound := BoundEvent(event)
	if bound.RejectReason != "" {
		result.Rejected = true
		result.RejectReason = bound.RejectReason
		return false
	}
	envelope.receivedAnswers, envelope.metadata = bound.received, bound.metadata
	if len(bound.Truncated) > 0 {
		result.TruncatedFields = bound.Truncated
		// The caller owns its map; record the marker in a copy.
		meta := maps.Clone(envelope.SourceMeta)
		if meta == nil {
			meta = map[string]any{}
		}
		meta["truncated_fields"] = bound.Truncated
		envelope.SourceMeta = meta
	}
	return true
}

// answersCutKey marks stored answers as incomplete, whoever shortened them.
const answersCutKey = "dns_answers_truncated"

// fitMetadata encodes metadata and, while that is over budget, shortens the fields
// that are lists or log text, the least needed first. It adds their names to
// truncated. The result is still over budget when the rest alone is too large.
func fitMetadata(metadata map[string]any, truncated []string, budget int) (string, []string) {
	encoded := marshalStableObject(metadata)
	for _, key := range []string{"dns_answer_records", "dns_original_answers", "dns_answers", "raw_log"} {
		if len(encoded) <= budget {
			break
		}
		value, present := metadata[key]
		if !present {
			continue
		}
		excess := len(encoded) - budget
		if key == "dns_answer_records" || key == "dns_answers" {
			metadata[answersCutKey] = true
			excess += len(`,"` + answersCutKey + `":true`)
		}
		if value = shortenBy(value, excess); value != nil {
			metadata[key] = value
		} else {
			delete(metadata, key)
		}
		truncated = appendUniqueString(truncated, key)
		encoded = marshalStableObject(metadata)
	}
	return encoded, truncated
}

// shortenBy removes at least excess bytes from the encoding of a list or a string,
// taken from its end. It returns nil when nothing would be left.
func shortenBy(value any, excess int) any {
	switch value := value.(type) {
	case []any:
		kept := len(value)
		for excess > 0 && kept > 0 {
			kept--
			excess -= encodedSize(value[kept]) + 1
		}
		if kept > 0 {
			return value[:kept]
		}
	case string:
		target := encodedSize(value) - excess
		for value != "" && encodedSize(value) > target {
			value, _ = truncateUTF8(value, len(value)/2)
		}
		if value != "" {
			return value
		}
	}
	return nil
}

// boundMetadata shortens known list and log fields and names them. It replaces the
// lists it shortens, so the caller can still read the received ones.
func boundMetadata(metadata map[string]any) []string {
	var truncated []string
	for _, key := range []string{"dns_answers", "dns_original_answers"} {
		if value, cut := boundAnswers(metadata[key]); cut {
			metadata[key] = value
			truncated = append(truncated, key)
		}
	}
	if records, ok := metadata["dns_answer_records"].([]any); ok {
		cut := len(records) > MaxAnswerRecords
		if cut {
			records = records[:MaxAnswerRecords]
		}
		records = slices.Clone(records)
		for i, item := range records {
			record, ok := item.(map[string]any)
			if !ok {
				continue
			}
			record = maps.Clone(record)
			long := boundStringKey(record, "data", MaxAnswerBytes)
			long = boundStringKey(record, "type", MaxScalarBytes) || long
			if long {
				records[i] = record
				cut = true
			}
		}
		if cut {
			metadata["dns_answer_records"] = records
			truncated = append(truncated, "dns_answer_records")
		}
	}
	if slices.Contains(truncated, "dns_answers") || slices.Contains(truncated, "dns_answer_records") {
		metadata[answersCutKey] = true
	}
	if boundStringKey(metadata, "raw_log", MaxRawLogBytes) {
		truncated = append(truncated, "raw_log")
	}
	return truncated
}

func boundAnswers(value any) (any, bool) {
	switch value := value.(type) {
	case string:
		return truncateUTF8(value, MaxAnswerBytes)
	case []any:
		cut := len(value) > MaxAnswers
		if cut {
			value = value[:MaxAnswers]
		}
		value = slices.Clone(value)
		for i, item := range value {
			if text, ok := item.(string); ok {
				if short, shortened := truncateUTF8(text, MaxAnswerBytes); shortened {
					value[i] = short
					cut = true
				}
			}
		}
		return value, cut
	default:
		return value, false
	}
}

func boundStringKey(object map[string]any, key string, limit int) bool {
	text, ok := object[key].(string)
	if !ok {
		return false
	}
	short, cut := truncateUTF8(text, limit)
	if cut {
		object[key] = short
	}
	return cut
}

// boundStrings copies before shortening, so a caller's slice is never modified.
func boundStrings(values []string, maxItems, maxBytes int) ([]string, bool) {
	cut := len(values) > maxItems
	if cut {
		values = values[:maxItems]
	}
	out := make([]string, len(values))
	for i, value := range values {
		short, shortened := truncateUTF8(value, maxBytes)
		out[i] = short
		cut = cut || shortened
	}
	return out, cut
}

// truncateUTF8 cuts value to at most limit bytes without splitting a rune.
func truncateUTF8(value string, limit int) (string, bool) {
	if len(value) <= limit {
		return value, false
	}
	cut := limit
	// A rune start is at most UTFMax-1 bytes back unless value is not UTF-8.
	for cut > 0 && limit-cut < utf8.UTFMax-1 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	if !utf8.RuneStart(value[cut]) {
		cut = limit
	}
	return strings.Clone(value[:cut]), true
}
