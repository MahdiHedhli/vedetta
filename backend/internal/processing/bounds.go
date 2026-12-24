package processing

import (
	"maps"
	"strings"
	"unicode/utf8"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// Per-event limits, in bytes unless they count items. A value that identifies or
// classifies an event is rejected over its limit, because a shortened one would
// be a different value. Lists and raw log text are shortened instead: the event
// is still useful without the rest.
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
)

// BoundResult says what BoundEvent did to one event.
type BoundResult struct {
	RejectReason string   // empty when the event is within limits
	Truncated    []string // fields that were shortened
}

// BoundEvent enforces the per-event limits on untrusted input. It shortens event
// in place; when it returns a reason, the event must not be stored.
func BoundEvent(event *models.Event) BoundResult {
	if reason := CheckEventScalars(*event); reason != "" {
		return BoundResult{RejectReason: reason}
	}
	var truncated []string
	if tags, cut := boundStrings(event.Tags, MaxTags, MaxTagBytes); cut {
		event.Tags = tags
		truncated = append(truncated, "tags")
	}
	// The resolved value is the first answer, so it follows the answer limit.
	if value, cut := truncateUTF8(event.ResolvedIP, MaxAnswerBytes); cut {
		event.ResolvedIP = value
		truncated = append(truncated, "resolved_ip")
	}
	if strings.TrimSpace(event.Metadata) != "" {
		metadata := decodeObject(event.Metadata)
		if process, ok := metadata["process"].(string); ok && len(process) > MaxProcessBytes {
			return BoundResult{RejectReason: RejectFieldTooLong}
		}
		if fields := boundMetadata(metadata); len(fields) > 0 {
			event.Metadata = marshalStableObject(metadata)
			truncated = append(truncated, fields...)
		}
	}
	// Core discards these caller-supplied verdicts but keeps them as source audit
	// material, so they count toward the same allowance.
	size := len(event.Metadata) + len(event.ThreatDesc) + len(event.DeviceVendor) + len(event.MatchedIndicator) +
		len(event.MatchType) + len(event.AckReason) + len(event.DeviceID) + len(event.IdentityReason) +
		len(event.IdentityEvidence) + len(event.Origin) + len(event.SensorID) + len(event.Disposition) +
		len(event.SuppressionRuleID) + len(event.Outcome)
	if size > MaxEventMetadataBytes {
		return BoundResult{RejectReason: RejectMetadataTooLarge}
	}
	return BoundResult{Truncated: truncated}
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

// boundMetadata shortens known list and log fields in place and names them.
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
			metadata["dns_answer_records"] = records
		}
		for _, item := range records {
			record, ok := item.(map[string]any)
			if !ok {
				continue
			}
			cut = boundStringKey(record, "data", MaxAnswerBytes) || cut
			cut = boundStringKey(record, "type", MaxScalarBytes) || cut
		}
		if cut {
			truncated = append(truncated, "dns_answer_records")
		}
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
