package processing

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

const (
	ObservableDomain          = "domain"
	ObservableDestinationIP   = "destination_ip"
	ObservableCNAME           = "cname"
	ObservableURL             = "url"
	ObservableDestinationPort = "destination_port"
	ObservableProtocol        = "protocol"
)

// ExtractObservables returns every observable actually present in the event,
// including every DNS answer rather than only Event.ResolvedIP. Threat intelligence
// and suppression use them; the DNS detectors look at the event itself.
func ExtractObservables(event models.Event) []models.Observable {
	meta := decodeObject(event.Metadata)
	values := make([]models.Observable, 0, 8)
	add := func(kind, value string) {
		value = normalizeObservable(kind, value)
		if value != "" {
			values = append(values, models.Observable{Type: kind, Value: value})
		}
	}

	add(ObservableDomain, event.Domain)
	addAnswer := func(value string) {
		if net.ParseIP(strings.TrimSpace(value)) != nil {
			add(ObservableDestinationIP, value)
		} else {
			add(ObservableCNAME, value)
		}
	}
	if event.ResolvedIP != "" {
		addAnswer(event.ResolvedIP)
	}
	for _, value := range stringValues(meta["dns_answers"]) {
		addAnswer(value)
	}
	for _, key := range []string{"dst_ip", "destination_ip"} {
		if value, ok := meta[key].(string); ok {
			add(ObservableDestinationIP, value)
		}
	}
	for _, key := range []string{"url", "request_url"} {
		if value, ok := meta[key].(string); ok {
			add(ObservableURL, value)
		}
	}
	for _, key := range []string{"dst_port", "destination_port"} {
		if value := scalarString(meta[key]); value != "" {
			add(ObservableDestinationPort, value)
		}
	}
	if value, ok := meta["protocol"].(string); ok {
		add(ObservableProtocol, value)
	}

	// Last, so that nothing the event states directly is displaced. Other event
	// types may carry the same key, but only a DNS response gives it this meaning.
	if event.EventType == "dns_query" {
		domain := normalizeObservable(ObservableDomain, event.Domain)
		for _, value := range answerRecordValues(meta["dns_answer_records"], false) {
			if normalizeObservable(ObservableDomain, value) != domain {
				addAnswer(value)
			}
		}
	}

	return uniqueObservables(values, len(values))
}

// uniqueObservables returns the first limit different observables.
func uniqueObservables(values []models.Observable, limit int) []models.Observable {
	seen := make(map[models.Observable]struct{}, min(len(values), limit))
	out := make([]models.Observable, 0, min(len(values), limit))
	for _, observable := range values {
		if len(out) == limit {
			break
		}
		if _, ok := seen[observable]; ok {
			continue
		}
		seen[observable] = struct{}{}
		out = append(out, observable)
	}
	return out
}

// answerObservables returns what the answers and records of a DNS event refer to,
// as received. The size of the request bounds the input.
func answerObservables(event models.Event, answers, records any) []models.Observable {
	received := stringValues(answers)
	if event.EventType == "dns_query" {
		received = append(received, answerRecordValues(records, true)...)
	}
	domain := normalizeObservable(ObservableDomain, event.Domain)
	values := make([]models.Observable, 0, len(received))
	for _, value := range received {
		if len(value) > MaxDomainBytes {
			continue // neither an address nor a name
		}
		kind := ObservableCNAME
		if net.ParseIP(strings.TrimSpace(value)) != nil {
			kind = ObservableDestinationIP
		}
		if value = normalizeObservable(kind, value); value != "" && value != domain {
			values = append(values, models.Observable{Type: kind, Value: value})
		}
	}
	return uniqueObservables(values, maxMatchedAnswers)
}

// eventObservables returns the event's observables and, if its answers were
// shortened, those among the received ones that threat intelligence lists. It adds
// at most as many as can be stored, because each match costs database work.
func (processor *Processor) eventObservables(event models.Event, envelope IngressEnvelope, now time.Time) []models.Observable {
	out := ExtractObservables(event)
	limit := len(out) + MaxAnswers
	for _, observable := range envelope.receivedAnswers {
		if len(out) == limit {
			break
		}
		if slices.Contains(out, observable) {
			continue
		}
		if len(threatIntelEvidence(processor.threats, event, []models.Observable{observable}, now)) > 0 {
			out = append(out, observable)
		}
	}
	return out
}

// answerRecordValues returns what a dns_answer_records list refers to: the addresses
// of A and AAAA records, which a sensor may report only here, and the targets and
// address hints of SVCB and HTTPS records. A response can consist of these alone,
// and then they are the only sign of where the client was sent. Anything that does not
// have the expected form is skipped. Unless asReceived is set, only what the storage
// limits allow is read.
func answerRecordValues(value any, asReceived bool) []string {
	records, _ := value.([]any)
	if !asReceived {
		records = records[:min(len(records), MaxAnswerRecords)]
	}
	var out []string
	for _, item := range records {
		record, _ := item.(map[string]any)
		kind, _ := record["type"].(string)
		data, _ := record["data"].(string)
		switch strings.ToUpper(kind) {
		case "A", "AAAA":
			if net.ParseIP(data) != nil {
				out = append(out, data)
			}
		case "HTTPS", "SVCB":
			if !asReceived {
				data, _ = truncateUTF8(data, MaxAnswerBytes)
			}
			out = append(out, parseServiceBinding(data)...)
		}
	}
	return out
}

// parseServiceBinding reads "priority target key=value ...", where a list value is
// separated by commas and may be quoted.
func parseServiceBinding(data string) []string {
	if len(data) > MaxAnswerBytes-utf8.UTFMax && len(data) <= MaxAnswerBytes {
		// The text was probably cut here or at the source, and the start of an
		// address can be another valid address. Keep only complete values.
		data = data[:max(strings.LastIndexAny(data, " ,"), 0)]
	}
	fields := strings.Fields(data)
	if len(fields) < 2 {
		return nil
	}
	if _, err := strconv.ParseUint(fields[0], 10, 16); err != nil {
		return nil
	}
	var out []string
	if target := strings.TrimSuffix(fields[1], "."); target != "" && len(target) <= MaxDomainBytes {
		out = append(out, target)
	}
	for _, field := range fields[2:] {
		key, list, _ := strings.Cut(field, "=")
		if key != "ipv4hint" && key != "ipv6hint" {
			continue
		}
		for _, hint := range strings.Split(strings.Trim(list, `"`), ",") {
			if net.ParseIP(hint) != nil && strings.Contains(hint, ":") == (key == "ipv6hint") {
				out = append(out, hint)
			}
		}
	}
	return out
}

func normalizeObservable(kind, value string) string {
	value = strings.TrimSpace(value)
	switch kind {
	case ObservableDomain, ObservableCNAME:
		return strings.TrimSuffix(strings.ToLower(value), ".")
	case ObservableDestinationIP:
		if ip := net.ParseIP(value); ip != nil {
			return ip.String()
		}
		return ""
	case ObservableProtocol:
		return strings.ToLower(value)
	case ObservableDestinationPort:
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return ""
		}
		return strconv.Itoa(port)
	case ObservableURL:
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return ""
		}
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		parsed.Host = strings.ToLower(parsed.Host)
		return parsed.String()
	default:
		return value
	}
}

func stringValues(value any) []string {
	switch values := value.(type) {
	case []any:
		out := make([]string, 0, len(values))
		for _, value := range values {
			if str, ok := value.(string); ok {
				out = append(out, str)
			}
		}
		return out
	case []string:
		return append([]string(nil), values...)
	case string:
		return []string{values}
	default:
		return nil
	}
}

func scalarString(value any) string {
	switch value := value.(type) {
	case string:
		return value
	case json.Number:
		return value.String()
	case float64:
		if value == float64(int(value)) {
			return strconv.Itoa(int(value))
		}
	case int:
		return strconv.Itoa(value)
	}
	return ""
}

func decodeObject(raw string) map[string]any {
	if strings.TrimSpace(raw) == "" {
		return map[string]any{}
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil || object == nil {
		return map[string]any{"unparsed_metadata": raw}
	}
	return object
}

func cloneObject(value map[string]any) map[string]any {
	b, _ := json.Marshal(value)
	var cloned map[string]any
	_ = json.Unmarshal(b, &cloned)
	if cloned == nil {
		cloned = map[string]any{}
	}
	return cloned
}

func marshalStableObject(object map[string]any) string {
	// encoding/json sorts string map keys, making metadata deterministic for
	// tests and forensic comparisons.
	b, err := encodeJSON(object)
	if err != nil {
		return fmt.Sprintf(`{"metadata_error":%q}`, err.Error())
	}
	return string(b)
}

// encodeJSON leaves "<", ">" and "&" as they are. Metadata is stored as JSON, not
// embedded in HTML, and escaping them would count each as six bytes.
func encodeJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

// encodedSize is the length of value in JSON.
func encodedSize(value any) int {
	b, _ := encodeJSON(value)
	return len(b)
}

func sortedObservableCopy(values []models.Observable) []models.Observable {
	out := append([]models.Observable(nil), values...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Type == out[j].Type {
			return out[i].Value < out[j].Value
		}
		return out[i].Type < out[j].Type
	})
	return out
}

// PrimaryAnswer picks the answer that an adapter should put in Event.ResolvedIP, the
// single value that the rebinding and resolver-bypass detectors look at: the first
// address or, without one, the first answer. An alias usually comes before the address.
// Do not derive an event ID from the result, so that redelivered events keep theirs.
func PrimaryAnswer(answers []string) string {
	first := ""
	for _, answer := range answers {
		if net.ParseIP(strings.TrimSpace(answer)) != nil {
			return answer
		}
		if first == "" {
			first = answer
		}
	}
	return first
}
