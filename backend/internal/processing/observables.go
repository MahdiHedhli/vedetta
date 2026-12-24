package processing

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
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
		for _, value := range serviceBindingValues(meta["dns_answer_records"]) {
			if normalizeObservable(ObservableDomain, value) != domain {
				addAnswer(value)
			}
		}
	}

	seen := make(map[string]struct{}, len(values))
	out := make([]models.Observable, 0, len(values))
	for _, observable := range values {
		key := observable.Type + "\x00" + observable.Value
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, observable)
	}
	return out
}

// serviceBindingValues returns the targets and address hints of the SVCB and HTTPS
// records in a dns_answer_records list. A response can consist of these alone, and
// then they are the only sign of where the client was sent. Anything that does not
// have the expected form is skipped.
func serviceBindingValues(value any) []string {
	records, _ := value.([]any)
	var out []string
	for _, item := range records[:min(len(records), MaxAnswerRecords)] {
		record, _ := item.(map[string]any)
		kind, _ := record["type"].(string)
		data, _ := record["data"].(string)
		if strings.EqualFold(kind, "HTTPS") || strings.EqualFold(kind, "SVCB") {
			out = append(out, parseServiceBinding(data)...)
		}
	}
	return out
}

// parseServiceBinding reads "priority target key=value ...", where a list value is
// separated by commas and may be quoted.
func parseServiceBinding(data string) []string {
	data, _ = truncateUTF8(data, MaxAnswerBytes)
	if len(data) > MaxAnswerBytes-utf8.UTFMax {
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
