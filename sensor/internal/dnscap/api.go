package dnscap

// DNSPushRequest is the request body for POST /api/v1/sensor/dns
type DNSPushRequest struct {
	SensorID string     `json:"sensor_id"`
	Queries  []DNSQuery `json:"queries"`
}

// AnswerRecord is one decoded resource record from a response. Data is printable
// ASCII presentation text: unprintable wire bytes are escaped as \DDD.
type AnswerRecord struct {
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

// DNSQuery represents a DNS query being pushed from sensor to core.
type DNSQuery struct {
	ObservationID string   `json:"observation_id,omitempty"` // opaque occurrence boundary, retained across retries
	Timestamp     int64    `json:"timestamp"`                // Unix timestamp in milliseconds (for sub-second precision)
	Domain        string   `json:"domain"`
	QueryType     string   `json:"query_type"` // A, AAAA, MX, etc.
	ClientIP      string   `json:"client_ip"`
	ResponseIP    string   `json:"response_ip,omitempty"`
	ServerIP      string   `json:"server_ip,omitempty"` // which DNS server was queried
	Direction     string   `json:"direction,omitempty"` // query or response; enables answerless response pairing
	RCode         string   `json:"response_code,omitempty"`
	Blocked       bool     `json:"blocked"`
	Source        string   `json:"source"`            // "passive_capture", "embedded_resolver", etc.
	Answers       []string `json:"answers,omitempty"` // resolved IPs or names from answers (for actionability / destination info)
	// AnswerRecords and AnswersTruncated are optional context that older Cores ignore.
	AnswerRecords    []AnswerRecord `json:"answer_records,omitempty"`
	AnswersTruncated bool           `json:"answers_truncated,omitempty"` // an answer or part of one was omitted
	Process          string         `json:"process,omitempty"`           // originating process hint (empty for network capture; populated by host-local sensor modes)
}

// DNSPushResponse is the response from POST /api/v1/sensor/dns
type DNSPushResponse struct {
	Accepted int `json:"accepted"`
}
