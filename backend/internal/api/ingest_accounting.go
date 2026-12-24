package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/auth"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

const (
	maxIngestBodyBytes    = 10 << 20
	maxSensorDNSBodyBytes = 5 << 20
	maxSensorDNSQueries   = 5000
	maxHeartbeatBodyBytes = 4 << 10
	// maxHealthCounter keeps the sum of several reported totals exact in JSON.
	maxHealthCounter = uint64(1) << 50

	collectorSourceID = "collector"

	// counterWriteTimeout bounds the accounting write that follows processing.
	counterWriteTimeout = 2 * time.Second
)

var errBodyTooLarge = errors.New("request body is over the limit")

func sensorSourceID(sensorID string) string { return "sensor:" + sensorID }

// readLimitedBody reads one byte past limit, so an over-limit body is reported as
// such instead of being cut short and failing later as invalid JSON.
func readLimitedBody(body io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errBodyTooLarge
	}
	return raw, nil
}

// recordAccounting adds one delivery to its source's cumulative counters. It runs
// after events were committed, so a failure is only logged: an error response
// would make the sender redeliver records that Core already stored. A sender that
// hung up must not lose the accounting either, hence the detached context.
func (s *Server) recordAccounting(ctx context.Context, sourceID string, accounting processing.BatchAccounting) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), counterWriteTimeout)
	defer cancel()
	if err := s.DB.AddCollectionCounters(ctx, sourceID, accounting.CounterDelta(), time.Now().UTC()); err != nil {
		log.Printf("Record collection counters: %v", err)
	}
}

// markSensorError records that a delivery from a sensor brought nothing usable.
func (s *Server) markSensorError(ctx context.Context, sensorID, message string) {
	if err := s.DB.MarkCollectionError(ctx, sensorSourceID(sensorID), "sensor", "Sensor "+sensorID, message, time.Now().UTC()); err != nil {
		log.Printf("Mark sensor health error: %v", err)
	}
}

// refuseRequest counts a request whose records cannot be enumerated as a single
// record: rejected for the given reason or, when transport failed before the body
// arrived and there is no reason, failed.
func (s *Server) refuseRequest(ctx context.Context, sourceID, reason string) {
	accounting := processing.BatchAccounting{Received: 1}
	if reason == "" {
		accounting.Failed = 1
	} else {
		accounting.Reject(reason, 1)
	}
	s.recordAccounting(ctx, sourceID, accounting)
}

func rejectReasons(accounting processing.BatchAccounting) map[string]int {
	if accounting.RejectReasons == nil {
		return map[string]int{}
	}
	return accounting.RejectReasons
}

// --- /sensor/dns wire format ---

type sensorDNSRequest struct {
	SensorID string `json:"sensor_id"`
	// Queries are decoded one at a time so a malformed row cannot sink its batch.
	Queries []json.RawMessage `json:"queries"`
}

type sensorDNSQuery struct {
	ObservationID string   `json:"observation_id,omitempty"`
	Timestamp     int64    `json:"timestamp"` // unix millis or seconds (auto-detected for compat)
	Domain        string   `json:"domain"`
	QueryType     string   `json:"query_type"`
	ClientIP      string   `json:"client_ip"`
	ResponseIP    string   `json:"response_ip,omitempty"`
	ServerIP      string   `json:"server_ip,omitempty"`
	Direction     string   `json:"direction,omitempty"`
	RCode         string   `json:"response_code,omitempty"`
	Blocked       bool     `json:"blocked"`
	Source        string   `json:"source"`
	Answers       []string `json:"answers,omitempty"` // resolved destinations from sensor (for actionability)
	Process       string   `json:"process,omitempty"` // originating process hint (if sensor has local visibility)

	// AnswerRecords is typed context. Addresses, and the targets and address hints of
	// service bindings, are looked up in threat intelligence; no detector reads any of it.
	AnswerRecords    []dnsAnswerRecord `json:"answer_records,omitempty"`
	AnswersTruncated bool              `json:"answers_truncated,omitempty"`
}

type dnsAnswerRecord struct {
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

// decodeSensorDNSQuery returns the reason a row cannot be used, or "". Fields that
// become typed event columns are checked with the event itself.
func decodeSensorDNSQuery(raw json.RawMessage) (sensorDNSQuery, string) {
	var query sensorDNSQuery
	if json.Unmarshal(raw, &query) != nil {
		return query, processing.RejectMalformedRecord
	}
	if strings.TrimSpace(query.Domain) == "" {
		return query, processing.RejectMissingDomain
	}
	if strings.TrimSpace(query.ClientIP) == "" {
		return query, processing.RejectMissingClient
	}
	for _, value := range []string{query.ObservationID, query.Direction, query.RCode} {
		if len(value) > processing.MaxScalarBytes {
			return query, processing.RejectFieldTooLong
		}
	}
	if len(query.Process) > processing.MaxProcessBytes {
		return query, processing.RejectFieldTooLong
	}
	return query, ""
}

// authenticatedSensorID identifies the sensor behind an already authenticated
// request whose body could not be decoded.
func (s *Server) authenticatedSensorID(r *http.Request) (string, bool) {
	token := auth.GetTokenFromContext(r)
	if token == nil || token.Scope != auth.ScopeSensor || token.SensorID == "" {
		return "", false
	}
	active, err := s.DB.SensorActive(token.SensorID)
	return token.SensorID, err == nil && active
}

// --- Sensor heartbeat health ---

var errInvalidSensorHealth = errors.New("invalid sensor health report")

// sensorHealthReport holds what Core counts. The report also carries figures that
// are not losses, such as records released before pairing, which are still delivered.
type sensorHealthReport struct {
	Health *struct {
		Epoch string `json:"epoch"`
		DNS   struct {
			QueueDropped    uint64 `json:"queue_dropped"`
			DeliveryDropped uint64 `json:"delivery_dropped"`
		} `json:"dns"`
		Hosts struct {
			QueueDropped uint64 `json:"queue_dropped"`
		} `json:"hosts"`
		Capture struct {
			Supported        bool   `json:"supported"`
			KernelDropped    uint64 `json:"kernel_dropped"`
			InterfaceDropped uint64 `json:"interface_dropped"`
		} `json:"capture"`
	} `json:"health"`
}

// parseSensorHealth decodes the optional heartbeat body. It returns nil when the
// sensor sent no report, as every sensor older than this field does.
func parseSensorHealth(raw []byte) (*store.CollectionDropReport, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var body sensorHealthReport
	if json.Unmarshal(raw, &body) != nil {
		return nil, errInvalidSensorHealth
	}
	if body.Health == nil {
		return nil, nil
	}
	health := *body.Health
	epoch := strings.ToLower(health.Epoch)
	if decoded, err := hex.DecodeString(epoch); err != nil || len(decoded) != 16 {
		return nil, errInvalidSensorHealth
	}
	sum := func(values ...uint64) (int64, bool) {
		total := uint64(0)
		for _, value := range values {
			if value > maxHealthCounter {
				return 0, false
			}
			total += value
		}
		return int64(total), true
	}
	source, sourceOK := sum(health.DNS.QueueDropped, health.DNS.DeliveryDropped, health.Hosts.QueueDropped)
	capture, captureOK := sum(health.Capture.KernelDropped, health.Capture.InterfaceDropped)
	if !sourceOK || !captureOK {
		return nil, errInvalidSensorHealth
	}
	if !health.Capture.Supported {
		capture = 0
	}
	return &store.CollectionDropReport{Epoch: epoch, SourceDropped: source, CaptureDropped: capture}, nil
}
