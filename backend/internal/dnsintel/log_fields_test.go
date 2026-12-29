package dnsintel

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// Text taken from DNS traffic or device records stays inside its own log line.
func TestDetectorLogLinesQuoteEventText(t *testing.T) {
	var logged bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(previous)

	enricher := NewEnricher(nil)
	for _, answer := range []string{"203.0.113.10", "10.0.0.5"} {
		enricher.Enrich(&models.Event{
			EventType:      "dns_query",
			SourceHash:     "source-a",
			Domain:         "a.example\nINJECTED",
			QueryType:      "A",
			ResolvedIP:     answer,
			DeviceVendor:   "Espressif\nINJECTED",
			NetworkSegment: "iot",
			Timestamp:      time.Now().UTC(),
		})
	}

	if !strings.Contains(logged.String(), "rebinding boost") {
		t.Fatalf("the fixture must reach a detector log line, got %q", logged.String())
	}
	for _, line := range strings.Split(logged.String(), "\n") {
		if strings.HasPrefix(line, "INJECTED") {
			t.Fatalf("event text started a log line: %q", logged.String())
		}
	}
}
