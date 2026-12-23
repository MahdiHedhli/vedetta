package api

import (
	"context"
	"errors"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
)

// eventProcessingBudget bounds the processing of one request. Core's HTTP server
// allows 15 s to write a response, so a batch must stop while there is still time
// to tell the sender which part to retry. A sensor gives up on its own request
// after 5 s; that cancels the request context, which ends processing earlier.
// It is a variable only so tests can shorten it.
var eventProcessingBudget = 12 * time.Second

type processSummary struct {
	processing.BatchAccounting
	Results []processing.ProcessRecordResult
}

// processEvents is the HTTP adapter boundary for the unified processor. Parsing
// and authentication remain route-specific; normalization, identity, detection,
// suppression, and persistence do not.
//
// Events the budget did not reach are Failed, which a sender may retry: event IDs
// are deterministic, so what was already committed comes back as a duplicate.
func (s *Server) processEvents(ctx context.Context, events []models.Event, origin, sensorID string) processSummary {
	summary := processSummary{Results: []processing.ProcessRecordResult{}}
	if len(events) == 0 {
		return summary
	}
	if s.Processor == nil {
		summary.Received = len(events)
		summary.Failed = len(events)
		summary.FirstError = errors.New("event processor is not available")
		return summary
	}

	receivedAt := time.Now().UTC()
	envelopes := make([]processing.IngressEnvelope, 0, len(events))
	for _, event := range events {
		envelopes = append(envelopes, processing.IngressEnvelope{
			Event: event, Origin: origin, SensorID: sensorID, ReceivedAt: receivedAt,
		})
	}
	ctx, cancel := context.WithTimeout(ctx, eventProcessingBudget)
	defer cancel()
	summary.Results = s.Processor.ProcessBatch(ctx, envelopes)
	summary.BatchAccounting = processing.AccountResults(summary.Results)
	return summary
}
