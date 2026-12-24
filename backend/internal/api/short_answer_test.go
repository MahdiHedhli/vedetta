package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

func TestHandleSensorDNSStoresShortIPv6Answers(t *testing.T) {
	for _, answer := range []string{"::", "::1"} {
		t.Run(answer, func(t *testing.T) {
			srv, db := setupTestServer(t)
			srv.Processor = processing.NewProcessor(db, dnsintel.NewEnricher(nil))
			router := NewRouter(srv)
			token := registerTestSensor(t, router, "sensor-short-answer")

			body, _ := json.Marshal(map[string]any{
				"sensor_id": "sensor-short-answer",
				"queries": []map[string]any{{
					"timestamp": 1_773_310_272_123, "domain": "short.example", "query_type": "AAAA",
					"client_ip": "192.0.2.50", "source": "passive_capture", "answers": []string{answer},
				}},
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/sensor/dns", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("X-Sensor-ID", "sensor-short-answer")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
			}
			result, err := db.QueryEvents(store.EventQueryParams{Domain: "short.example"})
			if err != nil || result.Total != 1 || result.Events[0].ResolvedIP != answer {
				t.Fatalf("stored events = %+v (err %v)", result.Events, err)
			}
		})
	}
}
