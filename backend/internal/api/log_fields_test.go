package api

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/auth"
	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// Text that a sensor reports stays inside its own log line.
func TestReportedTextCannotStartALogLine(t *testing.T) {
	var logged bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(previous)

	const injected = "x\nINJECTED\r\x1b[2K"
	sensorID := "sensor-" + injected
	srv, db := setupTestServer(t)
	router := NewRouter(srv)
	admin := createTestToken(t, db, auth.ScopeAdmin, "")
	send := func(path, bearer string, body map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code >= http.StatusMultipleChoices {
			t.Fatalf("POST %s = %d: %s", path, w.Code, w.Body.String())
		}
		return w
	}

	// An ID that is already stored may hold any text.
	if err := db.RegisterSensor(models.Sensor{SensorID: sensorID}); err != nil {
		t.Fatal(err)
	}
	registered := send("/api/v1/sensor/register", admin, map[string]any{
		"sensor_id": sensorID, "hostname": injected, "os": injected, "arch": injected, "cidr": injected, "version": injected,
	})
	var registration struct {
		Token string `json:"auth_token"`
	}
	if err := json.NewDecoder(registered.Body).Decode(&registration); err != nil {
		t.Fatal(err)
	}
	send("/api/v1/sensor/devices", registration.Token, map[string]any{
		"sensor_id": sensorID, "cidr": injected, "segment": injected, "scan_time": time.Now().UTC(),
		"hosts": []map[string]any{{"ip_address": "192.0.2.77", "mac_address": "00:00:5E:00:53:07", "hostname": injected, "vendor": injected}},
	})
	send("/api/v1/sensor/dns", registration.Token, map[string]any{
		"sensor_id": sensorID,
		"queries":   []map[string]any{{"timestamp": 1_773_310_272_123, "domain": injected, "query_type": injected, "client_ip": "192.0.2.77", "source": injected}},
	})
	send("/api/v1/auth/tokens", admin, map[string]any{"scope": "read", "label": injected})

	if !strings.Contains(logged.String(), "INJECTED") {
		t.Fatal("the reported text was not logged at all")
	}
	for _, line := range strings.Split(logged.String(), "\n") {
		if strings.HasPrefix(line, "INJECTED") || strings.ContainsAny(line, "\r\x1b") {
			t.Errorf("log line carries raw reported text: %q", line)
		}
	}
}
