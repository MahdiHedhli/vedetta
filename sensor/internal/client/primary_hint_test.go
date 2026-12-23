package client

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// The sensor keeps asking for primary, because an older Core still honours it, and
// explains once why a current Core did not.
func TestRegisterHintsOnceWhenPrimaryRequestIsIgnored(t *testing.T) {
	asked := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			IsPrimary bool `json:"is_primary"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode registration: %v", err)
		}
		if body.IsPrimary {
			asked++
		}
		_, _ = w.Write([]byte(`{"status":"registered","sensor_id":"sensor-test","auth_token":"synthetic","primary_request_ignored":true}`))
	}))
	defer server.Close()

	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	core := &CoreClient{
		BaseURL: server.URL, SensorID: "sensor-test", httpClient: server.Client(),
		TokenPath: filepath.Join(t.TempDir(), "state", "token"),
	}
	for i := 0; i < 3; i++ {
		if err := core.Register(context.Background(), "192.0.2.0/24", true, nil); err != nil {
			t.Fatalf("register: %v", err)
		}
	}
	if asked != 3 {
		t.Fatalf("is_primary sent on %d of 3 registrations, want all", asked)
	}
	if got := strings.Count(logs.String(), "--primary"); got != 1 {
		t.Fatalf("logged %d hints, want 1:\n%s", got, logs.String())
	}
}
