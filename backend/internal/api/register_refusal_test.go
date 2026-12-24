package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/auth"
	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

// Every refusal of an uncredentialed registration must be the same response, or the
// endpoint tells an unauthenticated caller which guessable ids exist. This goes
// through a real HTTP server so the headers net/http adds are compared too.
func TestRegister401BodyIsUniform(t *testing.T) {
	type reply struct {
		status        int
		contentLength string
		header        string
		body          string
	}
	start := func(t *testing.T) (*store.DB, http.Handler, func(registerRequest) reply) {
		t.Helper()
		srv, db := setupTestServer(t)
		// An in-memory SQLite database belongs to one connection. Keep the server's
		// goroutines on the one that holds the schema.
		db.SetMaxOpenConns(1)
		for _, id := range []string{"sensor-known", "sensor-removed"} {
			if err := db.RegisterSensor(models.Sensor{SensorID: id, Hostname: "h", OS: "linux", Arch: "amd64"}); err != nil {
				t.Fatalf("insert %s: %v", id, err)
			}
		}
		if _, err := db.RemoveSensor("sensor-removed", "admin-test", "retired"); err != nil {
			t.Fatalf("remove sensor: %v", err)
		}
		router := NewRouter(srv)
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++ // one request at a time; a distinct peer keeps the limiter out of it
			r.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", calls)
			router.ServeHTTP(w, r)
		}))
		t.Cleanup(server.Close)
		return db, router, func(in registerRequest) reply {
			t.Helper()
			body := fmt.Sprintf(`{"sensor_id":%q,"hostname":"h","os":"linux","arch":"amd64","cidr":"192.0.2.0/24","version":"test"}`, in.sensorID)
			req, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/sensor/register", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			for name, value := range map[string]string{
				"Authorization": in.bearer, "X-Vedetta-Enrollment-Code": in.code, "X-Vedetta-Setup-Code": in.setupCode,
			} {
				if value != "" {
					req.Header.Set(name, value)
				}
			}
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatalf("register: %v", err)
			}
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read reply: %v", err)
			}
			length := resp.Header.Get("Content-Length")
			resp.Header.Del("Date")
			return reply{resp.StatusCode, length, fmt.Sprint(resp.Header), string(raw)}
		}
	}

	var want *reply
	check := func(t *testing.T, name string, got reply) {
		t.Helper()
		if want == nil {
			want = &got
		}
		if got != *want {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, *want)
		}
	}

	t.Run("setup", func(t *testing.T) {
		_, _, register := start(t)
		check(t, "existing id", register(registerRequest{sensorID: "sensor-known"}))
		check(t, "unknown id", register(registerRequest{sensorID: "sensor-new"}))
		check(t, "unknown id, wrong setup code", register(registerRequest{sensorID: "sensor-new", setupCode: "WRONG"}))
		check(t, "existing id, setup code", register(registerRequest{sensorID: "sensor-known", setupCode: testSetupCode}))
	})
	t.Run("after setup", func(t *testing.T) {
		db, router, register := start(t)
		admin := createTestToken(t, db, auth.ScopeAdmin, "")
		generic := mintEnrollmentCode(t, router, admin)
		bound := mintResetCode(t, router, admin, "sensor-known")
		check(t, "existing id", register(registerRequest{sensorID: "sensor-known"}))
		check(t, "removed id", register(registerRequest{sensorID: "sensor-removed"}))
		check(t, "unknown id", register(registerRequest{sensorID: "sensor-new"}))
		check(t, "existing id, wrong code", register(registerRequest{sensorID: "sensor-known", code: "WRONG"}))
		check(t, "unknown id, wrong code", register(registerRequest{sensorID: "sensor-new", code: "WRONG"}))
		check(t, "existing id, generic code", register(registerRequest{sensorID: "sensor-known", code: generic}))
		check(t, "unknown id, another sensor's reset code", register(registerRequest{sensorID: "sensor-new", code: bound}))
		check(t, "existing id, invalid bearer", register(registerRequest{sensorID: "sensor-known", bearer: "not-a-token"}))
		check(t, "unknown id, invalid bearer", register(registerRequest{sensorID: "sensor-new", bearer: "not-a-token"}))
		check(t, "unknown id, valid code with an invalid bearer", register(registerRequest{sensorID: "sensor-new", code: generic, bearer: "not-a-token"}))
	})

	if want.status != http.StatusUnauthorized || want.contentLength != fmt.Sprint(len(want.body)) {
		t.Fatalf("refusal = %d with Content-Length %q for %d bytes, want 401 and a matching length", want.status, want.contentLength, len(want.body))
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(want.body), &body); err != nil {
		t.Fatalf("decode refusal: %v", err)
	}
	if body["error"] != "sensor registration not authorized" || body["code"] != "enrollment_unauthorized" {
		t.Fatalf("refusal body = %s", want.body)
	}
	// The hint replaces the reason-specific messages, so it has to name every remedy.
	for _, remedy := range []string{"sensor token", "admin token", "enrollment code", "reset code", "setup code", "hostname"} {
		if !strings.Contains(body["hint"], remedy) {
			t.Errorf("hint does not mention %q: %s", remedy, body["hint"])
		}
	}
	// A valid code does not help while a dead stored token is sent with it, and
	// nothing else in the reply says so.
	if !strings.Contains(body["hint"], "A stored sensor token that Core no longer accepts is refused even alongside a valid code; re-enroll with --reset.") {
		t.Errorf("hint does not explain a stale stored token: %s", body["hint"])
	}
	if strings.Contains(want.body, "sensor-known") || strings.Contains(want.body, "sensor-new") {
		t.Errorf("refusal echoes the requested id: %s", want.body)
	}
}

func TestRedemptionMemoryUsesRecoveryTTL(t *testing.T) {
	mintedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	now := mintedAt
	s := NewEnrollmentStore()
	s.now = func() time.Time { return now }

	code, exp := s.Generate()
	if got := exp.Sub(mintedAt); got != 15*time.Minute {
		t.Fatalf("code lifetime = %v, want 15m", got)
	}

	// Redeem at the last moment, which is the worst case for the documented bound.
	now = mintedAt.Add(15 * time.Minute)
	if !s.ConsumeNewSensor(code, "sensor-a") {
		t.Fatal("code refused at the end of its lifetime")
	}
	redeemedAt := now
	s.RecordRedemption(code, "sensor-a", "raw", "token-id")

	now = redeemedAt.Add(9 * time.Minute)
	if raw, _, ok := s.LookupRedemption(code, "sensor-a"); !ok || raw != "raw" {
		t.Fatal("a lost response must be recoverable 9 minutes after redemption")
	}
	// The lookup above must not have extended the window.
	now = redeemedAt.Add(11 * time.Minute)
	if _, _, ok := s.LookupRedemption(code, "sensor-a"); ok {
		t.Fatal("redemption still replayable 11 minutes after it was recorded")
	}
	if len(s.redemptions) != 0 {
		t.Fatalf("%d expired redemptions kept in memory", len(s.redemptions))
	}
}
