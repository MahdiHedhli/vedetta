package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vedetta-network/vedetta/backend/internal/auth"
	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// registerRequest describes one POST /sensor/register call. Tests vary only the
// field under test and leave the rest at their zero value.
type registerRequest struct {
	sensorID  string
	bearer    string
	code      string
	setupCode string
	primary   bool
}

var registerTestPeer atomic.Uint32

// registerCall sends one registration from a source address no other call uses, so
// the per-address registration limiter never masks the behavior under test.
func registerCall(t *testing.T, router http.Handler, in registerRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"sensor_id": in.sensorID, "hostname": "sensor-host", "os": "linux", "arch": "amd64",
		"cidr": "192.0.2.0/24", "version": "test", "is_primary": in.primary,
	})
	if err != nil {
		t.Fatalf("marshal register body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sensor/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if in.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+in.bearer)
	}
	if in.code != "" {
		req.Header.Set("X-Vedetta-Enrollment-Code", in.code)
	}
	if in.setupCode != "" {
		req.Header.Set("X-Vedetta-Setup-Code", in.setupCode)
	}
	req.RemoteAddr = fmt.Sprintf("[2001:db8::%x]:1234", registerTestPeer.Add(1))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func decodeRegistration(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode registration response %q: %v", w.Body.String(), err)
	}
	return out
}

func TestNormalizeSensorID(t *testing.T) {
	for _, tc := range []struct {
		name, raw, id string
		canonical     bool
	}{
		{"plain", "host-linux-amd64", "host-linux-amd64", true},
		{"surrounding whitespace", " \thost-linux-amd64\r\n", "host-linux-amd64", true},
		{"case is preserved", "Host-Linux-AMD64", "Host-Linux-AMD64", true},
		{"printable non-ASCII", "büro-linux-amd64", "büro-linux-amd64", true},
		{"longest accepted", strings.Repeat("a", 255), strings.Repeat("a", 255), true},
		{"empty", "", "", false},
		{"only whitespace", " \t ", "", false},
		{"too long", strings.Repeat("a", 256), strings.Repeat("a", 256), false},
		{"length counts bytes", strings.Repeat("ü", 128), strings.Repeat("ü", 128), false},
		{"embedded space", "a b", "a b", false},
		{"embedded tab", "a\tb", "a\tb", false},
		{"embedded newline", "a\nb", "a\nb", false},
		{"embedded no-break space", "a\u00a0b", "a\u00a0b", false},
		{"NUL", "a\x00b", "a\x00b", false},
		{"zero-width space", "a\u200bb", "a\u200bb", false},
		{"bidirectional override", "a\u202eb", "a\u202eb", false},
		{"invalid UTF-8", "a\xffb", "a\xffb", false},
		{"invalid UTF-8 as decoded from JSON", "a\ufffdb", "a\ufffdb", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, canonical := normalizeSensorID(tc.raw)
			if id != tc.id || canonical != tc.canonical {
				t.Fatalf("normalizeSensorID(%q) = %q, %v; want %q, %v", tc.raw, id, canonical, tc.id, tc.canonical)
			}
		})
	}
}

func TestRegisterTrimsAndRejectsNonCanonicalSensorID(t *testing.T) {
	srv, db := setupTestServer(t)
	router := NewRouter(srv)
	admin := createTestToken(t, db, auth.ScopeAdmin, "")

	rows := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sensors`).Scan(&n); err != nil {
			t.Fatalf("count sensors: %v", err)
		}
		return n
	}
	wantInvalid := func(w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusBadRequest {
			t.Fatalf("non-canonical sensor_id = %d, want 400: %s", w.Code, w.Body.String())
		}
		// The body is constant: it names the rule and the remedy, never the id.
		const hint = "Rename the host. A sensor_id is built from the hostname; it must not contain whitespace or control characters and can be at most 255 bytes long."
		if got := strings.TrimSpace(w.Body.String()); got != `{"code":"invalid_sensor_id","error":"invalid sensor_id","hint":"`+hint+`"}` {
			t.Fatalf("non-canonical sensor_id body = %s", got)
		}
	}

	// Surrounding whitespace names the same identity: it must reach the existing
	// row, not create a second one.
	first := registerCall(t, router, registerRequest{sensorID: "sensor-a", bearer: admin})
	if first.Code != http.StatusOK {
		t.Fatalf("enroll sensor-a = %d: %s", first.Code, first.Body.String())
	}
	own := decodeRegistration(t, first)["auth_token"].(string)
	w := registerCall(t, router, registerRequest{sensorID: "sensor-a ", bearer: own})
	if w.Code != http.StatusOK {
		t.Fatalf("trailing-space refresh = %d, want 200: %s", w.Code, w.Body.String())
	}
	if got := decodeRegistration(t, w)["sensor_id"]; got != "sensor-a" {
		t.Fatalf("trailing-space refresh returned sensor_id %q, want sensor-a", got)
	}
	if w := registerCall(t, router, registerRequest{sensorID: "sensor-a ", bearer: admin}); w.Code != http.StatusOK {
		t.Fatalf("trailing-space reset = %d, want 200: %s", w.Code, w.Body.String())
	}
	if n := rows(); n != 1 {
		t.Fatalf("whitespace variant produced %d sensor rows, want 1", n)
	}

	// A new identity must be canonical, and refusing it must not spend the code.
	code := mintEnrollmentCode(t, router, admin)
	wantInvalid(registerCall(t, router, registerRequest{sensorID: "sensor\tb", code: code}))
	wantInvalid(registerCall(t, router, registerRequest{sensorID: "sensor\tb", bearer: admin}))
	if n := rows(); n != 1 {
		t.Fatalf("a refused sensor_id left %d rows, want 1", n)
	}
	if w := registerCall(t, router, registerRequest{sensorID: "sensor-b", code: code}); w.Code != http.StatusOK {
		t.Fatalf("code after a refused sensor_id = %d, want 200: %s", w.Code, w.Body.String())
	}

	// An identity enrolled before the rule existed keeps working with its own token,
	// and an admin can still reset it.
	const legacy = "old host-linux-amd64"
	if err := db.RegisterSensor(models.Sensor{SensorID: legacy, Hostname: "old host", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatalf("insert legacy sensor: %v", err)
	}
	legacyToken := createTestToken(t, db, auth.ScopeSensor, legacy)
	if w := registerCall(t, router, registerRequest{sensorID: legacy, bearer: legacyToken}); w.Code != http.StatusOK {
		t.Fatalf("legacy sensor refresh = %d, want 200: %s", w.Code, w.Body.String())
	}
	reset := mintResetCode(t, router, admin, legacy)
	if w := registerCall(t, router, registerRequest{sensorID: legacy, code: reset}); w.Code != http.StatusOK {
		t.Fatalf("legacy sensor reset = %d, want 200: %s", w.Code, w.Body.String())
	}
	// A lost response stays recoverable for the grandfathered identity too.
	if w := registerCall(t, router, registerRequest{sensorID: legacy, code: reset}); w.Code != http.StatusOK {
		t.Fatalf("legacy sensor replay = %d, want 200: %s", w.Code, w.Body.String())
	}
	if n := rows(); n != 3 {
		t.Fatalf("sensor rows = %d, want 3", n)
	}
}

// Grandfathering depends on whether a row exists, so its answer may be shown only
// to a caller who already holds a credential for that identity (or an admin).
// Everyone else must get the same reply for a known and an unknown id.
func TestNonCanonicalSensorIDIsNotAnExistenceOracle(t *testing.T) {
	srv, db := setupTestServer(t)
	router := NewRouter(srv)
	const known, unknown = "old host-linux-amd64", "new host-linux-amd64"
	if err := db.RegisterSensor(models.Sensor{SensorID: known, Hostname: "old host", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatalf("insert legacy sensor: %v", err)
	}

	same := func(name string, in registerRequest, wantStatus int) {
		t.Helper()
		in.sensorID = known
		a := registerCall(t, router, in)
		in.sensorID = unknown
		b := registerCall(t, router, in)
		if a.Code != wantStatus || b.Code != wantStatus || a.Body.String() != b.Body.String() {
			t.Fatalf("%s: known id = %d %s, unknown id = %d %s; want identical %d",
				name, a.Code, a.Body.String(), b.Code, b.Body.String(), wantStatus)
		}
	}

	same("setup, no credential", registerRequest{}, http.StatusBadRequest)
	same("setup, setup code", registerRequest{setupCode: testSetupCode}, http.StatusBadRequest)

	admin := createTestToken(t, db, auth.ScopeAdmin, "")
	if err := db.RegisterSensor(models.Sensor{SensorID: "sensor-other", Hostname: "other", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatalf("insert other sensor: %v", err)
	}
	other := createTestToken(t, db, auth.ScopeSensor, "sensor-other")
	generic := mintEnrollmentCode(t, router, admin)
	same("no credential", registerRequest{}, http.StatusBadRequest)
	same("unknown code", registerRequest{code: "AAAA-AAAA-AAAA-AAAA"}, http.StatusBadRequest)
	same("generic code", registerRequest{code: generic}, http.StatusBadRequest)
	same("invalid bearer", registerRequest{bearer: "not-a-token"}, http.StatusUnauthorized)
	same("another sensor's token", registerRequest{bearer: other}, http.StatusForbidden)
}

func TestEnrollmentCodeRejectsNonCanonicalSensorID(t *testing.T) {
	srv, db := setupTestServer(t)
	router := NewRouter(srv)
	admin := createTestToken(t, db, auth.ScopeAdmin, "")
	const legacy = "old host-linux-amd64"
	if err := db.RegisterSensor(models.Sensor{SensorID: legacy, Hostname: "old host", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatalf("insert legacy sensor: %v", err)
	}
	mint := func(sensorID string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]string{"sensor_id": sensorID})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment-codes", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+admin)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// An unusable id, whitespace alone included, must not turn a requested reset
	// into a generic code.
	for _, id := range []string{"new\thost", "   "} {
		w := mint(id)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":"invalid_sensor_id"`) {
			t.Fatalf("mint for %q = %d %s, want 400 invalid_sensor_id", id, w.Code, w.Body.String())
		}
	}
	w := mint(" " + legacy + " ")
	if w.Code != http.StatusCreated {
		t.Fatalf("mint for a grandfathered sensor = %d, want 201: %s", w.Code, w.Body.String())
	}
	if got := decodeRegistration(t, w)["sensor_id"]; got != legacy {
		t.Fatalf("minted reset code for %q, want %q", got, legacy)
	}
}

func TestRedemptionMemoryTrimsSensorID(t *testing.T) {
	s := NewEnrollmentStore()
	s.RecordRedemption("CODE", " sensor-a ", "raw", "token-id")
	if raw, id, ok := s.LookupRedemption("CODE", "sensor-a\t"); !ok || raw != "raw" || id != "token-id" {
		t.Fatalf("lookup across whitespace variants = %q, %q, %v", raw, id, ok)
	}
	s.RecordRedemption("OTHER", "  ", "raw", "token-id")
	if _, _, ok := s.LookupRedemption("OTHER", " "); ok {
		t.Fatal("a blank sensor_id must not be remembered")
	}
}

// A row stored with surrounding whitespace cannot be reached by registration any
// more. The documented way to retire it must work even when it is the primary.
func TestPrimaryRowWithSurroundingWhitespaceCanBeRetired(t *testing.T) {
	srv, db := setupTestServer(t)
	router := NewRouter(srv)
	admin := createTestToken(t, db, auth.ScopeAdmin, "")
	if err := db.RegisterSensor(models.Sensor{SensorID: "sensor-a ", Hostname: "sensor-a", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatalf("insert old row: %v", err)
	}
	if w := registerCall(t, router, registerRequest{sensorID: "sensor-a", code: mintEnrollmentCode(t, router, admin)}); w.Code != http.StatusOK {
		t.Fatalf("enroll the new row = %d: %s", w.Code, w.Body.String())
	}
	call := func(method, path, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/sensor/"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+admin)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, w.Code, want, w.Body.String())
		}
	}
	call(http.MethodPost, "sensor-a/replace-primary", `{"old_primary_id":"sensor-a "}`, http.StatusBadRequest)
	call(http.MethodPut, "sensor-a/primary", "", http.StatusOK)
	call(http.MethodDelete, "sensor-a%20", "", http.StatusOK)
	if primary, err := db.GetPrimarySensor(); err != nil || primary == nil || primary.SensorID != "sensor-a" {
		t.Fatalf("primary = %+v (err %v), want sensor-a", primary, err)
	}
}
