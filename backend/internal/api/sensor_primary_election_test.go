package api

import (
	"net/http"
	"testing"

	"github.com/vedetta-network/vedetta/backend/internal/auth"
)

func TestSelfRegistrationCannotElectPrimary(t *testing.T) {
	srv, db := setupTestServer(t)
	router := NewRouter(srv)

	wantPrimary := func(step, want string) {
		t.Helper()
		var got string
		var n int
		if err := db.QueryRow(`SELECT COUNT(*), MAX(sensor_id) FROM sensors WHERE is_primary = TRUE AND removed_at IS NULL`).Scan(&n, &got); err != nil {
			t.Fatalf("%s: read primary: %v", step, err)
		}
		if n != 1 || got != want {
			t.Fatalf("%s: primary = %q (%d rows), want only %q", step, got, n, want)
		}
	}
	register := func(step string, in registerRequest, wantIgnored bool) map[string]any {
		t.Helper()
		w := registerCall(t, router, in)
		if w.Code != http.StatusOK {
			t.Fatalf("%s = %d, want 200: %s", step, w.Code, w.Body.String())
		}
		out := decodeRegistration(t, w)
		ignored, present := out["primary_request_ignored"]
		if present != wantIgnored || (present && ignored != true) {
			t.Fatalf("%s: primary_request_ignored = %v (present %v), want present %v", step, ignored, present, wantIgnored)
		}
		return out
	}

	// The first sensor is primary without asking.
	register("first sensor", registerRequest{sensorID: "sensor-1", setupCode: testSetupCode}, false)
	wantPrimary("first sensor", "sensor-1")

	// Setup-code caller.
	register("setup code", registerRequest{sensorID: "sensor-2", setupCode: testSetupCode, primary: true}, true)
	wantPrimary("setup code", "sensor-1")

	// Enrollment-code caller, then the same code replayed (lost-response recovery).
	admin := createTestToken(t, db, auth.ScopeAdmin, "")
	code := mintEnrollmentCode(t, router, admin)
	token := register("enrollment code", registerRequest{sensorID: "sensor-3", code: code, primary: true}, true)["auth_token"].(string)
	wantPrimary("enrollment code", "sensor-1")
	register("code replay", registerRequest{sensorID: "sensor-3", code: code, primary: true}, true)
	wantPrimary("code replay", "sensor-1")

	// Sensor-token caller.
	register("sensor token", registerRequest{sensorID: "sensor-3", bearer: token, primary: true}, true)
	wantPrimary("sensor token", "sensor-1")

	// Bound reset code.
	register("reset code", registerRequest{sensorID: "sensor-3", code: mintResetCode(t, router, admin, "sensor-3"), primary: true}, true)
	wantPrimary("reset code", "sensor-1")

	// An admin bearer is the one registration that may elect: for an existing
	// sensor, for a new one, and when it accompanies a replayed code.
	register("admin, existing sensor", registerRequest{sensorID: "sensor-2", bearer: admin, primary: true}, false)
	wantPrimary("admin, existing sensor", "sensor-2")
	register("admin, new sensor", registerRequest{sensorID: "sensor-4", bearer: admin, primary: true}, false)
	wantPrimary("admin, new sensor", "sensor-4")
	code = mintEnrollmentCode(t, router, admin)
	token = register("another enrollment", registerRequest{sensorID: "sensor-5", code: code}, false)["auth_token"].(string)
	register("admin with a replayed code", registerRequest{sensorID: "sensor-5", bearer: admin, code: code, primary: true}, false)
	wantPrimary("admin with a replayed code", "sensor-5")

	// A fleet left without a primary still repairs itself on any registration.
	if _, err := db.Exec(`UPDATE sensors SET is_primary = FALSE`); err != nil {
		t.Fatalf("clear primary: %v", err)
	}
	register("zero-primary repair", registerRequest{sensorID: "sensor-5", bearer: token}, false)
	wantPrimary("zero-primary repair", "sensor-5")
}

// A caller that asks for primary and is primary afterwards was not ignored: telling
// its operator otherwise sends them to change a setting that is already right.
func TestPrimaryRequestIsNotReportedIgnoredWhenTheSensorIsPrimary(t *testing.T) {
	srv, db := setupTestServer(t)
	router := NewRouter(srv)
	register := func(step string, in registerRequest, wantIgnored bool) string {
		t.Helper()
		in.primary = true
		w := registerCall(t, router, in)
		if w.Code != http.StatusOK {
			t.Fatalf("%s = %d, want 200: %s", step, w.Code, w.Body.String())
		}
		out := decodeRegistration(t, w)
		if _, present := out["primary_request_ignored"]; present != wantIgnored {
			t.Fatalf("%s: primary_request_ignored present = %v, want %v", step, present, wantIgnored)
		}
		token, _ := out["auth_token"].(string)
		return token
	}

	token := register("first sensor", registerRequest{sensorID: "sensor-1", setupCode: testSetupCode}, false)
	register("the primary itself", registerRequest{sensorID: "sensor-1", bearer: token}, false)
	register("second sensor", registerRequest{sensorID: "sensor-2", setupCode: testSetupCode}, true)

	admin := createTestToken(t, db, auth.ScopeAdmin, "")
	if _, err := db.Exec(`UPDATE sensors SET is_primary = FALSE`); err != nil {
		t.Fatalf("clear primary: %v", err)
	}
	code := mintEnrollmentCode(t, router, admin)
	register("zero-primary repair", registerRequest{sensorID: "sensor-3", code: code}, false)
	register("replayed code of the primary", registerRequest{sensorID: "sensor-3", code: code}, false)
	register("no longer without a primary", registerRequest{sensorID: "sensor-1", bearer: token}, true)
}

// The replay path recovers a sensor whatever bearer it still holds: a stale token
// must not get in the way of the token it is asking for.
func TestCodeReplayIgnoresStaleBearer(t *testing.T) {
	srv, db := setupTestServer(t)
	router := NewRouter(srv)
	admin := createTestToken(t, db, auth.ScopeAdmin, "")
	code := mintEnrollmentCode(t, router, admin)
	first := registerCall(t, router, registerRequest{sensorID: "sensor-a", code: code})
	again := registerCall(t, router, registerRequest{sensorID: "sensor-a", code: code, bearer: "stale-token"})
	if first.Code != http.StatusOK || again.Code != http.StatusOK {
		t.Fatalf("enroll = %d, replay with a stale bearer = %d; want 200, 200: %s", first.Code, again.Code, again.Body.String())
	}
	if decodeRegistration(t, first)["auth_token"] != decodeRegistration(t, again)["auth_token"] {
		t.Fatal("replay returned a different token")
	}
}
