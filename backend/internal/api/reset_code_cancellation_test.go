package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/auth"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

type resetCodeFixture struct {
	t      *testing.T
	db     *store.DB
	router http.Handler
	admin  string
	calls  int
}

func newResetCodeFixture(t *testing.T, sensorIDs ...string) *resetCodeFixture {
	t.Helper()
	srv, db := setupTestServer(t)
	f := &resetCodeFixture{t: t, db: db, router: NewRouter(srv), admin: createTestToken(t, db, auth.ScopeAdmin, "")}
	for _, id := range sensorIDs {
		if w := f.register(id, mintEnrollmentCode(t, f.router, f.admin)); w.Code != http.StatusOK {
			t.Fatalf("enroll %s: %d %s", id, w.Code, w.Body.String())
		}
	}
	return f
}

func (f *resetCodeFixture) do(method, path, body string, header map[string]string) *httptest.ResponseRecorder {
	f.calls++
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	for name, value := range header {
		req.Header.Set(name, value)
	}
	req.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", f.calls) // one address per call: dodge the limiter
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func (f *resetCodeFixture) register(sensorID, code string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{
		"sensor_id": sensorID, "hostname": "h", "os": "linux", "arch": "amd64", "cidr": "192.0.2.0/24", "version": "t",
	})
	return f.do(http.MethodPost, "/api/v1/sensor/register", string(body), map[string]string{"X-Vedetta-Enrollment-Code": code})
}

func (f *resetCodeFixture) asAdmin(method, path, body string) *httptest.ResponseRecorder {
	return f.do(method, path, body, map[string]string{"Authorization": "Bearer " + f.admin})
}

func (f *resetCodeFixture) requireRefused(sensorID, code string) {
	f.t.Helper()
	if w := f.register(sensorID, code); w.Code != http.StatusUnauthorized {
		f.t.Fatalf("cancelled code for %s: want 401, got %d: %s", sensorID, w.Code, w.Body.String())
	}
}

func (f *resetCodeFixture) requireAccepted(sensorID, code string) {
	f.t.Helper()
	if w := f.register(sensorID, code); w.Code != http.StatusOK {
		f.t.Fatalf("code for %s: want 200, got %d: %s", sensorID, w.Code, w.Body.String())
	}
}

func TestRemovingSensorCancelsItsResetCodes(t *testing.T) {
	f := newResetCodeFixture(t, "primary", "removed", "kept")
	stale := mintResetCode(t, f.router, f.admin, "removed")
	other := mintResetCode(t, f.router, f.admin, "kept")
	generic := mintEnrollmentCode(t, f.router, f.admin)

	if w := f.asAdmin(http.MethodDelete, "/api/v1/sensor/removed", ""); w.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", w.Code, w.Body.String())
	}
	f.requireRefused("removed", stale)
	if active, err := f.db.SensorActive("removed"); err != nil || active {
		t.Fatalf("removed sensor active = %t (err %v)", active, err)
	}

	// Codes that are not bound to the removed sensor stay valid, and a code minted
	// after the removal is the way back.
	f.requireAccepted("kept", other)
	f.requireAccepted("brand-new", generic)
	f.requireAccepted("removed", mintResetCode(t, f.router, f.admin, "removed"))
}

func TestRefusedRemovalKeepsResetCodes(t *testing.T) {
	f := newResetCodeFixture(t, "primary")
	code := mintResetCode(t, f.router, f.admin, "primary")
	if w := f.asAdmin(http.MethodDelete, "/api/v1/sensor/primary", ""); w.Code != http.StatusConflict {
		t.Fatalf("remove primary: want 409, got %d: %s", w.Code, w.Body.String())
	}
	f.requireAccepted("primary", code)
}

func TestReplacingPrimaryCancelsResetCodesOfTheOldPrimary(t *testing.T) {
	f := newResetCodeFixture(t, "old-primary", "replacement")
	stale := mintResetCode(t, f.router, f.admin, "old-primary")
	kept := mintResetCode(t, f.router, f.admin, "replacement")
	if _, err := f.db.Exec(`UPDATE sensors SET last_seen = ? WHERE sensor_id = 'old-primary'`, time.Now().UTC().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w := f.asAdmin(http.MethodPost, "/api/v1/sensor/replacement/replace-primary", `{"old_primary_id":" old-primary "}`); w.Code != http.StatusOK {
		t.Fatalf("replace primary: %d %s", w.Code, w.Body.String())
	}
	f.requireRefused("old-primary", stale)
	f.requireAccepted("replacement", kept)
}

func TestMintingResetCodeCancelsThePreviousOne(t *testing.T) {
	f := newResetCodeFixture(t, "primary", "other")
	first := mintResetCode(t, f.router, f.admin, "primary")
	other := mintResetCode(t, f.router, f.admin, "other")
	generic := mintEnrollmentCode(t, f.router, f.admin)
	second := mintResetCode(t, f.router, f.admin, "primary")

	f.requireRefused("primary", first)
	f.requireAccepted("primary", second)
	f.requireAccepted("other", other)
	f.requireAccepted("brand-new", generic)
}

// A registration that fails gives its code back, but not once the code was cancelled
// while the registration was in progress.
func TestCancelledResetCodeIsNotRestored(t *testing.T) {
	for name, cancel := range map[string]func(*EnrollmentStore){
		"removed":  func(s *EnrollmentStore) { s.CancelResets("sensor-a") },
		"reminted": func(s *EnrollmentStore) { s.GenerateForSensor("sensor-a") },
	} {
		t.Run(name, func(t *testing.T) {
			s := NewEnrollmentStore()
			code, _ := s.GenerateForSensor("sensor-a")
			claim, ok := s.claim(code, "sensor-a", true)
			if !ok {
				t.Fatal("fresh reset code refused")
			}
			cancel(s)
			s.restore(claim)
			if s.ConsumeReset(code, "sensor-a") {
				t.Fatal("restore brought back a cancelled code")
			}

			next, _ := s.GenerateForSensor("sensor-a")
			claim, ok = s.claim(next, "sensor-a", true)
			if !ok {
				t.Fatal("code minted after the cancellation refused")
			}
			s.restore(claim)
			if !s.ConsumeReset(next, "sensor-a") {
				t.Fatal("restore lost a code that was not cancelled")
			}
		})
	}
}
