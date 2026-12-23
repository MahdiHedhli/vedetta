package api

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/auth"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

func execSQL(t *testing.T, db *store.DB, query string) {
	t.Helper()
	if _, err := db.Exec(query); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func TestProvisionInternalErrorReturns500(t *testing.T) {
	srv, db := setupTestServer(t)
	router := NewRouter(srv)
	admin := createTestToken(t, db, auth.ScopeAdmin, "")
	generic := mintEnrollmentCode(t, router, admin)

	const failInsert = `CREATE TRIGGER fail_token BEFORE INSERT ON api_tokens WHEN NEW.scope = 'sensor' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END`
	want500 := func(step string, in registerRequest) {
		t.Helper()
		w := registerCall(t, router, in)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("%s = %d, want 500: %s", step, w.Code, w.Body.String())
		}
		if got := strings.TrimSpace(w.Body.String()); got != `{"error":"failed to provision sensor token"}` {
			t.Fatalf("%s body = %s", step, got)
		}
		for _, leak := range []string{"sql", "constraint", "synthetic", in.code} {
			if strings.Contains(strings.ToLower(w.Body.String()), strings.ToLower(leak)) {
				t.Fatalf("%s body leaks %q: %s", step, leak, w.Body.String())
			}
		}
	}

	// New enrollment: the failure is reported as internal and the code survives it.
	execSQL(t, db, failInsert)
	want500("failed enrollment", registerRequest{sensorID: "sensor-a", code: generic})
	want500("repeated failed enrollment", registerRequest{sensorID: "sensor-a", code: generic})
	execSQL(t, db, `DROP TRIGGER fail_token`)
	first := registerCall(t, router, registerRequest{sensorID: "sensor-a", code: generic})
	if first.Code != http.StatusOK {
		t.Fatalf("same code after the failure cleared = %d, want 200: %s", first.Code, first.Body.String())
	}
	if w := registerCall(t, router, registerRequest{sensorID: "sensor-b", code: generic}); w.Code != http.StatusUnauthorized {
		t.Fatalf("restored code reused for a second sensor = %d, want 401: %s", w.Code, w.Body.String())
	}

	// Reset: the failure must also leave the current token working, and the code
	// must come back still bound to its sensor.
	token := decodeRegistration(t, first)["auth_token"].(string)
	bound := mintResetCode(t, router, admin, "sensor-a")
	execSQL(t, db, failInsert)
	want500("failed reset", registerRequest{sensorID: "sensor-a", code: bound})
	execSQL(t, db, `DROP TRIGGER fail_token`)
	if w := registerCall(t, router, registerRequest{sensorID: "sensor-a", bearer: token}); w.Code != http.StatusOK {
		t.Fatalf("token after a failed reset = %d, want 200: %s", w.Code, w.Body.String())
	}
	if w := registerCall(t, router, registerRequest{sensorID: "sensor-c", code: bound}); w.Code != http.StatusUnauthorized {
		t.Fatalf("restored reset code used for another sensor = %d, want 401: %s", w.Code, w.Body.String())
	}
	if w := registerCall(t, router, registerRequest{sensorID: "sensor-a", code: bound}); w.Code != http.StatusOK {
		t.Fatalf("restored reset code = %d, want 200: %s", w.Code, w.Body.String())
	}
}

// A real duplicate stays a 409: here, an active token already stored for an id that
// has no sensor row, which only the unique index catches.
func TestProvisionDuplicateTokenStays409(t *testing.T) {
	srv, db := setupTestServer(t)
	router := NewRouter(srv)
	admin := createTestToken(t, db, auth.ScopeAdmin, "")

	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("reserve connection: %v", err)
	}
	for _, query := range []string{
		`PRAGMA foreign_keys = OFF`,
		`INSERT INTO api_tokens (token_id, token_hash, scope, sensor_id, label, created_at, last_used, revoked)
			VALUES ('orphan-id', 'orphan-hash', 'sensor', 'sensor-dup', 'orphan', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 0)`,
		`PRAGMA foreign_keys = ON`,
	} {
		if _, err := conn.ExecContext(ctx, query); err != nil {
			t.Fatalf("exec %q: %v", query, err)
		}
	}
	conn.Close()

	code := mintEnrollmentCode(t, router, admin)
	w := registerCall(t, router, registerRequest{sensorID: "sensor-dup", code: code})
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate active token = %d, want 409: %s", w.Code, w.Body.String())
	}
	if w := registerCall(t, router, registerRequest{sensorID: "sensor-other", code: code}); w.Code != http.StatusOK {
		t.Fatalf("code after a conflict = %d, want 200: %s", w.Code, w.Body.String())
	}
}

func TestRestoredCodeKeepsItsExpiryAndBinding(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s := NewEnrollmentStore()
	s.now = func() time.Time { return now }

	code, exp := s.GenerateForSensor("sensor-a")
	claim, ok := s.claim(code, "sensor-a", true)
	if !ok {
		t.Fatal("claim refused")
	}
	now = now.Add(5 * time.Minute)
	s.restore(claim)
	if got := s.codes[code]; got.exp != exp || got.sensorID != "sensor-a" {
		t.Fatalf("restored record = %+v, want the original expiry %v and binding", got, exp)
	}
	if s.ConsumeNewSensor(code, "sensor-b") {
		t.Fatal("restored reset code accepted for another sensor")
	}

	claim, ok = s.claim(code, "sensor-a", true)
	if !ok {
		t.Fatal("restored code refused")
	}
	now = exp.Add(time.Second)
	s.restore(claim)
	if len(s.codes) != 0 {
		t.Fatal("an expired code was restored")
	}
	s.restore(codeClaim{})
	if len(s.codes) != 0 {
		t.Fatal("an empty claim restored something")
	}
}

// Many requests race one code while some of them fail to store a token and hand the
// code back. However they interleave, the code must enroll exactly one sensor.
func TestRestoredCodeEnrollsAtMostOneSensorConcurrently(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "restore.db"))
	if err != nil {
		t.Fatalf("open file-backed database: %v", err)
	}
	defer db.Close()
	srv := &Server{DB: db, Enroll: NewEnrollmentStore()}
	router := NewRouter(srv)
	admin := createTestToken(t, db, auth.ScopeAdmin, "")
	execSQL(t, db, `CREATE TRIGGER fail_token BEFORE INSERT ON api_tokens WHEN NEW.sensor_id LIKE 'fail-%' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END`)

	for round := 0; round < 10; round++ {
		code := mintEnrollmentCode(t, router, admin)
		const callers = 12
		statuses := make([]int, callers)
		var wg sync.WaitGroup
		gate := make(chan struct{})
		for i := range statuses {
			wg.Add(1)
			go func() {
				defer wg.Done()
				id := fmt.Sprintf("fail-%d-%d", round, i)
				if i%2 == 0 {
					id = fmt.Sprintf("good-%d-%d", round, i)
				}
				<-gate
				statuses[i] = registerCall(t, router, registerRequest{sensorID: id, code: code}).Code
			}()
		}
		close(gate)
		wg.Wait()

		enrolled := 0
		for i, status := range statuses {
			switch {
			case status == http.StatusOK && i%2 == 0:
				enrolled++
			case status == http.StatusUnauthorized, status == http.StatusInternalServerError && i%2 == 1:
			default:
				t.Fatalf("round %d caller %d = %d", round, i, status)
			}
		}
		// If every caller that could succeed lost the race, the code is still unspent.
		if enrolled == 0 {
			if w := registerCall(t, router, registerRequest{sensorID: fmt.Sprintf("good-%d-last", round), code: code}); w.Code != http.StatusOK {
				t.Fatalf("round %d: code lost after only failures: %d %s", round, w.Code, w.Body.String())
			}
			enrolled++
		}
		if enrolled != 1 {
			t.Fatalf("round %d: one code enrolled %d sensors", round, enrolled)
		}
		if w := registerCall(t, router, registerRequest{sensorID: fmt.Sprintf("late-%d", round), code: code}); w.Code != http.StatusUnauthorized {
			t.Fatalf("round %d: spent code = %d, want 401", round, w.Code)
		}
	}
}
