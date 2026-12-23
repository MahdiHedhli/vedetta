package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/vedetta-network/vedetta/backend/internal/auth"
	"github.com/vedetta-network/vedetta/backend/internal/models"
)

func TestProvisionSensorTokenClassifiesOnlyUniqueViolationsAsConflict(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "conflict.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	provision := func(sensorID string, edit func(*auth.Token)) error {
		t.Helper()
		_, token, err := auth.GenerateToken(auth.ScopeSensor, sensorID, "test")
		if err != nil {
			t.Fatalf("generate token: %v", err)
		}
		if edit != nil {
			edit(&token)
		}
		return db.ProvisionSensorToken(models.Sensor{SensorID: sensorID, Hostname: "h", OS: "linux", Arch: "amd64"}, token, false)
	}

	var first auth.Token
	if err := provision("sensor-a", func(tok *auth.Token) { first = *tok }); err != nil {
		t.Fatalf("first provision: %v", err)
	}
	for name, edit := range map[string]func(*auth.Token){
		"primary key":   func(tok *auth.Token) { tok.TokenID = first.TokenID },
		"unique column": func(tok *auth.Token) { tok.TokenHash = first.TokenHash },
	} {
		if err := provision("sensor-b", edit); !errors.Is(err, ErrSensorTokenConflict) {
			t.Errorf("%s collision = %v, want ErrSensorTokenConflict", name, err)
		}
	}

	// The partial unique index: an active token for an id that has no sensor row,
	// as an old binary or a manual edit could leave behind.
	insertOrphanSensorToken(t, db, "sensor-c")
	if err := provision("sensor-c", nil); !errors.Is(err, ErrSensorTokenConflict) {
		t.Errorf("second active token = %v, want ErrSensorTokenConflict", err)
	}

	// Any other failure, other constraint failures included, is not a conflict.
	if _, err := db.Exec(`CREATE TRIGGER fail_token BEFORE INSERT ON api_tokens BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	if err := provision("sensor-d", nil); err == nil || errors.Is(err, ErrSensorTokenConflict) {
		t.Errorf("trigger abort = %v, want an error that is not a conflict", err)
	}
	if exists, err := db.SensorExists("sensor-d"); err != nil || exists {
		t.Errorf("failed provision left a sensor row (exists=%v, err=%v)", exists, err)
	}
}

func insertOrphanSensorToken(t *testing.T, db *DB, sensorID string) {
	t.Helper()
	_, token, err := auth.GenerateToken(auth.ScopeSensor, sensorID, "orphan")
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("reserve connection: %v", err)
	}
	defer conn.Close()
	for _, step := range []struct {
		query string
		args  []any
	}{
		{`PRAGMA foreign_keys = OFF`, nil},
		{`INSERT INTO api_tokens (token_id, token_hash, scope, sensor_id, label, created_at, last_used, revoked)
			VALUES (?, ?, 'sensor', ?, 'orphan', ?, ?, 0)`,
			[]any{token.TokenID, token.TokenHash, sensorID, token.CreatedAt, token.LastUsed}},
		{`PRAGMA foreign_keys = ON`, nil},
	} {
		if _, err := conn.ExecContext(ctx, step.query, step.args...); err != nil {
			t.Fatalf("insert orphan token: %v", err)
		}
	}
}
