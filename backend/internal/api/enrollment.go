package api

import (
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// EnrollmentStore holds short-lived, single-use sensor enrollment codes in
// memory. Once an admin exists, registering a BRAND-NEW sensor requires a valid
// code (or an admin bearer) — otherwise any unauthenticated host on the LAN could
// mint a sensor token and push forged data (beta-gate B1a). Codes are ephemeral
// by design and never persisted.
type EnrollmentStore struct {
	mu    sync.Mutex
	codes map[string]codeRecord // code -> record
	// redemptions remembers, for a consumed code, the raw token + sensor_id it minted
	// (Issue #44). This makes first-sensor enrollment idempotent: if the sensor lost
	// the registration response, retrying with the SAME code returns the SAME token
	// instead of a permanent 401. Expired after redemptionTTL and capped in size so
	// it cannot grow without limit.
	redemptions map[string]redemption
	// minted numbers the codes in order. cancelled holds, per sensor, the number of
	// the last code its cancellation covers, so that restore cannot undo it.
	minted    uint64
	cancelled map[string]uint64
	ttl       time.Duration
	now       func() time.Time
}

// codeRecord is a minted enrollment code's state: when it expires and, for a
// RESET code, which existing sensor_id it is authorized to reset. An empty
// sensorID marks a generic NEW-sensor code — usable only to enroll a
// not-yet-existing sensor, never to take over an existing (guessable) one.
type codeRecord struct {
	exp      time.Time
	sensorID string // "" = generic new-sensor code; non-empty = reset code bound to this sensor
	number   uint64 // position in minting order
}

// redemption is the memory of a single consumed enrollment code.
type redemption struct {
	rawToken string
	tokenID  string
	sensorID string
	exp      time.Time
}

// maxRedemptions caps how many consumed-code memories we retain, bounding the
// idempotency map even under a flood of distinct codes. Oldest-expiring entries
// are swept first; a fresh record still evicts when the cap is hit.
const maxRedemptions = 1024

// enrollmentCodeTTL is how long a minted code can be redeemed, and redemptionTTL how
// long a redeemed code can recover a lost response, counted from the redemption. A
// (code, sensor_id) pair is therefore useful for at most 25 minutes from mint.
const (
	enrollmentCodeTTL = 15 * time.Minute
	redemptionTTL     = 10 * time.Minute
)

// NewEnrollmentStore creates a store with a 15-minute code TTL and a 10-minute
// recovery window after redemption.
func NewEnrollmentStore() *EnrollmentStore {
	return &EnrollmentStore{
		codes:       make(map[string]codeRecord),
		redemptions: make(map[string]redemption),
		cancelled:   make(map[string]uint64),
		ttl:         enrollmentCodeTTL,
		now:         time.Now,
	}
}

// normalizeCode canonicalizes a presented code the same way Consume does, so the
// redemption map keys line up with what Consume removed.
func normalizeCode(code string) string {
	return strings.TrimSpace(strings.ToUpper(code))
}

// LookupRedemption returns the raw token + token_id previously minted for this
// code, but ONLY when it was redeemed by the SAME sensor_id and has not expired.
// Binding to sensor_id preserves the single-use guarantee against a DIFFERENT
// caller replaying the code while letting the original sensor recover a lost
// response. Returns ok=false when there is no matching, unexpired redemption.
func (s *EnrollmentStore) LookupRedemption(code, sensorID string) (rawToken, tokenID string, ok bool) {
	code = normalizeCode(code)
	sensorID = strings.TrimSpace(sensorID)
	if code == "" || sensorID == "" {
		return "", "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepRedemptionsLocked()
	r, found := s.redemptions[code]
	if !found || r.sensorID != sensorID || s.now().After(r.exp) {
		return "", "", false
	}
	return r.rawToken, r.tokenID, true
}

// RecordRedemption remembers the token minted for a just-consumed code so a
// retry from the same sensor can recover it. The memory lasts redemptionTTL; looking
// it up does not extend it. No-op for empty inputs.
func (s *EnrollmentStore) RecordRedemption(code, sensorID, rawToken, tokenID string) {
	code = normalizeCode(code)
	sensorID = strings.TrimSpace(sensorID)
	if code == "" || sensorID == "" || rawToken == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepRedemptionsLocked()
	s.evictRedemptionsLocked()
	s.redemptions[code] = redemption{
		rawToken: rawToken,
		tokenID:  tokenID,
		sensorID: sensorID,
		exp:      s.now().Add(redemptionTTL),
	}
}

// sweepRedemptionsLocked drops expired redemption memories. Caller holds s.mu.
func (s *EnrollmentStore) sweepRedemptionsLocked() {
	now := s.now()
	for c, r := range s.redemptions {
		if now.After(r.exp) {
			delete(s.redemptions, c)
		}
	}
}

// evictRedemptionsLocked enforces maxRedemptions by removing the soonest-to-expire
// entry when the map is full. Caller holds s.mu.
func (s *EnrollmentStore) evictRedemptionsLocked() {
	for len(s.redemptions) >= maxRedemptions {
		var oldestCode string
		var oldestExp time.Time
		first := true
		for c, r := range s.redemptions {
			if first || r.exp.Before(oldestExp) {
				oldestCode, oldestExp, first = c, r.exp, false
			}
		}
		if first {
			return
		}
		delete(s.redemptions, oldestCode)
	}
}

// Generate mints a generic single-use NEW-sensor code and returns it with its
// expiry. A generic code can only enroll a not-yet-existing sensor_id; it can
// never reset an existing sensor (see ConsumeReset).
func (s *EnrollmentStore) Generate() (string, time.Time) {
	return s.generate("")
}

// GenerateForSensor mints a single-use RESET code bound to one existing
// sensor_id. Only that sensor can redeem it (ConsumeReset), so possession of an
// enrollment code can never be used to revoke/impersonate a different, guessable
// sensor_id (beta-gate B1a). It replaces any earlier reset code for the sensor.
func (s *EnrollmentStore) GenerateForSensor(sensorID string) (string, time.Time) {
	return s.generate(strings.TrimSpace(sensorID))
}

func (s *EnrollmentStore) generate(sensorID string) (string, time.Time) {
	code := newEnrollmentCode()
	exp := s.now().Add(s.ttl)
	s.mu.Lock()
	s.sweepLocked()
	s.cancelResetsLocked(sensorID)
	s.minted++
	s.codes[code] = codeRecord{exp: exp, sensorID: sensorID, number: s.minted}
	s.mu.Unlock()
	return code, exp
}

// CancelResets drops every unspent reset code bound to sensorID. Call it once a
// sensor has been removed: a code minted before that must not bring it back.
func (s *EnrollmentStore) CancelResets(sensorID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancelResetsLocked(strings.TrimSpace(sensorID))
}

// cancelResetsLocked leaves generic codes alone. It also covers a code that a
// registration in progress has spent and might give back. Caller holds s.mu.
func (s *EnrollmentStore) cancelResetsLocked(sensorID string) {
	if sensorID == "" {
		return
	}
	for code, rec := range s.codes {
		if rec.sensorID == sensorID {
			delete(s.codes, code)
		}
	}
	s.cancelled[sensorID] = s.minted
}

// ConsumeNewSensor validates and spends a code presented to enroll a BRAND-NEW
// sensor_id. A generic code — or a reset code minted for exactly this sensor_id —
// is accepted. Single-use: the code is spent only when accepted.
func (s *EnrollmentStore) ConsumeNewSensor(code, sensorID string) bool {
	_, ok := s.claim(code, sensorID, false)
	return ok
}

// ConsumeReset validates and spends a code presented to RESET an EXISTING
// sensor. ONLY a reset code explicitly minted for this exact sensor_id is
// accepted — a generic new-sensor code is refused, so holding a generic code can
// never revoke or impersonate an existing (guessable) sensor_id. Single-use.
func (s *EnrollmentStore) ConsumeReset(code, sensorID string) bool {
	_, ok := s.claim(code, sensorID, true)
	return ok
}

// BoundTo reports whether code is an unexpired reset code minted for exactly this
// sensor_id, without spending it. A generic code is bound to nothing.
func (s *EnrollmentStore) BoundTo(code, sensorID string) bool {
	code = normalizeCode(code)
	sensorID = strings.TrimSpace(sensorID)
	if code == "" || sensorID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.codes[code]
	return ok && rec.sensorID == sensorID && !s.now().After(rec.exp)
}

// codeClaim is proof of having spent a code. Only the caller that spent it holds one,
// and it carries what restore needs to put the code back unchanged.
type codeClaim struct {
	code string
	rec  codeRecord
}

// restore makes a spent code usable again, with its original expiry and binding,
// after nothing was issued for it. claim removed the code from the store and handed
// out exactly one codeClaim, so while a claim is outstanding nobody else can spend the
// code. Call it at most once per claim, and never once a token was stored. An
// expired code stays dead, and so does one that was cancelled in the meantime.
func (s *EnrollmentStore) restore(claim codeClaim) {
	if claim.code == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.now().After(claim.rec.exp) || (claim.rec.sensorID != "" && claim.rec.number <= s.cancelled[claim.rec.sensorID]) {
		return
	}
	s.codes[claim.code] = claim.rec
}

// claim is the shared validator. requireBound=true demands a reset code bound
// to sensorID; requireBound=false additionally accepts a generic code. A code is
// deleted (spent) ONLY when accepted, so a wrong-type or wrong-sensor
// presentation never burns a still-legitimate code.
func (s *EnrollmentStore) claim(code, sensorID string, requireBound bool) (codeClaim, bool) {
	code = normalizeCode(code)
	sensorID = strings.TrimSpace(sensorID)
	if code == "" || sensorID == "" {
		return codeClaim{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.codes[code]
	if !ok {
		return codeClaim{}, false
	}
	if s.now().After(rec.exp) {
		delete(s.codes, code) // spent or not, an expired code is dead — clear it
		return codeClaim{}, false
	}
	switch {
	case rec.sensorID == sensorID:
		// bound to this sensor — valid for both new-enroll and reset
	case rec.sensorID == "" && !requireBound:
		// generic code — valid only for new-sensor enrollment
	default:
		// generic code presented for a reset, or a code bound to a DIFFERENT
		// sensor: refuse WITHOUT spending it, so it remains usable for its
		// intended purpose/sensor.
		return codeClaim{}, false
	}
	delete(s.codes, code) // single-use: spend only on success
	return codeClaim{code: code, rec: rec}, true
}

// returnUnusedCode gives back the code spent on a registration that then failed to
// store tokenID. An error from the store does not by itself prove that nothing was
// committed, so the code comes back only once Core has read that the token is absent.
// If that cannot be established the code stays spent.
func (s *Server) returnUnusedCode(claim codeClaim, tokenID string) {
	if claim.code == "" || s.Enroll == nil {
		return
	}
	if _, err := s.DB.GetTokenByID(tokenID); errors.Is(err, sql.ErrNoRows) {
		s.Enroll.restore(claim)
	}
}

func (s *EnrollmentStore) sweepLocked() {
	now := s.now()
	for c, rec := range s.codes {
		if now.After(rec.exp) {
			delete(s.codes, c)
		}
	}
}

// newEnrollmentCode returns an 80-bit code as uppercase base32, grouped for easy
// reading/typing, e.g. "K7Q2-9FJ4-M3XA-BZ10".
func newEnrollmentCode() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	raw := strings.ToUpper(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	var groups []string
	for i := 0; i < len(raw); i += 4 {
		end := i + 4
		if end > len(raw) {
			end = len(raw)
		}
		groups = append(groups, raw[i:end])
	}
	return strings.Join(groups, "-")
}

// NewSetupCode mints a first-admin bootstrap setup code (GHSA-6cmx), reusing the
// same 80-bit grouped-base32 format as sensor enrollment codes so it is easy to
// read from the boot log and type into the setup wizard.
func NewSetupCode() string {
	return newEnrollmentCode()
}

// registrationRefusalHint has to cover every reason for a refusal, because naming the
// actual one would tell an unauthenticated caller whether a guessable sensor_id exists.
const registrationRefusalHint = "Core does not say which reason applies. " +
	"To enroll a new sensor, present an unexpired enrollment code from an admin, or an admin token. " +
	"To re-enroll a sensor Core already knows (lost or revoked token, or removed), present a reset code an admin minted for that sensor_id, or an admin token; a new-sensor code does not work. " +
	"An enrolled sensor must present its current sensor token. " +
	"A stored sensor token that Core no longer accepts is refused even alongside a valid code; re-enroll with --reset. " +
	"Before setup is finished, present the setup code printed in Core's logs. " +
	"Two devices with the same hostname, OS and architecture share one sensor_id: give one a different hostname."

// writeRegistrationRefused is the only unauthenticated refusal handleSensorRegister
// sends. Status and body are constant; put the reason in neither.
func writeRegistrationRefused(w http.ResponseWriter) {
	writeJSON(w, http.StatusUnauthorized, map[string]any{
		"error": "sensor registration not authorized",
		"code":  "enrollment_unauthorized",
		"hint":  registrationRefusalHint,
	})
}

// handleGenerateEnrollmentCode mints a short-lived, single-use sensor enrollment
// code. Admin only. POST /api/v1/enrollment-codes
//
// With no body (or an empty sensor_id) it mints a GENERIC new-sensor code. With
// {"sensor_id":"<existing sensor>"} it mints a RESET code BOUND to that sensor —
// the only way to re-enroll a stranded sensor whose Core token is still active,
// and which a generic code deliberately cannot do (beta-gate B1a).
func (s *Server) handleGenerateEnrollmentCode(w http.ResponseWriter, r *http.Request) {
	if s.Enroll == nil {
		s.Enroll = NewEnrollmentStore()
	}

	type enrollmentCodeRequest struct {
		SensorID string `json:"sensor_id"`
	}
	body := &enrollmentCodeRequest{}
	if r.Body != nil {
		// The body is optional, but a present malformed body must never silently
		// downgrade a requested reset into a generic enrollment code.
		decoder := json.NewDecoder(io.LimitReader(r.Body, 4096))
		var decoded *enrollmentCodeRequest
		if err := decoder.Decode(&decoded); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
			return
		} else if err == nil {
			if decoded == nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "request body must be a JSON object"})
				return
			}
			body = decoded
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
			return
		} else if err == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "request body must contain one JSON object"})
			return
		}
	}
	sensorID, canonical := normalizeSensorID(body.SensorID)
	if sensorID == "" && body.SensorID != "" {
		// Whitespace alone names no sensor. Falling through would silently turn the
		// requested reset into a generic code.
		writeInvalidSensorID(w)
		return
	}

	if sensorID != "" {
		// Bind to any EXISTING sensor identity — whether its token is currently active
		// (stranded local copy) OR was revoked by an admin (deliberate reactivation).
		// Keying on row existence (not active-token state) is what lets an admin bring
		// a revoked sensor back on purpose, while still refusing generic re-enrollment
		// of that same id (beta-gate B1a). If the id never existed, it is a fresh
		// enrollment: the admin should mint a generic code instead.
		exists, err := s.DB.SensorExists(sensorID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to check sensor state"})
			return
		}
		if !canonical {
			if !exists {
				writeInvalidSensorID(w)
				return
			}
			logGrandfatheredSensorID(sensorID)
		}
		if !exists {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": "no sensor with that sensor_id exists to reset; omit sensor_id to mint a generic new-sensor code",
			})
			return
		}
		code, exp := s.Enroll.GenerateForSensor(sensorID)
		writeJSON(w, http.StatusCreated, map[string]any{
			"enrollment_code": code,
			"type":            "reset",
			"sensor_id":       sensorID,
			"expires_at":      exp.UTC().Format(time.RFC3339),
			"note":            "reset code BOUND to sensor " + sensorID + " — present it via --enroll-code to re-enroll that specific stranded sensor. Single use; expires soon.",
		})
		return
	}

	code, exp := s.Enroll.Generate()
	writeJSON(w, http.StatusCreated, map[string]any{
		"enrollment_code": code,
		"type":            "new_sensor",
		"expires_at":      exp.UTC().Format(time.RFC3339),
		"note":            "give this to a NEW sensor via --enroll-code (or VEDETTA_ENROLL_CODE). Single use; expires soon.",
	})
}
