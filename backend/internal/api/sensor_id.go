package api

import (
	"log"
	"net/http"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// maxSensorIDBytes bounds a sensor_id. The sensor derives it as hostname-os-arch
// and a DNS name is at most 253 bytes, so real identities fit comfortably.
const maxSensorIDBytes = 255

// normalizeSensorID trims surrounding whitespace and reports whether the result is
// a canonical identity: non-empty, at most maxSensorIDBytes, valid UTF-8, and free
// of whitespace, control and other non-printable characters.
//
// Case is preserved on purpose. Folding it, like deriving the id from anything
// other than what the sensor reports, would give an already enrolled sensor a
// different identity.
func normalizeSensorID(raw string) (id string, canonical bool) {
	id = strings.TrimSpace(raw)
	if id == "" || len(id) > maxSensorIDBytes || !utf8.ValidString(id) {
		return id, false
	}
	for _, r := range id {
		// encoding/json replaces invalid UTF-8 with U+FFFD before we see it, so the
		// replacement character stands for "was not valid UTF-8".
		if r == utf8.RuneError || unicode.IsSpace(r) || !unicode.IsPrint(r) {
			return id, false
		}
	}
	return id, true
}

// invalidSensorIDHint is constant, like the rest of the answer: it may not depend on
// the id or on what is stored.
const invalidSensorIDHint = "Rename the host. A sensor_id is built from the hostname; " +
	"it must not contain whitespace or control characters and can be at most 255 bytes long."

func writeInvalidSensorID(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"error": "invalid sensor_id",
		"code":  "invalid_sensor_id",
		"hint":  invalidSensorIDHint,
	})
}

// grandfatheredSensorIDs remembers which pre-existing non-canonical identities were
// already logged. Only ids with a stored row are added, so it cannot grow past the
// fleet size.
var grandfatheredSensorIDs sync.Map

// logGrandfatheredSensorID notes, once per process, that an identity enrolled
// before normalizeSensorID existed is still accepted. %q keeps any control
// character in the id from reaching the log verbatim.
func logGrandfatheredSensorID(sensorID string) {
	if _, seen := grandfatheredSensorIDs.LoadOrStore(sensorID, struct{}{}); !seen {
		log.Printf("Sensor %q has a non-canonical sensor_id from an earlier release; it keeps working, but a new enrollment under that id would be refused", sensorID)
	}
}
