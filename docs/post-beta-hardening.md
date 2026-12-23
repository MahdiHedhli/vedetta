# Post-Beta Hardening Backlog

Non-blocking items surfaced by the public-beta security review (Sol **GO** on
`89185fe`). None are beta-gating; none grant access or privilege escalation.
Ready to file as GitHub issues.

---

## 1. Canonicalize `sensor_id` (trim/normalize whitespace) — ADDRESSED (#48)

`sensor_id` is `hostname-os-arch` and was not canonicalized, so whitespace
variants (`...-arm64` vs `...-arm64 `) registered as *distinct* identities.

- **Rule:** Core trims surrounding whitespace first, on registration, reset-code
  minting and the redemption memory. A *canonical* id is then non-empty, at most
  255 bytes, valid UTF-8, and contains no whitespace, control or other
  non-printable character. Case is preserved.
- **New identity, non-canonical id:** `400
  {"error":"invalid sensor_id","code":"invalid_sensor_id"}`. No enrollment code is
  spent. Minting a reset code for such an id gets the same answer, as does a
  `sensor_id` that is whitespace only (it no longer yields a generic code).
- **Identity enrolled before the rule:** still accepted with its own sensor token, an
  admin token, or a reset code bound to it; Core logs this once per process. A
  caller with none of those gets the same `400` whether or not the row exists.
- **Known limit:** a row whose stored id has *surrounding* whitespace no longer
  matches the trimmed id. Every other sensor route already trimmed the reported id
  and refused such a sensor, so it could register but never report. Enroll it as a
  new sensor and remove the old entry.
- **Sensor side:** the sensor trims the id it derives and changes nothing else. A
  hostname with whitespace *inside* the resulting id is left alone: an enrolled
  sensor keeps working, a new one is refused until the host is renamed.
- **Not done, on purpose:** folding a machine-id into the sensor-side id. It would
  give every already enrolled sensor a new identity and strand its token. Two devices
  sharing hostname, OS and architecture still need distinct hostnames.
- **Where:** `backend/internal/api/sensor_id.go`, `handleSensorRegister`,
  `handleGenerateEnrollmentCode`, `sensor/internal/client/core.go`.

## 2. Move `is_primary` election entirely behind the admin route — ADDRESSED (#49)

`is_primary` was client-controlled on *any* authenticated registration, so a
newly-enrolled sensor (with a valid code) could send `is_primary:true` and demote
the current primary.

- **Rule:** registration honours `is_primary` only when the request carries an admin
  bearer. For an enrollment code, setup code, or sensor token, Core drops the flag
  before anything is written and adds `"primary_request_ignored": true` to the
  response.
- **Unchanged:** the first sensor becomes primary automatically, and a fleet with no
  active primary repairs itself on the next registration, whoever makes it. The
  store functions keep their contract; the decision is made in the handler.
- **Choosing a primary:** an admin uses the dashboard or
  `PUT /api/v1/sensor/{sensor_id}/primary`.
- **Sensor side:** `--primary` is still sent, because Core and sensors upgrade
  independently and an older Core honours it. When Core reports the request as
  ignored, the sensor logs one hint per process.
- **Where:** `handleSensorRegister`, `sensor/internal/client/core.go`.

## 3. Tighten enrollment recovery window + existence oracle — LOW / informational

1. Idempotent recovery (#44) lasts ~15 min *from redemption* and codes TTL ~15 min
   *from mint*, so a redeemable `(code, sensor_id)` can be exposed ~30 min from
   mint. Document precisely and/or shorten the redemption-memory TTL.
2. The register endpoint returns distinct 401 bodies for existing vs. unknown
   `sensor_id` (a rate-limited existence oracle). Consider a uniform 401 body.

- **Impact:** LOW / informational — neither grants access.
- **Where:** `backend/internal/api/router.go` (redemption-replay branch),
  `backend/internal/api/enrollment.go` (TTLs).

## 4. Return 500 (not 409) for genuine internal DB errors on register — cosmetic

The mint-block error `switch` maps any non-sentinel `ProvisionSensorToken` error to
`409` ("retry"). A genuine internal DB error is therefore reported as retryable.

- **Fix:** keep `409` only for `ErrSensorExists` / `ErrSensorNotFound` / true
  UNIQUE conflicts; return `500` otherwise.
- **Where:** `backend/internal/api/router.go` (mint block error `switch`).

---

### Also tracked elsewhere
- Rotate the UniFi credentials that leaked into a review transcript (owner action;
  never in the repo).
- Behavioral-sharing telemetry redesign (domain-free `behavior_summary_v2` →
  Privacy Pass + OHTTP → Prio/DAP) — see the project notes; a design brief +
  Sol red-team precede implementation.
