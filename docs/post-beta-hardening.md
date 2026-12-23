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

## 2. Move `is_primary` election entirely behind the admin route — LOW

`is_primary` is client-controlled on *any* authenticated registration, so a
newly-enrolled sensor (with a valid code) can send `is_primary:true` and demote
the current primary.

- **Impact:** LOW — needs a valid code; only affects primary election.
- **Fix:** move primary election to an admin-only endpoint; ignore client
  `is_primary` on self-registration (keep the auto-promote-first-sensor default).
- **Where:** `backend/internal/store/sensors.go` (`registerSensorOn` `makePrimary`),
  `backend/internal/api/router.go`.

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
