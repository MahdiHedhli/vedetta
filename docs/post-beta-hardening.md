# Post-Beta Hardening Backlog

Non-blocking items surfaced by the public-beta security review (Sol **GO** on
`89185fe`). None were beta-gating; none granted access or privilege escalation.
All four are addressed. Each section records the behavior now in place.

---

## 1. Canonicalize `sensor_id` (trim/normalize whitespace) — ADDRESSED (#48)

`sensor_id` is `hostname-os-arch` and was not canonicalized, so whitespace
variants (`...-arm64` vs `...-arm64 `) registered as *distinct* identities.

- **Rule:** Core trims surrounding whitespace first, on registration, reset-code
  minting and the redemption memory. A *canonical* id is then non-empty, at most
  255 bytes, valid UTF-8, and contains no whitespace, control or other
  non-printable character. Case is preserved.
- **New identity, non-canonical id:** `400
  {"error":"invalid sensor_id","code":"invalid_sensor_id","hint":"…"}`. The hint is
  static text saying to rename the host. No enrollment code is spent. Minting a reset code for such an id gets the same answer, as does a
  `sensor_id` that is whitespace only (it no longer yields a generic code).
- **Identity enrolled before the rule:** still accepted with its own sensor token, an
  admin token, or a reset code bound to it; Core logs this once per process. A
  caller with none of those gets the same `400` whether or not the row exists.
- **Known limit:** a row whose stored id has *surrounding* whitespace no longer
  matches the trimmed id. Every other sensor route already trimmed the reported id
  and refused such a sensor, so it could register but never report. Enroll it as a
  new sensor and remove the old entry. If the old entry is the primary, use *Make
  Primary* on the new sensor first and then remove the old one; *Replace stale primary*
  (`replace-primary`) refuses it, because it compares trimmed ids.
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
  before anything is written. If the sensor is not primary afterwards, the response
  has `"primary_request_ignored": true`.
- **Unchanged:** the first sensor becomes primary automatically, and a fleet with no
  active primary repairs itself on the next registration, whoever makes it. The
  store functions keep their contract; the decision is made in the handler.
- **Choosing a primary:** an admin uses the dashboard or
  `PUT /api/v1/sensor/{sensor_id}/primary`.
- **Sensor side:** `--primary` is still sent, because Core and sensors upgrade
  independently and an older Core honours it. When Core reports the request as
  ignored, the sensor logs one hint per process.
- **Where:** `handleSensorRegister`, `sensor/internal/client/core.go`.

## 3. Tighten enrollment recovery window + uniform refusal — ADDRESSED (#50)

1. **Recovery window.** An enrollment code can be redeemed for 15 minutes from mint.
   Once redeemed, the same `(code, sensor_id)` returns the same token for 10 minutes
   (`redemptionTTL`, separate from the code lifetime), so a sensor that lost the
   first response can recover (#44). A `(code, sensor_id)` pair is therefore useful
   for at most 25 minutes from mint: 15 to redeem, plus 10 from the moment the token
   is stored. Replaying does not extend the window, and a revoked token is never
   replayed.
2. **Uniform refusal.** Every unauthenticated refusal on `POST /sensor/register` is
   the same `401` with the same body, whatever the reason: known or unknown id,
   removed sensor, missing, wrong, expired or spent code, invalid bearer, or setup not
   finished:

   ```json
   {"error":"sensor registration not authorized","code":"enrollment_unauthorized","hint":"…"}
   ```

   The hint is static text listing every remedy, including the least obvious one: a
   stored sensor token that Core no longer accepts is refused even alongside a valid
   code, so re-enroll with `--reset`. The status stays `401`, which sensors
   treat as final. A malformed request or a non-canonical id gets a `400` instead,
   which does not depend on what is stored. The other answers (`403` for a token of
   another sensor, `409` for a conflict) require a valid credential.
3. **Residual:** the refusals do the same database lookups for a known and an unknown
   id; no attempt is made to equalize timing below that. The per-address limit of
   5 registrations a minute applies to every request alike. Someone holding an unspent
   enrollment code can still learn that an id is new, because the code then enrolls it.

- **Where:** `backend/internal/api/enrollment.go` (TTLs), `handleSensorRegister`.

## 4. Return 500 (not 409) for genuine internal DB errors on register — ADDRESSED (#51)

Any error while storing the sensor token was mapped to `409` ("retry"), so an
internal database failure looked like a conflict.

- **`409`** is now only for a real conflict: the identity already exists
  (`ErrSensorExists`), it no longer exists to reset (`ErrSensorNotFound`), or SQLite
  reports a unique or primary-key violation (`ErrSensorTokenConflict`).
- **`500 {"error":"failed to provision sensor token"}`** is returned for everything
  else. The database error is logged by Core and never sent to the caller.
- **The code is given back.** When storing the token fails, the single-use code just
  spent becomes usable again with its original expiry, so the operator need not mint
  another. Only the request that spent the code can return it, and only after Core
  has confirmed that no token was stored, so a code still never yields two sensors.
- **Where:** `backend/internal/store/tokens.go`, `backend/internal/api/enrollment.go`,
  `handleSensorRegister`.

---

### Follow-ups
- `ValidateToken` reports a failed token read the same way as an unknown token, so a
  temporary database error is answered with `401` instead of `500`. Return the two
  separately and let callers answer `500` for the first.

### Also tracked elsewhere
- Rotate the UniFi credentials that leaked into a review transcript (owner action;
  never in the repo).
- Behavioral-sharing telemetry redesign (domain-free `behavior_summary_v2` →
  Privacy Pass + OHTTP → Prio/DAP) — see the project notes; a design brief +
  Sol red-team precede implementation.
