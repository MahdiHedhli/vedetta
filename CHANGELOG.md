# Changelog

All notable changes to Vedetta are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it leaves
beta.

## [Unreleased]

Public-beta hardening. Highlights in flight:

### Security
- Closed an unauthenticated sensor-registration hijack and an admin-bootstrap
  lockout; the last active admin token can no longer be revoked.
- Corrected the telemetry request-signing key so reporter uploads authenticate.
- Upgraded the service container toolchain off end-of-life Go/Alpine and added a
  binary-mode vulnerability scan to CI.

### Fixed
- Fresh databases now create the `suppression_rules` table (migration runner runs
  statement-by-statement with an asserted final-schema test).
- The sensor no longer deadlocks on shutdown and now reports dropped events and
  retries registration.
- The UniFi collector's syslog parser again accepts CEF and single-digit-day
  lines; the collector's ingest credential is provisioned from a shared secret.

### Changed
- The default `docker compose up` stack is Core + collector + frontend + telemetry
  (telemetry ships **on by default, opt-out**); only the central threat-network is
  behind a `community` profile.
- Removed a large binary from version control; corrected landing-page claims.
- The AdGuard Home poller reads the 1.0 query log, recovers queries logged while Core was
  stopped, and skips unreadable rows instead of failing the whole page.

### Added
- Core now accounts for every record it receives. Rows that were skipped or merged
  silently are counted per source, returned to the sender, and shown in detection
  health; oversized events are rejected individually, and an oversized request gets
  a 413 instead of an "invalid JSON" error.
- Wildcard domain rules in the whitelist, such as `*.x.example`, now match the names
  below that domain, though not the domain itself. They never matched in Core before.
  - You will see fewer behavioral DNS findings (generated names, tunneling, beaconing,
    rebinding, resolver bypass) for names under an enabled rule, whether built in or
    your own. Their events are tagged `whitelisted`. Threat intelligence matches are
    still reported.
  - Check your own wildcard rules: one that covers more than you meant had no effect
    until now.
  - The built-in rules for `*.amazonaws.com`, `*.akamaiedge.net` and
    `*.googleapis.com` are switched off, because shared hosting suffixes don't identify
    an owner. Detection for these names stays as it was, but the Threats page no longer
    hides their events as whitelisted. Rules that you added or edited are not touched,
    and you can switch these on again under Whitelist Rules.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `PRIVACY.md`, and issue templates.

<!-- Add a dated version section here when the first beta tag is cut, e.g.:
## [0.1.0-beta.1] - 2026-mm-dd
-->

## [0.1.0-beta.5]

Fixes a Core crash that ordinary AdGuard Home blocking can trigger. Upgrade Core and
every sensor. See the [release notes](docs/releases/v0.1.0-beta.5.md).

### Security
- Core no longer crashes on short IPv6 answers such as `::`, and a failure in one
  Pi-hole, AdGuard Home or UniFi cycle no longer stops Core.
- A sensor no longer stalls when Core refuses an oversized DNS batch or device report.
- Reset codes are cancelled when their sensor is removed or replaced as primary, or
  when a newer code is created.
- Reported text is quoted in Core's log, so it cannot forge log lines.
- Names that only end in the same characters as a trusted domain no longer skip the
  generated-name check.

### Changed
- The collector now applies the documented limit of 2,000 firewall events per 60
  seconds. It allowed bursts of 10,000 before.
