# Tasks: Ingestion Integrity and Detection Validation

> Plan: `specs/011-ingestion-integrity/plan.md`
> Status: In Progress
> Created: 2026-12-23

Work packages 1 to 4 are independent. Package 5 builds on 1 and 2. A box is ticked
when its verification has been run on the branch that holds the work.

## WP1: Core accounting and input bounds (FR-1 to FR-6)

- [x] T1.1 — Add migration 031 and the counter store.
      Files: `siem/migrations/031_collection_counters.sql`, `backend/internal/store/`
      Verify: fresh-install and upgrade tests, totals survive reopening the database
- [x] T1.2 — Apply limits in the processor and return rejections with a reason.
      Files: `backend/internal/processing/`
      Verify: tests at, below and above each limit. A rejected record stores nothing
- [x] T1.3 — Count every record on `/ingest` and `/sensor/dns`, and extend both
      responses.
      Files: `backend/internal/api/`
      Verify: received equals the sum of the dispositions, for mixed batches too
- [ ] T1.4 — Count records from the AdGuard and Pi-hole pollers.
      Files: `backend/internal/dnspoller/`
      Verify: records without a client or domain are counted as rejected
      Note: every record that reaches the processor is counted, and a rejected one no
      longer stops the poll. Records that a poller skips itself, for want of a client or
      domain, are not counted yet
- [x] T1.5 — Read the heartbeat health report.
      Files: `backend/internal/api/`, `backend/internal/store/`
      Verify: empty body, repeated report, new epoch, lower value, body over 4 KiB
- [x] T1.6 — Show counters in detection health.
      Verify: API test, and documentation in `docs/schema.md`
- [x] T1.7 — Look up received answers and address records, not only the stored answers.
      Verify: `TestAnswersBeyondTheStoredOnesAreMatched`
- [x] T1.8 — Make wildcard whitelist rules match, without a regular expression per event.
      Files: `backend/internal/store/whitelist.go`
      Verify: `TestDomainPatternMatching`, `TestWildcardWhitelistRulesMatchSubdomains`
- [x] T1.9 — Drop the built-in rules for shared hosting suffixes, and switch them off on
      upgrade where they are unmodified.
      Files: `siem/migrations/032_shared_hosting_rules.sql`, `backend/internal/store/`
      Verify: `TestSeededRulesLeaveOutSharedHosting`,
      `TestUpgradeDisablesOnlyUnmodifiedSharedHostingDefaults`

## WP2: Detector state bounds (FR-7 to FR-9, NFR-1, NFR-2)

- [x] T2.1 — Cap beacon, rebinding and firewall state with constant-time eviction and
      a counter for each.
      Files: `backend/internal/dnsintel/state_bounds.go`, `beacon.go`, `rebinding.go`,
      `firewall.go`
      Verify: `TestBeaconStateIsCapped`, `TestRebindingStateIsCapped`,
      `TestFirewallStateIsCapped`
- [x] T2.2 — Bound what each entry holds.
      Verify: `TestBeaconWindowDoesNotGrow`, `TestFirewallKeyLengthIsBounded`,
      `TestLongNamesAreKeptAsDigests`
- [x] T2.3 — Keep rollback correct when a table is full.
      Verify: `TestRolledBackEventDoesNotEvict`,
      `TestRolledBackExistingEntryIsRestoredAndEvictable`,
      `TestStateBoundStaysConsistent`,
      `TestFailedPersistenceRestoresStateOfLongNames`
- [x] T2.4 — Give the rebinding detector a replaceable clock.
      Verify: `TestRebindingExpiryRemovesOldDomains`
- [x] T2.5 — Add positive, negative, near-match and benign cases for the rebinding and
      bypass detectors.
      Verify: `rebinding_test.go`, `bypass_test.go`
- [x] T2.6 — Measure memory and cost per call, and set the caps from the result.
      Verify: `BenchmarkDetectorStateMemory` and the three per-call benchmarks
- [x] T2.8 — Keep late events from hiding a running beacon.
      Verify: `TestBeaconSurvivesLateSamples`
- [ ] T2.7 — Show evictions in collection health.
      Files: `backend/internal/dnsintel/enricher.go`, `backend/internal/api/router.go`
      Note: waits for the open branch that also changes `enricher.go`

## WP3: Sensor DNS records, fuzzing and health (FR-10 to FR-13)

- [ ] T3.1 — Decode answer records, including HTTPS, SVCB, CAA and HINFO, within the
      contract limits.
      Files: `sensor/internal/dnscap/`
      Verify: tests from synthetic packets, including truncated and oversized ones
- [ ] T3.2 — Name every query type.
      Verify: types 13, 64, 65 and 257, and one unassigned type
- [ ] T3.3 — Fuzz the DNS and passive discovery parsers.
      Files: `sensor/internal/dnscap/`, `sensor/internal/passive/`
      Verify: seeds pass in the ordinary test run, plus a timed fuzz run
- [ ] T3.4 — Send queue and capture counters with the heartbeat.
      Verify: values never fall within an epoch, and an older Core still answers 204

## WP4: AdGuard Home compatibility (FR-14, FR-15)

- [ ] T4.1 — Confirm the published 1.0.1 and 1.0.2 releases and their query log format
      from upstream sources.
- [ ] T4.2 — Test the poller against synthetic responses from both release lines.
      Files: `backend/internal/dnspoller/`
- [ ] T4.3 — Cover bursts, restarts, timeouts, malformed responses and watermark
      recovery.
- [ ] T4.4 — Store AdGuard answers in the shared answer record shape.

## WP5: Validation harness and benchmarks (FR-16 to FR-19, NFR-5)

- [x] T5.1 — Add the manifest, fixtures and a runner that sends them through Core.
      Files: `backend/internal/validation/`
      Verify: `TestFixtures`. Every case gets a database built from the migrations
      Note: records reach Core through the API, the AdGuard poller or the UniFi
      connector. The connector's sink and the enricher are wired in the test as in
      `backend/cmd/vedetta`, so a change there has to be repeated here
- [x] T5.2 — Fail closed. Add a test for each way validation must fail.
      Files: `scripts/tests/validation-report-gate.py`, `scripts/tests/validation-gate-test.sh`
      Verify: `TestLoadFailsClosed` for the fixtures, the gate test for a finished run
- [x] T5.3 — Cover every case class for every detector.
      Verify: `TestEveryDetectorHasASuite` reads the detector names from the code
      Note: allowlist cases use rules for exact names, and `dns_rebinding.allowlist_wildcard`
      a wildcard rule
- [x] T5.4 — Replay the collector corpus as an external input.
      Files: `collector/test/run_tests.lua`
      Verify: the manifest pins the corpus. The Lua tests refuse empty files and pass on
      Lua 5.1 and 5.4. The normalized CEF and iptables events are sent to Core
- [x] T5.5 — Cover restart, retry, delay, reordering, duplicates and attribution by
      event time.
      Files: `backend/internal/validation/testdata/scenarios/`
      Verify: each case states the disposition of every delivery of every event
- [x] T5.6 — Write the report and check it in CI.
      Files: `.github/workflows/validation.yml`
      Verify: the workflow's commands, run locally
- [x] T5.7 — Record baseline benchmarks with the machine they ran on.
      Files: `scripts/bench-baseline.sh`, `specs/011-ingestion-integrity/baseline.md`
      Verify: three alternating runs against `main`. Raspberry Pi 4 and SMB hardware stay
      open below

## Open after all packages

- [ ] CPU, memory, storage and latency on a Raspberry Pi 4 and typical SMB hardware
- [ ] 72-hour live UniFi signal-to-noise gate
- [ ] Real UDP syslog loss between gateway and collector
- [ ] Event loss inside Windows ETW
- [ ] Upgrade of a real AdGuard Home installation

## Constitution Check

- Passive only. No task adds a scan or an outbound connection.
- Pi-hole and AdGuard stay optional. WP1, WP2, WP3 and WP5 pass without them.
- Two new migrations. No committed migration is edited.
- Fixtures are synthetic and pass the repository sanitation check.
- No task may change a score because of ECH, HTTP/3 or an alternate endpoint.

## Final Gate

- [ ] Builds and tests green: backend, sensor, frontend
- [ ] Fresh-install migration chain applies cleanly
- [ ] Validation report lists every case in the manifest
- [ ] Docs updated: `docs/schema.md`, `docs/roadmap.md`, `docs/backlog.md`
- [ ] Constitution check confirmed again on the result
