# Spec: Ingestion Integrity and Detection Validation

> Feature directory: `specs/011-ingestion-integrity/`
> Status: In Progress
> Backlog: not yet assigned (roadmap item "P0: Scanner correctness, ingestion integrity and detection validation")
> Created: 2026-12-23

## Summary

Every record that reaches Vedetta ends in one known disposition, every loss Vedetta
can see is counted and shown, and detector tests prove which cases actually ran.

## Motivation & Evidence

The replay-safe pipeline from spec 007 already stops retries from creating duplicate
events. It does not tell an operator what was lost, rejected or cut short on the way:

- `/api/v1/sensor/dns` skips records with no domain or client and does not count them.
- The sensor counts its own queue drops, but only writes them to its local log.
- Collection health stores the size of the last batch, not totals.
- Detector state in memory expires by age but needs a fixed entry limit as well.
- The collector corpus is checked in Lua only. Nothing replays fixtures through Core
  and proves each one was exercised.

A quiet dashboard can therefore mean "nothing happened" or "we did not see it".

### Roadmap acceptance

> Account for every expected fixture event and its disposition, preserve correct
> event-time asset attribution and trusted metadata, reject invalid input safely, and
> measure CPU/RAM/storage/latency against an explicit baseline on representative
> home/SMB hardware. No unexplained loss or false passing validation.

"What this spec cannot close" below lists the parts of that paragraph that need
hardware or a live network.

## What already exists

This work extends the following and does not replace it.

| Area | Today | Where |
| --- | --- | --- |
| One processing path | Every source goes through one processor, with one result per record | `backend/internal/processing/processor.go` |
| Replay safety | Existence is checked twice, the second time under `mutationMu`. Detector state rolls back if the event is not stored | `processor.go`, `backend/internal/dnsintel/event_state.go` |
| Trusted metadata | Tags, scores, identity and outcome that Core owns are removed from incoming records and kept only as source material | `backend/internal/processing/hardening.go` |
| Stable event IDs | IDs derive from normalized content plus the sensor's observation ID, or the collector's upstream ID | `backend/internal/api/ingest_id.go` |
| Collection health | Per-source state, last attempt, last success, last batch size, last error | `backend/internal/store/detection_health.go`, `GET /api/v1/health/detection` |
| AdGuard and Pi-hole polling | 16 MiB response limit, AdGuard burst backfill, future-skew guard, oldest-first ordering | `backend/internal/dnspoller/` |
| Sensor DNS capture | libpcap on Unix, ETW on Windows. Bounded queues, query/response pairing, retrying delivery | `sensor/internal/dnscap/`, `sensor/cmd/vedetta-sensor/main.go` |
| Passive discovery | ARP, DHCP, mDNS and SSDP parsing with a bounded host queue | `sensor/internal/passive/` |
| Collector corpus | Synthetic UniFi logs with expected output, checked against the Lua transform | `specs/001-unifi-log-ingestion/corpus/`, `collector/test/` |

## User Stories

- As a homelab user, I want to see how many records each source sent, lost or had
  rejected, so that I can tell a quiet network from a broken sensor.
- As a small business operator, I want one bad record to be refused with a reason
  without holding up the good ones around it.
- As an operator on a Raspberry Pi 4, I want memory to stay bounded when a device
  floods the network with new names.
- As a contributor, I want the test run to fail if a detector fixture is missing,
  changed or skipped, so that a green run means the detectors were exercised.

## Requirements

Each requirement belongs to one work package (WP).

| WP | Scope | Branch |
| --- | --- | --- |
| WP1 | Core accounting and input bounds | `intake-integrity-0cip72` |
| WP2 | Detector state bounds | `intake-integrity-0cip72` |
| WP3 | Sensor DNS records, fuzzing, health report | `intake-integrity-0cip72-sensor` |
| WP4 | AdGuard Home compatibility | `intake-integrity-0cip72-adguard` |
| WP5 | Validation harness and benchmarks | `intake-integrity-0cip72-validation`, stacked on WP1 and WP2 |

### Functional

| ID | Requirement | WP |
| --- | --- | --- |
| FR-1 | Every record received ends as inserted, duplicate, rejected, merged or failed, and the five add up to received | WP1 |
| FR-2 | A record over a limit, or missing a required field, is rejected with a fixed reason. A rejection is final and is never reported as a failure, because senders retry failures | WP1 |
| FR-3 | Long lists and `raw_log` are truncated, and the event records which field was cut | WP1 |
| FR-4 | One invalid record does not affect the others in its batch | WP1 |
| FR-5 | Totals per source survive a Core restart and appear in detection health | WP1 |
| FR-6 | Core accepts an optional health report in the sensor heartbeat and counts each loss once, across retries and sensor restarts | WP1 |
| FR-7 | Each detector's state has a fixed entry cap with least-recently-seen eviction, and a counter for evictions | WP2 |
| FR-8 | State held per entry is bounded | WP2 |
| FR-9 | An event that is not stored leaves detector state as it was, including when the table is full | WP2 |
| FR-10 | The sensor reports answer records with type, TTL and data, including HTTPS, SVCB, CAA and HINFO, within fixed limits | WP3 |
| FR-11 | Query types that the capture library does not name are reported by their standard name or as `TYPE<n>`, never as `Unknown` | WP3 |
| FR-12 | The sensor reports its queue and capture losses to Core | WP3 |
| FR-13 | DNS and passive discovery parsers are fuzzed with seeds in the test source | WP3 |
| FR-14 | The AdGuard poller works with the supported 0.107.x releases and with 1.0.1 and 1.0.2 | WP4 |
| FR-15 | AdGuard bursts, restarts, timeouts and malformed responses neither lose nor repeat records that AdGuard still retains | WP4 |
| FR-16 | Fixtures run end to end through Core. The run checks the disposition and findings of every event | WP5 |
| FR-17 | Validation fails on a missing or empty fixture, an unexpected hash or count, a skipped case, or a failed control | WP5 |
| FR-18 | The validation report lists the cases that ran, not only an exit status | WP5 |
| FR-19 | Fixtures cover restart, retry, delay, reordering, duplicates, malformed neighbours and attribution by event time | WP5 |

### Non-Functional

| ID | Requirement | WP |
| --- | --- | --- |
| NFR-1 | Full detector tables keep Core within 200 MB on a Raspberry Pi 4 | WP2 |
| NFR-2 | Detector cost per event does not grow with the number of tracked entries | WP2 |
| NFR-3 | Old sensors work with a new Core, and new sensors with an old Core | WP1, WP3 |
| NFR-4 | No new required dependency or service | all |
| NFR-5 | Benchmarks record CPU, memory, storage and latency with the hardware they ran on | WP5 |

### Context, not evidence

ECH, HTTP/3, CDN and alternate endpoints found in service-binding records are stored
as context. Their presence never adds to a score, creates a finding or raises a
priority. A target, address or address hint counts only if threat intelligence lists it, as with
any other answer. Encrypted DNS remains a visibility limit: Vedetta cannot see queries
it cannot read.

## Constitution Check

| Constraint | Applies? | How this feature complies |
| --- | --- | --- |
| L2 native sensor split | Yes | Capture, parsing and loss counts stay in the native sensor |
| Pi-hole optional | Yes | AdGuard work improves an optional source. Native sensor plus Core is still complete |
| Passive-first | Yes | No new probes. Answer records come from packets already captured |
| V1 scope (no LAN scan/exploit) | Yes | Nothing is scanned or verified |
| Hardware floor (Pi 4, 200 MB) | Yes | Every table, list and field gets a limit. Hardware numbers remain open, see below |
| SNR re-tune for new sources | Yes | No new source. New DNS context never scores |
| Privacy / opt-in telemetry | Yes | Counters and answer records stay local. Telemetry payloads do not change |
| Environment data handling | Yes | Fixtures are synthetic: RFC 5737 and RFC 3849 addresses, `.example` names |
| Wire compatibility | Yes | All new fields are optional and existing ones keep their meaning |
| New migration only | Yes | One new table in migration 031. Migration 032 switches off three built-in rules |

## Signal-to-Noise Impact

No new detector is introduced. These effects are worth knowing:

- Wildcard whitelist rules never matched and now do. Names below a rule's domain skip
  the DGA, tunnel, beacon, rebinding and resolver-bypass checks. Threat intelligence
  still applies. This includes the built-in rules, except the three for shared hosting
  suffixes, which migration 032 switches off so that nothing changes for those names.
- Responses that start with an alias are now checked for rebinding and resolver bypass
  by their first address. Before, they were checked by the alias.
- Threat intelligence is matched against all received answers and against address
  records, so listed addresses beyond the stored ones now produce findings.
- Rejected and truncated records become visible in health, so a misconfigured sender
  will show up there.
- When the firewall table is full, a displaced tuple is first-seen again if it
  returns. This can repeat a low-priority event but cannot hide one.
- When the beacon or rebinding table is full, history for the least recently seen
  entry is lost. The plan describes the trade-off, and evictions are counted.

## What this spec cannot close

These need equipment or a live network. They stay open after all five packages land.

- CPU, memory, storage and latency on a Raspberry Pi 4 or typical SMB hardware.
  Numbers from a development machine are not a substitute.
- The 72-hour live UniFi signal-to-noise gate from spec 001.
- Real UDP syslog loss between a gateway and the collector. Lost datagrams leave no
  trace that the collector could count.
- Event loss inside Windows ETW. The sensor reports capture counters as unsupported
  there.
- An upgrade of a real AdGuard Home installation from 0.107.x to 1.0.x with its
  existing query log.

## Out of Scope

- **Encrypted sensor spool (issue #56).** Records queued in sensor memory are lost if
  the sensor restarts while Core is down. A spool needs key storage, shedding and
  corruption handling on three platforms, so it gets its own spec. This spec counts
  the losses that a running sensor sees.
- **Lease and acknowledgement for scan work (issue #106).** Queued scans can be lost
  if the sensor stops after fetching them. That is a job queue, not event intake.
- **Collector disk buffering.** `collector/config/fluent-bit.conf` sets
  `Retry_Limit 5` and no filesystem storage, so the collector drops its chunks when
  Core is down for longer than its retries last. This is a coverage gap. Closing it
  costs continuous SD-card writes on the smallest supported hardware, so it needs a
  decision of its own.
- **New sources and detectors.** They come after the existing ones can be validated.

## Open Questions

- [ ] Should collector disk buffering be an option for installs with an SSD?
- [ ] Should the entry caps be configurable? They are constants until measured load
      shows that one size does not fit.
