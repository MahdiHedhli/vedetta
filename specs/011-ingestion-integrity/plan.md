# Plan: Ingestion Integrity and Detection Validation

> Spec: `specs/011-ingestion-integrity/spec.md`
> Status: In Progress
> Created: 2026-12-23

## Architecture Overview

No new service. The change adds counting and limits at the points records already
pass through.

| Component | Change |
| --- | --- |
| Native sensor | Sends answer records with queries and loss counters with the heartbeat |
| Core API | Counts each request, reports the counts, reads the sensor's health report |
| Processor | Checks limits before any lookup or detection, and returns rejections |
| Detectors | Cap in-memory state |
| Store | Keeps cumulative counters per source |
| AdGuard poller | Handles both release lines and the same answer record shape |
| Validation package | Replays fixtures through Core and writes a report |

## Data Flow

1. A source delivers a batch. Core counts what it **received**.
2. The adapter parses each record. One it cannot parse is **rejected**.
3. Sensor DNS pairs a query with its response. The absorbed half is **merged**,
   unless the event fails or is rejected, and then so is that half.
4. The processor applies limits. A record over a hard limit is **rejected**. Lists and
   `raw_log` are cut, and the event is marked truncated.
5. The processor looks up the event ID. A known one is a **duplicate**.
6. Identity, detection, suppression and storage run as they do today. The event is
   **inserted**, or **failed** if storage did not succeed.
7. Core adds the counts to the source's totals.

Failed is the only disposition that asks the sender to try again.

## Schema Changes

Migration `031_collection_counters.sql` adds one table, `collection_source_counters`,
keyed by the source IDs that collection health already uses. Columns are in
[`contracts/accounting.md`](contracts/accounting.md). No existing table changes.

Migration `032_shared_hosting_rules.sql` switches off three built-in whitelist rules, as
described under [SNR Tuning Plan](#snr-tuning-plan).

## API & Wire Contracts

- [`contracts/accounting.md`](contracts/accounting.md): dispositions, reject reasons,
  limits, responses and counters.
- [`contracts/sensor-health.md`](contracts/sensor-health.md): the heartbeat body.
- [`contracts/dns-answer-records.md`](contracts/dns-answer-records.md): answer records
  from the sensor and AdGuard.
- [`contracts/fixture-manifest.md`](contracts/fixture-manifest.md): fixtures, manifest
  and validation report.

Sensors and Core upgrade separately. An old Core ignores new fields and the heartbeat
body. A new Core accepts requests without them.

## Detection & Enrichment

### State bounds

Three detectors keep state in memory: beacon pairs, rebinding domains and first-seen
firewall tuples. Each table gets a fixed cap in addition to its expiry time. Adding a
key to a full table evicts the least recently seen entry in constant time. Order
follows arrival, not event timestamps. Expiry of rebinding history also follows that
order, so a check no longer has to look at every domain.

| Table | Cap | Heap when full | With the longest keys | Per entry |
| --- | --- | --- | --- | --- |
| Beacon pairs | 50,000 | 16 MiB seen once, 57 MiB with full windows | 67 MiB with full windows | at most 32 timestamps |
| Rebinding domains | 25,000 | 6 MiB | 11 MiB | one public and one private address |
| Firewall tuples | 25,000 | 5 MiB | | one timestamp |

Measured on linux/amd64 with 40-byte domain names (`BenchmarkDetectorStateMemory`).
A key holds at most 256 bytes. A longer name or tuple, which can be 1,012 bytes of text
for a legal name, is kept as a SHA-256 digest, so different names keep separate entries.
Findings still show the full name. The most expensive names are therefore the ones of
exactly 256 bytes: if every tracked name were that long, the beacon and rebinding tables
would hold 15 MiB more. Before, they could hold about 70 MiB more, and Core could pass
the 200 MB target.

Caps of 100,000, 50,000 and 50,000 were measured first. A process holding those tables
full used 293 MB, over the constitution's 200 MB target. With the caps above it used
160 MB. Measured again after keys were bounded, a process holding only the three full
tables used 122 to 134 MB with 40-byte names, 155 MB with 256-byte keys, and 153 MB with
1,008-byte names. Core with an empty database and no threat feeds loaded used 20 MB on
the same machine. The full-window case needs every one of 50,000 pairs to be queried 32 times
within two hours, so ordinary use stays well below it.

Cost of one call with a key not seen before, on a shared 4-core amd64 machine:

| Entries | Rebinding | Firewall | Beacon |
| --- | --- | --- | --- |
| 1,000 | 0.5 µs | 0.5 µs | 0.6 µs |
| 10,000 | 0.6 µs | 0.9 µs | 1.1 µs |
| 50,000 added | 1.4 µs | 1.0 µs | 1.7 µs |

These are short runs of 500 calls and vary by a factor of two or more. In the last row
the rebinding and firewall tables are at their cap of 25,000.

### What eviction costs

A cap means that enough new keys can displace older history. How that shows depends on
the detector:

- **Firewall.** A displaced tuple counts as first-seen if it returns. The event scores
  0.4 instead of 0.1. First-seen blocks are never hidden, but repeats may be reported
  again.
- **Rebinding.** A finding needs a public answer and then a private one. If 25,000
  other domains are seen between the two, the finding is missed.
- **Beacon.** A pair that is displaced starts again and needs 8 queries to be scored. To limit
  this, pairs seen more than once are kept in a separate half of the table and are
  evicted only after pairs seen once. A device that queries a stream of names once
  each can no longer displace a beacon that has made two contacts. Before the second
  contact, or when more than 25,000 other pairs also repeat within the beacon's
  interval, history can still be lost.

A larger cap moves these thresholds but does not remove them. Each detector counts its
evictions, so a table under pressure can be recognized.

### Rollback

The processor restores detector state when an event cannot be stored. If that event
had displaced another entry, the entry is put back on the detector's next call. A
failed event therefore costs no history however often it is retried. Two limits remain:

- If the displaced entry's own event arrives next and also fails, that entry's history
  starts again. Two failed events in a row can therefore cost one entry. Its state is
  saved before the entry is put back, so closing this needs a change in `event_state.go`.
- A failed event for an existing entry still refreshes how recently it was seen. Its
  contents are restored.

### Late events

A source can deliver old events between live ones, for example after a restart.

- **Beacon.** Samples are kept in event order. One older than the pair's window is left
  out, so late events cannot hide a beacon that is already in the window. If old samples
  arrive first and live ones follow, the gap between them has the same effect as any
  pause in a beacon: scoring recovers once 32 newer samples have replaced the old ones.
- **Beacon, future times.** A sample dated ahead of the others stays newest until live
  events pass it. Core limits event times to one hour ahead, so scoring of that pair can
  be affected for that long.
- **Rebinding.** The check uses the order of arrival, because the enricher passes it no
  event time. A public answer that arrives late, after the private one, is not reported.
  A private answer that arrives late, after a newer public one, is reported although the
  order was the other way round. Pollers deliver each page oldest first, which keeps this
  to backlogs that span deliveries. Fixing it needs a change in `enricher.go`.

### Which answer the detectors see

The rebinding and bypass detectors look at one value per event, `resolved_ip`. For
sensor DNS that is now the first address among the answers, or the first answer if there
is no address. Before, it was always the first answer, which for most public names is an
alias. Event IDs do not depend on it. Pi-hole reports only an alias, never an address, so
its events cannot show rebinding. If one response holds both a public and a private
address, only the first is checked.

### DNS context

Answer records are stored in event metadata. Existing detectors keep using the
`answers` list. No detector reads service-binding parameters.

## SNR Tuning Plan

No new source and no scoring change. The spec lists what becomes quieter or louder
because existing checks now see the right input. WP5 fixtures include benign, allowlist
and suppression cases to show that existing behaviour holds.

Built-in whitelist rules had no effect before wildcards matched, so each one was
reviewed. A rule stays if one owner stands behind every name it covers.

| Built-in rule | Decision |
| --- | --- |
| `*.amazonaws.com`, `*.akamaiedge.net`, `*.googleapis.com` | Removed, and switched off on upgrade. The provider gives names under them to its customers, so shared hosting suffixes don't identify an owner |
| `*.apple.com`, `*.icloud.com`, `*.cdn-apple.com`, `*.push.apple.com`, `*.google.com`, `*.googlecast.com`, `*.microsoft.com`, `*.windowsupdate.com`, `*.ubuntu.com`, `*.netflix.com`, `*.spotify.com` | Kept. The owner uses other domains for customer names, such as `googleusercontent.com` or `azurewebsites.net` |
| `*.ntp.org` | Kept. The project assigns the names. Pool addresses belong to volunteers |
| `*.local`, `_tcp.local`, `_udp.local`, `*.mcast.net` | Kept. Not public names, or a registry's own |
| `1.1.1.1` | Kept. An address, not affected by wildcards |

The migration changes a row only if name, pattern, tag and category are still the ones
Vedetta created. Rules that an operator added or edited are left alone.

## Failure Modes & Limits

| Situation | Result |
| --- | --- |
| Malformed record in a batch | That record is rejected, the rest are processed |
| Request body too large | The request is rejected with `request_too_large` |
| Storage fails | The record counts as failed, the sender retries, and stored neighbours become duplicates |
| Core is down | The sensor keeps up to 10 batches of 100 and counts what it drops. The collector retries 5 times |
| Core restarts | Totals continue. Detector history starts empty |
| Sensor restarts | A new epoch starts and Core keeps adding. Losses since the last heartbeat are not reported |
| Flood of new names | Tables stay at their caps and evictions rise |
| WAN scan storm | The collector samples firewall events above 2,000 per minute. It does not report how many it dropped |

## Constitution Check

The table in the spec holds for this approach. Points to watch:

- **Hardware floor.** The memory figures come from an amd64 machine. They support the
  choice of caps but do not prove the Raspberry Pi 4 target.
- **Migrations.** Only 031 and 032 are added. Earlier files are not edited.
- **Compatibility.** The meaning of existing response keys does not change, even where
  the new counters are more precise.
- **Native sensor split, Pi-hole optional, passive-first, privacy.** No new tension.

## Test Strategy

- **Unit.** Limits at, below and above each boundary. Detector cases for positive,
  negative, near-match and benign input. State caps, eviction order and rollback.
- **Fuzz.** DNS and passive discovery parsers, with seeds in Go source.
- **Store.** Migrations 031 and 032 on a fresh install and on an upgrade, and counters
  across a restart.
- **End to end.** WP5 fixtures through the real API and processor.
- **Race.** Detector and processor packages under `-race`.
- **Benchmarks.** Per-call cost and memory, with the machine recorded.
- **Manual, still open.** Raspberry Pi 4, live UniFi, real AdGuard upgrade.

## Rollback

Migration 031 only adds a table, which an older Core does not read. Migration 032 only
switches off rules that had no effect in an older Core. Sensors that send
the new fields keep working with an older Core.
