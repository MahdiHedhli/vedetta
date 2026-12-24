# Contract: Validation Fixtures and Report

The types are in `backend/internal/validation/manifest.go`. Unknown fields are refused
in the manifest and in fixtures.

## Manifest

`backend/internal/validation/testdata/manifest.json` lists every fixture. Validation
trusts nothing that is not listed.

```json
{
  "schema": 1,
  "total_cases": 8,
  "suites": [
    {
      "id": "detector.dga",
      "file": "detectors/dga.json",
      "sha256": "<64 hex digits>",
      "cases": 8,
      "controls": ["dga.control.positive", "dga.control.negative"]
    }
  ],
  "external": [
    {
      "path": "specs/001-unifi-log-ingestion/corpus/inputs/cef.log",
      "sha256": "<64 hex digits>",
      "lines": 5
    }
  ],
  "programs": [
    { "id": "collector-transform", "path": "collector/test/run_tests.lua", "min_passes": 19 }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `suites` | One entry per file under `testdata/`. `file` is relative to it |
| `external` | Inputs kept elsewhere, relative to the repository root. `lines: 0` is the only way to allow an empty one |
| `programs` | Test programs outside Go. The gate reads their output and requires at least `min_passes` passes and no failure |

After an intended fixture change, run `go run ./internal/validation/regen` from
`backend/`. It rewrites hashes and counts, and keeps the choice of external inputs and
programs. CI never runs it.

## Fixture

```json
{
  "schema": 1,
  "suite": "detector.dga",
  "defaults": {
    "sensor_dns": { "client_ip": "192.0.2.10", "query_type": "A" }
  },
  "cases": [
    {
      "id": "dga.control.positive",
      "class": "control_positive",
      "origin": "sensor_dns",
      "events": [
        { "at": [0], "record": { "domain": "xk7qz9vw3jh5tn2r.example" }, "want": ["inserted"] }
      ],
      "expect": {
        "inserted": 1,
        "duplicate": 0,
        "rejected": 0,
        "evidence": [{ "detector": "dga", "count": 1 }],
        "findings": [{ "detector": "dga", "count": 1 }]
      }
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `recent` | Places the events ten days back instead of at a fixed date, for cases with devices |
| `defaults` | Fields that complete every record of an origin. A `null` in a record leaves that field out |

### Case

| Field | Meaning |
| --- | --- |
| `id`, `class` | Unique name, and one of the classes below |
| `origin` | `sensor_dns`, `collector`, `adguard` or `unifi_rest`. Decides the route into Core |
| `note` | What the case shows, for the reader |
| `driver` | What happens around the deliveries, for example `restart`, `storage_failure`, `concurrent`, `deadline`, `core_unavailable` or `foreign_token`. Without one, events are only delivered in order |
| `setup` | Applied through the API first: `indicators`, `allowlist`, `suppress` and `devices`. A wildcard rule in `allowlist` uses `pattern` instead of `domain` |
| `events`, `expect` | See below |

| Class | Purpose |
| --- | --- |
| `positive` | Must be detected |
| `negative` | Must not be detected |
| `near_match` | Looks close to a detection and must not be one |
| `benign` | Ordinary traffic |
| `allowlist` | Behaviour at the allowlist boundary |
| `suppression` | Behaviour at the suppression boundary |
| `control_positive`, `control_negative` | Known results that prove the harness can tell the two apart |

### Event

| Field | Meaning |
| --- | --- |
| `record` | The record as the source sends it. The runner adds a time and an ID unless the record has them |
| `at` | Offsets in seconds from the base time, one event for each |
| `want` | The disposition of each delivery, in order. A rejection names its reason, as in `rejected:missing_client` |
| `owner` | Name of the `setup` device that the event must belong to. Without it, the event must have none |
| `stored_at` | The stored time where it is not the event's own: `received` or an RFC 3339 time |
| `stored` | More columns of the stored row, or dotted paths into its metadata, with their values |
| `origin`, `sensor` | Where they differ from the case |
| `batch` | Neighbouring events with the same value go into one request |
| `cut` | Sends the named batch with its body ending inside a record |
| `pair` | A Fluent Bit record time. The event is sent as `[pair, record]` |
| `file` | Sends every line of an external input as one record |

### Expect

The five dispositions are totals over all deliveries; `merged` and `failed` may be left
out when they are 0. `evidence` lists what the detectors recorded on events and may be
left out when empty. `findings` is always present and can also state `suppressed` and
`occurrences`. Anything beyond what a case states fails it.

`health` maps source IDs to the state that detection health must show after the last
delivery, for example `{"sensor:sensor-placeholder-1": "error"}`. States that a case
does not name are not checked.

### Placeholders

Some values may not appear in fixtures. The runner replaces these in Go:

| Placeholder | Becomes |
| --- | --- |
| `@private-N`, `@resolver-N` | A private address, or that of a public resolver |
| `{{vendor-N}}`, `{{doh-N}}`, `{{lookalike-N}}` | A name that Core knows as ordinary, the name of a public DNS-over-HTTPS service, or a name that only resembles one. `{{vendor-1:host}}` is a host below it |
| `{{name-N}}`, `{{text-N}}` | A domain name or a text of N bytes |
| `{{highbyte-N}}` | A name of N bytes on the wire whose labels are not UTF-8. As text it is about three times as long |

## Report

Written to the path in `VEDETTA_VALIDATION_REPORT`. With
`VEDETTA_VALIDATION_REQUIRED=1`, a run without that path or without every case fails.

```json
{
  "schema": 1,
  "manifest_sha256": "<64 hex digits>",
  "cases": [
    {
      "id": "dga.control.positive",
      "suite": "detector.dga",
      "status": "pass",
      "events_sent": 1,
      "dispositions": {
        "inserted": 1, "duplicate": 0, "rejected": 0, "merged": 0, "failed": 0
      }
    }
  ]
}
```

`events_sent` equals the sum of the dispositions for every case.

## Validation fails when

- the manifest or a listed file is missing or empty
- a hash, case count, line count or total differs
- a fixture file exists that the manifest does not list
- a case ID is repeated, or its class is unknown
- a listed case did not run or was skipped
- a suite has no positive or no negative control, or a control gives the wrong result
- a detector suite has no case of one of the classes
- the events of a case do not add up to its `expect`, or a delivery, a stored row, a
  counter, evidence or a finding differs from what the case states
- a pinned test program did not run, failed, or passed fewer tests than required

## Constitution Check

Fixtures use synthetic values only and pass the repository sanitation check. The
harness runs offline inside the backend tests and adds no dependency.
