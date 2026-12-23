# Contract: Validation Fixtures and Report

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
  ]
}
```

`external` names inputs kept elsewhere in the repository. Paths there are relative to
the repository root.

## Fixture

```json
{
  "schema": 1,
  "suite": "detector.dga",
  "cases": [
    {
      "id": "dga.control.positive",
      "class": "control_positive",
      "origin": "sensor_dns",
      "events": [],
      "expect": {
        "inserted": 1,
        "duplicate": 0,
        "rejected": 0,
        "findings": [{ "detector": "dga", "count": 1 }]
      }
    }
  ]
}
```

| Class | Purpose |
| --- | --- |
| `positive` | Must be detected |
| `negative` | Must not be detected |
| `near_match` | Looks close to a detection and must not be one |
| `benign` | Ordinary traffic |
| `allowlist` | Behaviour at the allowlist boundary |
| `suppression` | Behaviour at the suppression boundary |
| `control_positive`, `control_negative` | Known results that prove the harness can tell the two apart |

Private and public resolver addresses may not appear in fixtures. Write
`@private-1`, `@resolver-1` and so on. The runner replaces them in Go.

## Report

Written to the path in `VEDETTA_VALIDATION_REPORT`.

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
- dispositions do not add up, or differ from `expect`

## Constitution Check

Fixtures use synthetic values only and pass the repository sanitation check. The
harness runs offline inside the backend tests and adds no dependency.
