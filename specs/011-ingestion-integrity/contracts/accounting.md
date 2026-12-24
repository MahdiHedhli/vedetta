# Contract: Record Accounting

## Dispositions

Each record in a request ends in exactly one of these:

| Disposition | Meaning | Sender retries? |
| --- | --- | --- |
| `inserted` | Stored as a new event | No |
| `duplicate` | An event with this ID is already stored | No |
| `rejected` | Refused for good, with a reason | No |
| `merged` | Joined with its matching query or response in the same request, which is stored as one event | No |
| `failed` | Not stored because of an error in Core | Yes |

    received = inserted + duplicate + rejected + merged + failed

`truncated` is a note on a record, not a disposition. A truncated record is also
counted under one of the five.

A record is merged only if the event that carries it is stored. If that event failed or
was rejected, the joined record counts the same way, so a failed delivery and its retry
together count one merge. When a stored pair is delivered again, the event is a duplicate
and its other half is merged again, as before.

Counts describe deliveries. A batch that is retried is received again, and the part
that was stored the first time counts as duplicate. The AdGuard and Pi-hole pollers read a
short overlap again on each poll. Records in it count again, as duplicate or rejected.

## Reject reasons

| Reason | When |
| --- | --- |
| `domain_too_long` | Domain over 1,024 bytes of text |
| `field_too_long` | Another single-value field over its limit |
| `metadata_too_large` | Metadata over 64 KiB even without lists and `raw_log` |
| `missing_client` | DNS record without a client address |
| `missing_domain` | DNS record without a domain |
| `unsupported_event_type` | Event type that Core does not accept |
| `missing_event_identity` | Record with neither a timestamp nor an upstream ID. For a sensor DNS row the ID is `observation_id`. With an ID alone, a row is stored under the time of receipt |
| `malformed_record` | Record that cannot be decoded |
| `request_too_large` | Request body over the endpoint's limit |

## Limits

| Field | Limit | Over the limit |
| --- | --- | --- |
| Domain | 1,024 bytes of received text, without a trailing dot | Reject |
| Short single values | 64 bytes | Reject |
| Process name | 256 bytes | Reject |
| Metadata | 64 KiB as encoded JSON | Shorten the lists and `raw_log` further. Reject only if that is not enough |
| DNS answers | 32 entries of 255 bytes | Truncate and record the field |
| DNS answer records | 16 entries, 255 bytes of data and 64 of type | Truncate and record the field |
| Tags | 32 entries of 64 bytes | Truncate and record the field |
| `raw_log` | 8 KiB | Truncate and record the field |

The domain limit counts the text that Core receives. DNS allows 253 bytes on the wire,
but a byte that is not UTF-8 arrives as U+FFFD (3 bytes) or as a `\DDD` escape (4
bytes), so a legal name can be 1,012 bytes long here. Such names are typical of DNS
tunnels and must reach the detectors.

Fields within their own limits can still encode to more than 64 KiB, because a control
character takes six bytes in JSON. Core counts the encoding without HTML escapes. If it
is too large, Core removes entries from the end of `dns_answer_records`, then
`dns_original_answers`, then `dns_answers`, and then shortens `raw_log`, until it fits.
It rejects the event only if the remaining metadata is too large by itself.

Whenever Core shortens `dns_answers` or `dns_answer_records` it also sets
`dns_answers_truncated`, the flag that a [sensor sends](dns-answer-records.md) for the
same reason.

Limits on stored answers do not limit detection. When Core shortens the answers or
records of an event, it looks up the first 1,024 different values it received in threat
intelligence, and adds up to 32 matches beyond those that the stored answers give.

## Go type

`processing.ProcessRecordResult` gains two fields. A rejected record has no `Err`.

```go
Rejected     bool   `json:"rejected"`
RejectReason string `json:"reject_reason,omitempty"`
```

## Responses

Existing keys keep their names and meaning.

- `POST /api/v1/sensor/dns` adds `received`, `accepted`, `inserted`, `duplicates`,
  `rejected`, `merged`, `truncated` and `reject_reasons`. Some of these are already
  present in some responses; they are now always present.
- `POST /api/v1/ingest` adds `truncated` and `reject_reasons`. Its existing `rejected`
  key is `rejected` + `failed` in the terms above, and that stays so for compatibility.
  Its `failed` key gives the failed records alone, so subtract it to get the refused
  ones, which is also the sum of `reject_reasons`. No other response and no counter
  mixes the two.

`reject_reasons` is an object of reason to count, for example `{"missing_client": 2}`.

## Stored counters

Table `collection_source_counters`, migration 031. The key matches collection health:
`collector`, `sensor:<id>`, `adguard`, `pihole`.

| Column | Type |
| --- | --- |
| `source_id` | `TEXT PRIMARY KEY` |
| `received_total`, `inserted_total`, `duplicate_total`, `rejected_total`, `merged_total`, `failed_total`, `truncated_total`, `source_dropped_total`, `capture_dropped_total` | `INTEGER NOT NULL DEFAULT 0` |
| `source_epoch` | `TEXT NOT NULL DEFAULT ''` |
| `source_dropped_seen`, `capture_dropped_seen` | `INTEGER NOT NULL DEFAULT 0` |
| `previous_epoch` | `TEXT NOT NULL DEFAULT ''` |
| `previous_source_dropped_seen`, `previous_capture_dropped_seen` | `INTEGER NOT NULL DEFAULT 0` |
| `last_reject_reason` | `TEXT NOT NULL DEFAULT ''` |
| `updated_at` | `TIMESTAMP NOT NULL` |

The epoch and `seen` columns support the [sensor health report](sensor-health.md).

## Detection health

A source in `GET /api/v1/health/detection` gains, once something was counted for it:

```json
"counters": {
  "received": 1200, "inserted": 1100, "duplicates": 60, "rejected": 5,
  "merged": 35, "failed": 0, "truncated": 2,
  "source_dropped": 0, "capture_dropped": 0,
  "last_reject_reason": "missing_client"
}
```

Totals are cumulative since the table was created. If `counters` is absent, nothing was
measured: the source has not delivered or reported anything since then, it is not a
counted source (firewall connectors), or Core could not read the table. A client must not
show that as zero.

## Constitution Check

Additive responses and one new table, so older sensors and collectors keep working.
Counters hold no addresses, names or record contents, and stay local.
