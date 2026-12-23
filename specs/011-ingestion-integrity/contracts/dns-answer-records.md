# Contract: DNS Answer Records

Two optional fields on each query in `POST /api/v1/sensor/dns`. The existing `answers`
list is still sent, and detectors keep using it.

```json
{
  "domain": "www.example",
  "query_type": "HTTPS",
  "client_ip": "192.0.2.20",
  "answers": ["192.0.2.1"],
  "answer_records": [
    { "type": "HTTPS", "ttl": 300, "data": "1 . alpn=h2,h3 ipv4hint=192.0.2.1" }
  ],
  "answers_truncated": false
}
```

| Field | Meaning |
| --- | --- |
| `type` | Standard record type name, or `TYPE<n>` |
| `ttl` | Seconds, as received |
| `data` | Record data as text, at most 255 bytes |
| `answers_truncated` | Records were left out or their data was cut |

At most 16 records are sent per query.

## Storage

Core stores the records in event metadata as `dns_answer_records` and the flag as
`dns_answers_truncated`. The AdGuard poller uses the same key and shape. Records are
kept and deleted together with their event.

## Use

- Records are context for the operator.
- ECH, HTTP/3, CDN and alternate endpoints never affect a score, a finding or a
  priority. Ordinary sites publish them.
- Service-binding data is not a statement about which address a device contacted.
- Data comes from the network and is not trusted. Display it as text.

## Visibility

Records are seen only in DNS that the sensor or AdGuard can read. Encrypted DNS to an
outside resolver is not visible. The Windows source provides answers without a TTL.

## Constitution Check

Passive only: the records come from packets already captured. The count and size limits
bound storage on a Raspberry Pi 4. AdGuard stays optional. The fields stay local and
are not part of telemetry.
