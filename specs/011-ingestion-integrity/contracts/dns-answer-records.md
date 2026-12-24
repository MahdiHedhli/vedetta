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
| `answers_truncated` | A size limit cut something, see below |

At most 16 records are sent per query.

`answers_truncated` means that a size limit cut something: a list ended early, a name
was too long to send, or the data of a record was shortened. The sensor, the AdGuard
poller and Core each set it for their own limits. It does not say that the lists are
complete otherwise. A record type that is not reported, a malformed record, or an
unrelated record of the additional section leaves it unset.

## Storage

Core stores the records in event metadata as `dns_answer_records` and the flag as
`dns_answers_truncated`. The AdGuard poller uses the same key and shape. Records are
kept and deleted together with their event.

## Use

- Records are context for the operator.
- Core looks up the addresses of A and AAAA records, and the targets and the `ipv4hint`
  and `ipv6hint` addresses of HTTPS and SVCB records, in threat intelligence, like any
  other answer. A sensor reports the additional addresses of an HTTPS response only
  here. A response can hold nothing else, and a listed target would otherwise go unseen. A value that is also in
  `answers` is looked up once.
- Only such a match counts. The records never reach the rebinding, bypass or beacon
  detectors.
- ECH, HTTP/3, CDN and alternate endpoints never affect a score, a finding or a
  priority. Ordinary sites publish them.
- Core skips a record that is malformed, and a last value that the size limit may have
  cut.
- Service-binding data is not a statement about which address a device contacted.
- Data comes from the network and is not trusted. Display it as text.

## Visibility

Records are seen only in DNS that the sensor or AdGuard can read. Encrypted DNS to an
outside resolver is not visible. The Windows source provides answers without a TTL.

## Constitution Check

Passive only: the records come from packets already captured. The count and size limits
bound storage on a Raspberry Pi 4. AdGuard stays optional. The fields stay local and
are not part of telemetry.
