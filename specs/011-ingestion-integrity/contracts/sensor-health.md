# Contract: Sensor Health Report

An optional JSON body on the existing `POST /api/v1/sensor/heartbeat`. An empty body
stays valid. The response is `204` either way. Core reads at most 4 KiB. A Core that
does not know the body ignores it.

```json
{
  "health": {
    "epoch": "0123456789abcdef0123456789abcdef",
    "uptime_seconds": 3600,
    "dns": {
      "captured": 5000,
      "queue_dropped": 0,
      "delivery_dropped": 0,
      "unpaired_evicted": 0
    },
    "hosts": { "queue_dropped": 0 },
    "capture": { "supported": true, "kernel_dropped": 0, "interface_dropped": 0 }
  }
}
```

| Field | Meaning |
| --- | --- |
| `epoch` | 32 hex digits, new each time the sensor process starts |
| `uptime_seconds` | Seconds since the process started |
| `dns.captured` | DNS records read from capture. Not a loss |
| `dns.queue_dropped` | Dropped because the capture queue was full |
| `dns.delivery_dropped` | Dropped because the delivery queue was full or delivery had stopped |
| `dns.unpaired_evicted` | Released from the pairing buffer early because it was full. Still delivered, only without its other half. Not a loss |
| `hosts.queue_dropped` | Discovered hosts dropped because their queue was full |
| `capture.supported` | Whether the platform reports capture statistics |
| `capture.kernel_dropped`, `capture.interface_dropped` | Packets lost before the sensor could read them |

All counts are cumulative within an epoch.

## How Core counts

- `source_dropped` = `dns.queue_dropped` + `dns.delivery_dropped` + `hosts.queue_dropped`
- `capture_dropped` = `kernel_dropped` + `interface_dropped`

For each of the two sums:

| Report | Core does |
| --- | --- |
| Known epoch, value the same or higher | Adds the difference |
| New epoch | Adds the full value |
| Known epoch, lower value | Ignores it |

Core knows the last two epochs it saw from a sensor. A heartbeat that arrives after the
sensor restarted, or two processes that share one sensor identity, therefore count each
loss once. With three or more processes on one identity losses can be counted again.

A repeated heartbeat is therefore counted once. Core does not store `dns.captured` or
`dns.unpaired_evicted`.

## Limits of this report

- Losses between the last heartbeat and a sensor stop are not reported.
- With `supported: false`, zeros mean "not measured". Windows ETW is such a case.
- The heartbeat still proves only that the process can reach Core. It does not make a
  source healthy without stored events, as in spec 007.

## Constitution Check

The body is optional in both directions, so sensors and Core upgrade separately. It
carries counts only, with no addresses, names or interface details. The sensor remains
a native process and nothing new is captured.
