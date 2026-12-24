# Resource Baseline: Ingestion Integrity

> Spec: `specs/011-ingestion-integrity/spec.md` (NFR-5, task T5.7)
> Measured: 2026-12-23
> Command: `bash scripts/bench-baseline.sh`

These numbers come from one shared cloud VM. They show whether this branch costs more
than `main`, and give a first reading against the constitution's targets. They do not
show what Vedetta costs on a Raspberry Pi 4 or on SMB hardware.

## Against the targets

| Measure | Target | Cloud VM, x86-64 | Raspberry Pi 4 | SMB hardware |
| --- | --- | --- | --- | --- |
| Core memory (RSS), idle | < 200 MB | 18.9 to 19.8 MiB | not measured, needs hardware | not measured, needs hardware |
| Core CPU, idle | < 5 % | < 0.03 % of one core | not measured, needs hardware | not measured, needs hardware |
| Core memory after 10,000 DNS events | < 200 MB | 30.4 to 31.4 MiB | not measured, needs hardware | not measured, needs hardware |
| Core memory, peak in that test | < 200 MB | 30.7 to 31.6 MiB | not measured, needs hardware | not measured, needs hardware |

Idle CPU used less than one clock tick, which is the smallest amount the system
reports, in each of three 30-second windows.

Core ran on a new database, with **no threat feeds loaded**, no scanner, no pollers and
no dashboard open. A real installation holds feeds and devices and will use more. The
plan has the memory of completely full detector tables, which this load does not reach.

To fill in a hardware column, run this on that machine from a checkout of the
repository:

```bash
bash scripts/bench-baseline.sh
```

It needs Go, a C compiler, libpcap headers, curl and git, and prints the tables as
Markdown. If `/tmp` is in memory there, set `TMPDIR` to a directory on the disk that
Vedetta would use. Otherwise the storage times are too good.

## Machine

- Shared cloud VM, x86-64: Intel Xeon at 2.10 GHz, 4 virtual cores, 16 GB memory
- Go 1.27.5, temporary database on ext4
- `main` is commit `7981d7101b`, the branch is commit `0a18ccdc4c` plus the benchmark files

Each version was measured three times, alternating between them. Other work was running
on the VM at first:

| Run | 1-minute load before | 1-minute load after |
| --- | ---: | ---: |
| `main` 1 | 1.00 | 3.79 |
| branch 1 | 1.53 | 0.87 |
| `main` 2 | 0.87 | 0.67 |
| branch 2 | 0.67 | 0.98 |
| `main` 3 | 0.98 | 0.83 |
| branch 3 | 0.83 | 0.66 |

The benchmark itself accounts for most of a load near 1. DGA scoring is a guide to the
noise: its code is the same in both versions, and the medians still differ by 15 %.

## Branch compared with `main`

Median of three runs, with the lowest and highest in brackets.

### Time

| Benchmark | `main` | Branch | Events/s, branch |
| --- | --- | --- | ---: |
| Process a batch of 100 DNS events | 146 ms (144 to 152) | 143 ms (137 to 148) | 700 |
| `/sensor/dns`, 100 rows for 50 lookups | 55.9 ms (49.3 to 66.3) | 56.7 ms (55.0 to 60.7) | 1,765 rows |
| `/ingest`, 500 firewall records | 563 ms (530 to 601) | 645 ms (596 to 668) | 776 |
| Pair 100 query and response rows | 478 µs (455 to 501) | 418 µs (387 to 431) | 239,221 rows |
| Pair 5,000 query and response rows | 27.4 ms (26.1 to 28.5) | 26.0 ms (24.5 to 26.1) | 192,134 rows |
| DGA score | 0.93 µs (0.92 to 1.02) | 1.07 µs (1.07 to 1.08) | 937,207 |
| Beacon, known pair, 50,000 pairs held | 0.64 µs (0.61 to 0.66) | 0.90 µs (0.86 to 0.94) | 1,105,339 |
| Beacon, new pair, 50,000 pairs held | 2.10 µs (1.52 to 2.11) | 1.36 µs (1.27 to 1.45) | 736,920 |
| Rebinding, known domain, 25,000 domains held | 494 µs (446 to 533) | 0.43 µs (0.43 to 0.54) | 2,328,831 |
| Rebinding, new domain, full table | 1,141 µs (1,070 to 1,147) | 1.20 µs (1.02 to 1.38) | 831,255 |
| Parse a DNS query packet | 1.37 µs (1.19 to 1.69) | 1.39 µs (1.34 to 1.43) | 722,022 |
| Parse a DNS response packet | 3.43 µs (3.26 to 4.66) | 3.54 µs (3.07 to 3.54) | 282,646 |
| Parse an mDNS message | 5.77 µs (5.69 to 7.47) | 5.93 µs (5.44 to 6.45) | 168,691 |

The full rebinding table holds 25,000 domains on the branch. `main` has no limit and
held at least 50,000 in that benchmark.

This branch does not change the sensor, so the parse rows compare identical code.

### Memory allocated per call

| Benchmark | `main` | Branch |
| --- | ---: | ---: |
| Process a batch of 100 DNS events | 28.2 MB, 196,360 allocations | 28.3 MB, 198,909 allocations |
| `/sensor/dns`, 100 rows for 50 lookups | 14.8 MB, 96,995 allocations | 15.0 MB, 100,003 allocations |
| `/ingest`, 500 firewall records | 70.3 MB, 1,124,248 allocations | 74.2 MB, 1,184,921 allocations |
| Pair 100 query and response rows | 203 kB, 3,452 allocations | 196 kB, 2,809 allocations |
| Pair 5,000 query and response rows | 13.8 MB, 187,545 allocations | 12.6 MB, 150,061 allocations |
| DGA score | 237 B, 2 allocations | 237 B, 2 allocations |
| Beacon, known pair, 50,000 pairs held | 299 B, 1 allocation | 256 B, 1 allocation |
| Beacon, new pair, 50,000 pairs held | 1,163 B, 4 allocations | 172 B, 5 allocations |
| Rebinding, known domain, 25,000 domains held | 16 B, 1 allocation | 16 B, 1 allocation |
| Rebinding, new domain, full table | 102 B, 3 allocations | 152 B, 4 allocations |
| Parse a DNS query packet | 1,448 B, 18 allocations | the same |
| Parse a DNS response packet | 5,008 B, 29 allocations | the same |
| Parse an mDNS message | 8,656 B, 47 allocations | the same |

### Handler latency

Measured inside the process, without the network.

| Request | Percentile | `main` | Branch |
| --- | --- | --- | --- |
| `/sensor/dns`, 100 rows, 200 requests | p50 | 55.8 ms (48.4 to 66.6) | 56.1 ms (55.0 to 60.2) |
| | p95 | 66.8 ms (60.6 to 76.7) | 67.6 ms (66.9 to 74.7) |
| | p99 | 71.8 ms (69.0 to 82.6) | 74.6 ms (74.4 to 77.7) |
| `/ingest`, 500 records, 100 requests | p50 | 559 ms (517 to 597) | 656 ms (588 to 668) |
| | p95 | 637 ms (622 to 670) | 721 ms (689 to 755) |
| | p99 | 652 ms (647 to 694) | 747 ms (713 to 789) |

### Storage and process

| Measure | `main` | Branch |
| --- | --- | --- |
| Database after 10,000 DNS events | 15.00 MiB (14.99 to 15.00) | 15.00 MiB (15.00 to 15.03) |
| Growth per DNS event | 1,514 bytes (1,513 to 1,514) | 1,514 bytes (1,514 to 1,516) |
| Growth per firewall event | 2,632 bytes (2,630 to 2,632) | 2,631 bytes (2,631 to 2,632) |
| Core memory, idle | 19.9 MiB (19.1 to 20.0) | 19.6 MiB (18.9 to 19.8) |
| Core CPU, idle | < 0.03 % | < 0.03 % |
| Core memory after 10,000 DNS events | 39.9 MiB (38.6 to 41.5) | 30.8 MiB (30.4 to 31.4) |
| Core memory, peak | 39.9 MiB (39.0 to 42.3) | 31.5 MiB (30.7 to 31.6) |
| Time to send and store 10,000 DNS events | 12.8 s (12.1 to 16.4) | 12.5 s (11.9 to 13.9) |

## What stands out

- **`/ingest` is slower on the branch, by about 6 %.** The three runs above suggest
  more, so the benchmark was repeated on a quieter machine (load 1.0 to 1.5). Four
  alternating pairs of 100 requests gave a mean of 549 ms on `main` and 584 ms on the
  branch. Eight pairs of 25 requests gave 539 ms and 570 ms. That is 60 to 70 µs for
  each record. The limits decode each record's metadata once more to check it. With that
  step removed, 86 of the 121 extra allocations per record were gone. A CPU profile puts
  the checks at about 30 µs per record. The rest of the difference is not explained.
- **DNS events cost the same.** The differences in processing time and in `/sensor/dns`
  latency are within the spread of the runs.
- **Rebinding checks no longer depend on how many domains are tracked.** `main` looks at
  every tracked domain on each call.
- **A beacon check on a known pair takes about 0.3 µs longer**, because the branch also
  records how recently the pair was seen. That is small next to the 1.4 ms that a whole
  DNS event takes.
- **Core uses less memory after the load.** `main` reserves room for 32 timestamps for
  every beacon pair, including pairs seen once.

## How it was measured

- The script is described in its own header. Database benchmarks use a fixed number of
  calls, because the database grows with each one. The others run for one second.
- The load is synthetic: 20 clients, a pool of 300 names, and one name in five not seen
  before. It has no beacons and no names from a threat feed. The handler benchmarks create
  no findings, so the cost of storing one is not included.
- "Process" runs with 20 known devices, and looking up a device is part of its cost. The
  handler benchmarks have none, so do not compare the rows with each other.
- The memory test sends DNS events to a real Core process through `/ingest`. Outgoing
  requests are blocked, so no feed is downloaded.
- The mDNS benchmark starts at the UDP payload and leaves out decoding of the frame.
- For `main`, the new benchmark files and the script were copied into a temporary
  worktree of that commit. Existing benchmarks from this branch were copied as well, with
  the one constant they need.
- `BenchmarkDeduplicateGatewayEchoes` also has cases in which 5,000 rows are all for one
  lookup. They were not run on `main`.

## Still open

- [ ] Raspberry Pi 4
- [ ] Typical SMB hardware
- [ ] Core with real threat feeds loaded and a database of realistic size
- [ ] Sensor process memory and CPU while capturing
