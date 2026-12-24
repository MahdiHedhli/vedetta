# Resource Baseline: Ingestion Integrity

> Spec: `specs/011-ingestion-integrity/spec.md` (NFR-5, task T5.7)
> Measured: 2026-12-24
> Command: `bash scripts/bench-baseline.sh`

These numbers come from one shared cloud VM. They show whether this branch costs more
than `main`, and give a first reading against the constitution's targets. They do not
show what Vedetta costs on a Raspberry Pi 4 or on SMB hardware.

## Against the targets

| Measure | Target | Cloud VM, x86-64 | Raspberry Pi 4 | SMB hardware |
| --- | --- | --- | --- | --- |
| Core memory (RSS), idle | < 200 MB | 19.5 to 19.6 MiB | not measured, needs hardware | not measured, needs hardware |
| Core CPU, idle | < 5 % | at most 0.03 % of one core | not measured, needs hardware | not measured, needs hardware |
| Core memory after 10,000 DNS events | < 200 MB | 30.1 to 30.3 MiB | not measured, needs hardware | not measured, needs hardware |
| Core memory, peak in that test | < 200 MB | 30.4 to 30.6 MiB | not measured, needs hardware | not measured, needs hardware |

Idle CPU used no more than one clock tick, which is the smallest amount the system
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
- `main` is commit `7981d7101b` plus the benchmark files, the branch is commit
  `a9fc1b6d17`

Each version was measured three times, alternating between them:

| Run | 1-minute load before | 1-minute load after |
| --- | ---: | ---: |
| `main` 1 | 1.23 | 0.85 |
| branch 1 | 0.85 | 0.84 |
| `main` 2 | 0.84 | 2.01 |
| branch 2 | 2.01 | 1.02 |
| `main` 3 | 1.02 | 0.81 |
| branch 3 | 0.81 | 1.00 |

The benchmark itself accounts for most of a load near 1. Three rows are a guide to the
noise, because their code is the same in both versions: the medians differ by 9 % for
DGA scoring, 14 % for a DNS query packet and 16 % for a DNS response packet. Smaller
differences than that say nothing.

## Branch compared with `main`

Median of three runs, with the lowest and highest in brackets.

### Time

| Benchmark | `main` | Branch | Events/s, branch |
| --- | --- | --- | ---: |
| Process a batch of 100 DNS events | 146 ms (137 to 155) | 118 ms (94 to 120) | 849 |
| `/sensor/dns`, 100 rows for 50 lookups | 58.7 ms (56.4 to 60.0) | 45.2 ms (42.3 to 47.3) | 2,214 rows |
| `/ingest`, 500 firewall records | 561 ms (536 to 573) | 574 ms (556 to 618) | 871 |
| Pair 100 query and response rows | 446 µs (381 to 582) | 420 µs (398 to 447) | 237,846 rows |
| Pair 5,000 query and response rows | 23.1 ms (22.2 to 29.5) | 24.8 ms (21.4 to 26.3) | 201,872 rows |
| DGA score | 0.87 µs (0.86 to 1.03) | 0.95 µs (0.94 to 1.07) | 1,056,190 |
| Beacon, known pair, 50,000 pairs held | 0.59 µs (0.54 to 0.64) | 0.73 µs (0.72 to 0.88) | 1,371,740 |
| Beacon, new pair, 50,000 pairs held | 1.90 µs (1.60 to 1.90) | 1.55 µs (1.25 to 1.63) | 643,501 |
| Rebinding, known domain, 25,000 domains held | 488 µs (394 to 780) | 0.36 µs (0.34 to 0.51) | 2,757,860 |
| Rebinding, new domain, full table | 1,513 µs (1,113 to 1,528) | 1.11 µs (1.01 to 1.19) | 904,159 |
| Parse a DNS query packet | 1.47 µs (1.33 to 1.60) | 1.27 µs (1.18 to 1.28) | 789,889 |
| Parse a DNS response packet | 3.58 µs (3.35 to 4.22) | 3.01 µs (3.00 to 3.07) | 331,895 |
| Parse an mDNS message | 5.83 µs (5.56 to 7.25) | 5.51 µs (4.70 to 5.67) | 181,357 |

The full rebinding table holds 25,000 domains on the branch. `main` has no limit and
held at least 50,000 in that benchmark.

This branch does not change the sensor, so the parse rows compare identical code.

### Memory allocated per call

| Benchmark | `main` | Branch |
| --- | ---: | ---: |
| Process a batch of 100 DNS events | 28.2 MB, 196,353 allocations | 4.8 MB, 102,935 allocations |
| `/sensor/dns`, 100 rows for 50 lookups | 14.8 MB, 96,997 allocations | 3.3 MB, 51,892 allocations |
| `/ingest`, 500 firewall records | 70.3 MB, 1,123,990 allocations | 69.3 MB, 1,102,850 allocations |
| Pair 100 query and response rows | 203 kB, 3,452 allocations | 196 kB, 2,809 allocations |
| Pair 5,000 query and response rows | 13.8 MB, 187,544 allocations | 12.6 MB, 150,062 allocations |
| DGA score | 237 B, 2 allocations | 237 B, 2 allocations |
| Beacon, known pair, 50,000 pairs held | 299 B, 1 allocation | 256 B, 1 allocation |
| Beacon, new pair, 50,000 pairs held | 1,112 B, 4 allocations | 172 B, 5 allocations |
| Rebinding, known domain, 25,000 domains held | 16 B, 1 allocation | 16 B, 1 allocation |
| Rebinding, new domain, full table | 102 B, 3 allocations | 152 B, 4 allocations |
| Parse a DNS query packet | 1,448 B, 18 allocations | the same |
| Parse a DNS response packet | 5,008 B, 29 allocations | the same |
| Parse an mDNS message | 8,656 B, 47 allocations | the same |

### Handler latency

Measured inside the process, without the network.

| Request | Percentile | `main` | Branch |
| --- | --- | --- | --- |
| `/sensor/dns`, 100 rows, 200 requests | p50 | 58.4 ms (55.2 to 60.1) | 43.9 ms (42.2 to 46.4) |
| | p95 | 73.5 ms (72.5 to 74.0) | 59.9 ms (52.2 to 61.5) |
| | p99 | 77.8 ms (76.2 to 81.4) | 64.2 ms (59.1 to 66.2) |
| `/ingest`, 500 records, 100 requests | p50 | 558 ms (528 to 570) | 564 ms (541 to 617) |
| | p95 | 629 ms (628 to 666) | 669 ms (635 to 696) |
| | p99 | 677 ms (672 to 692) | 693 ms (666 to 704) |

### Storage and process

| Measure | `main` | Branch |
| --- | --- | --- |
| Database after 10,000 DNS events | 15.00 MiB (14.99 to 15.01) | 15.02 MiB (15.00 to 15.02) |
| Growth per DNS event | 1,515 bytes (1,513 to 1,515) | 1,515 bytes (1,514 to 1,516) |
| Growth per firewall event | 2,633 bytes (2,632 to 2,633) | 2,632 bytes (2,631 to 2,632) |
| Core memory, idle | 19.8 MiB (19.8 to 19.9) | 19.6 MiB (19.5 to 19.6) |
| Core CPU, idle | at most 0.03 % | at most 0.03 % |
| Core memory after 10,000 DNS events | 40.2 MiB (40.1 to 41.6) | 30.3 MiB (30.1 to 30.3) |
| Core memory, peak | 40.6 MiB (40.1 to 42.1) | 30.5 MiB (30.4 to 30.6) |
| Time to send and store 10,000 DNS events | 12.8 s (10.5 to 13.4) | 8.7 s (8.4 to 9.8) |

## What stands out

- **DNS events cost about a fifth less time and allocate far less memory.** Most of
  it is one change that has nothing to do with accounting: `main` compiles a regular
  expression for every whitelist rule and every event, and the branch does not. Measured
  before and after that commit alone, a batch went from 199,001 to 107,161 allocations
  and from 28.4 to 5.0 MB. Without it, the branch cost the same as `main` in an earlier
  measurement.
- **`/ingest` costs about the same.** The medians on the branch are 1 to 6 % higher and
  the ranges overlap. An earlier version of the branch was 6 % slower in a longer
  comparison, because it decoded the metadata of each record once more. That is gone,
  and the branch now makes 2 % fewer allocations than `main`. Three runs cannot show
  whether a difference of a few percent remains.
- **Rebinding checks no longer depend on how many domains are tracked.** `main` looks at
  every tracked domain on each call.
- **A beacon check on a known pair takes about 0.15 µs longer**, because the branch also
  records how recently the pair was seen. That is small next to the 1.2 ms that a whole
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
  the constants they need.
- `BenchmarkDeduplicateGatewayEchoes` also has cases in which 5,000 rows are all for one
  lookup. They were not run on `main`.

## Still open

- [ ] Raspberry Pi 4
- [ ] Typical SMB hardware
- [ ] Core with real threat feeds loaded and a database of realistic size
- [ ] Sensor process memory and CPU while capturing
