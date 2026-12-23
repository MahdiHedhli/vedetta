#!/usr/bin/env bash
# Measure the ingestion benchmarks and Core's resource use, and print the result as
# Markdown. See specs/011-ingestion-integrity/baseline.md for how to read it.
#
#   bash scripts/bench-baseline.sh
#
# Needs Linux, Go, a C compiler, libpcap headers, curl and git. Takes about three
# minutes on a 4-core cloud machine and longer on small hardware. Everything runs on
# a temporary database that is removed at the end. Set TMPDIR to choose the disk.
#
# A value that could not be measured is printed as "not measured" and makes the
# script exit with status 1. There are no pass or fail limits on the numbers.
set -euo pipefail

root="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
readonly root
readonly load_requests=100 load_per_request=100 settle_seconds=10 idle_seconds=30

die() { printf 'bench-baseline: %s\n' "$*" >&2; exit 1; }
note() { printf '%s\n' "$*" >&2; }

[ -r /proc/self/stat ] || die "this script reads /proc and runs on Linux only"
for tool in go curl git awk; do
  command -v "$tool" >/dev/null || die "$tool is required"
done

work="$(mktemp -d "${TMPDIR:-/tmp}/vedetta-bench.XXXXXX")"
core_pid=""
stop_core() {
  if [ -n "$core_pid" ]; then
    kill "$core_pid" 2>/dev/null || true
    wait "$core_pid" 2>/dev/null || true
    core_pid=""
  fi
}
trap 'stop_core; rm -rf "$work"' EXIT
trap 'exit 130' INT TERM
mkdir "$work/empty" "$work/tmp"
: >"$work/results"
missing=0

# --- Go benchmarks -----------------------------------------------------------

# bench <module> <package> <name pattern> <benchtime>
# Runs the compiled test directly: "go test" would mix log lines into the results.
bench() {
  local module="$1" package="$2" pattern="$3" benchtime="$4"
  local binary="$work/${module}-${package}.test"
  if [ ! -x "$binary" ]; then
    note "building $module/internal/$package"
    if ! (cd "$root/$module" && go test -c -o "$binary" "./internal/$package") >"$work/log" 2>&1; then
      tail -n 20 "$work/log" >&2
      note "could not build $module/internal/$package"
      return 0
    fi
  fi
  note "running $pattern"
  # A clean environment keeps VEDETTA_* settings of this machine out of the result.
  if (cd "$root/$module/internal/$package" && env -i PATH="$PATH" HOME="$work" TMPDIR="$work/tmp" \
    "$binary" -test.run '^$' -test.bench "$pattern" -test.benchtime "$benchtime" -test.benchmem) \
    >"$work/out" 2>"$work/log"; then
    grep '^Benchmark' "$work/out" >>"$work/results" || true
  else
    tail -n 20 "$work/out" "$work/log" >&2
    note "$pattern failed, its results are not used"
  fi
}

# metric <benchmark> <unit>: prints the value, or nothing if it was not measured.
metric() {
  awk -v name="$1" -v unit="$2" '
    { got = $1; sub(/-[0-9]+$/, "", got) }
    got == name { for (i = 3; i < NF; i += 2) if ($(i + 1) == unit) { print $i; exit } }
  ' "$work/results"
}

# cell <value> [suffix]
cell() {
  if [ -n "$1" ]; then printf '%s%s' "$1" "${2-}"; else printf 'not measured'; fi
}

# row <benchmark> <events per call> <description>
row() {
  local ns bytes allocs rate=""
  ns="$(metric "$1" ns/op)"; bytes="$(metric "$1" B/op)"; allocs="$(metric "$1" allocs/op)"
  if [ -n "$ns" ]; then
    rate="$(awk -v ns="$ns" -v events="$2" 'BEGIN { if (ns > 0) printf "%.0f", events * 1e9 / ns }')"
  else
    missing=1
  fi
  printf '| %s | %s | %s | %s | %s | %s |\n' "$3" "$2" \
    "$(cell "$ns")" "$(cell "$bytes")" "$(cell "$allocs")" "$(cell "$rate")"
}

# resource <description> <value> <suffix>
resource() {
  [ -n "$2" ] || missing=1
  printf '| %s | %s |\n' "$1" "$(cell "$2" "$3")"
}

# --- Core process ------------------------------------------------------------

rss_mb() { awk -v key="$1:" '$1 == key { printf "%.1f", $2 / 1024 }' "/proc/$core_pid/status"; }

# CPU ticks used by Core. The name field may hold spaces, so cut up to its bracket.
cpu_ticks() { sed 's/^.*) //' "/proc/$core_pid/stat" | awk '{ print $12 + $13 }'; }
uptime_seconds() { cut -d ' ' -f 1 /proc/uptime; }

# listen_port prints the port Core listens on. It asked for port 0, so the kernel
# picked a free one. Matching the socket to the process avoids any guess.
listen_port() {
  local fd inodes=" "
  for fd in "/proc/$core_pid/fd/"*; do
    fd="$(readlink "$fd" 2>/dev/null)" || continue
    case "$fd" in socket:*) fd="${fd#socket:[}"; inodes="$inodes${fd%]} " ;; esac
  done
  local hex
  hex="$(awk -v inodes="$inodes" '$4 == "0A" && index(inodes, " " $10 " ") { split($2, at, ":"); print at[2]; exit }' \
    "/proc/$core_pid/net/tcp")"
  [ -z "$hex" ] || printf '%d' "0x$hex"
}

# load_body <request>: DNS events as Fluent Bit [timestamp, record] pairs.
load_body() {
  awk -v request="$1" -v size="$load_per_request" -v start="$load_start" 'BEGIN {
    srand(request + 1); printf "["
    for (i = 0; i < size; i++) {
      name = sprintf("host%d.site%d.example", int(rand() * 5), int(rand() * 60))
      if (rand() < 0.2) name = sprintf("asset%d.batch%d.example", i, request)
      printf "%s[%d.%03d,{\"event_type\":\"dns_query\",\"domain\":\"%s\",\"query_type\":\"A\",\"source_ip\":\"192.0.2.%d\",\"resolved_ip\":\"198.51.100.%d\",\"server_ip\":\"192.0.2.53\",\"network_segment\":\"default\"}]",
        (i ? "," : ""), start + request * 5 + int(i / 20), (i % 20) * 50, name, 10 + int(rand() * 20), 1 + int(rand() * 254)
    }
    printf "]"
  }'
}

rss_idle="" cpu_idle="" rss_loaded="" rss_peak="" load_seconds="" load_start=0
measure_core() {
  note "building Core"
  if ! (cd "$root/backend" && go build -o "$work/vedetta" ./cmd/vedetta) >"$work/log" 2>&1; then
    tail -n 20 "$work/log" >&2
    return 0
  fi
  local token port="" tick start_ticks start_time i
  token="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
  printf 'Authorization: Bearer %s\n' "$token" >"$work/auth"
  # The empty PATH hides nmap, so Core cannot start its built-in network scan. Two of
  # the threat feeds have no off switch, so every outgoing request is sent to a proxy
  # address where nothing listens.
  env -i PATH="$work/empty" HOME="$work" TMPDIR="$work/tmp" \
    VEDETTA_PORT=0 VEDETTA_LISTEN_ADDR=127.0.0.1 VEDETTA_DB_PATH="$work/core.db" \
    VEDETTA_MIGRATIONS_DIR="$root/siem/migrations" VEDETTA_INGEST_TOKEN="$token" \
    VEDETTA_COMMUNITY_FEED_ENABLED=false VEDETTA_UPDATE_CHECK_ENABLED=false \
    HTTP_PROXY=http://127.0.0.1:1 HTTPS_PROXY=http://127.0.0.1:1 \
    "$work/vedetta" >"$work/core.log" 2>&1 &
  core_pid=$!
  for i in $(seq 1 120); do
    kill -0 "$core_pid" 2>/dev/null || { tail -n 20 "$work/core.log" >&2; core_pid=""; note "Core did not start"; return 0; }
    port="$(listen_port)"
    if [ -n "$port" ] && curl -fsS --noproxy '*' --max-time 2 -o /dev/null "http://127.0.0.1:$port/readyz" 2>/dev/null; then
      break
    fi
    port=""
    sleep 0.5
  done
  [ -n "$port" ] || { note "Core did not become ready"; return 0; }

  note "measuring idle Core for $idle_seconds s"
  sleep "$settle_seconds"
  tick="$(getconf CLK_TCK)"
  start_ticks="$(cpu_ticks)"; start_time="$(uptime_seconds)"
  sleep "$idle_seconds"
  cpu_idle="$(awk -v a="$start_ticks" -v b="$(cpu_ticks)" -v hz="$tick" -v from="$start_time" -v to="$(uptime_seconds)" \
    'BEGIN {
      # One clock tick is the smallest amount /proc can show.
      if (b == a) printf "< %.2f", 100 / hz / (to - from)
      else printf "%.2f", 100 * (b - a) / hz / (to - from)
    }')"
  rss_idle="$(rss_mb VmRSS)"

  note "sending $((load_requests * load_per_request)) events"
  load_start=$(($(date +%s) - 7200))
  for i in $(seq 0 $((load_requests - 1))); do load_body "$i" >"$work/body-$i"; done
  start_time="$(uptime_seconds)"
  for i in $(seq 0 $((load_requests - 1))); do
    if ! curl -sS --noproxy '*' --max-time 60 -H "@$work/auth" -H 'Content-Type: application/json' \
      --data-binary "@$work/body-$i" -o "$work/reply" "http://127.0.0.1:$port/api/v1/ingest" ||
      ! grep -Eq "\"inserted\": ?$load_per_request[,}]" "$work/reply"; then
      note "request $i was not stored in full, so the values after load are not used"
      head -c 500 "$work/reply" >&2 || true
      return 0
    fi
  done
  load_seconds="$(awk -v from="$start_time" -v to="$(uptime_seconds)" 'BEGIN { printf "%.1f", to - from }')"
  rss_loaded="$(rss_mb VmRSS)"
  rss_peak="$(rss_mb VmHWM)"
}

# --- Machine -----------------------------------------------------------------

cpu_model() {
  local model=""
  model="$(awk -F ': *' '/^model name/ { print $2; exit }' /proc/cpuinfo)"
  if [ -z "$model" ] && command -v lscpu >/dev/null; then
    model="$(LC_ALL=C lscpu | awk -F ': *' '/^Model name/ { print $2; exit }')"
  fi
  printf '%s' "${model:-unknown}"
}
board() { if [ -r /proc/device-tree/model ]; then tr -d '\0' </proc/device-tree/model; fi; }
commit() {
  git -C "$root" rev-parse --short=10 HEAD 2>/dev/null || { printf 'unknown'; return 0; }
}

load_before="$(cut -d ' ' -f 1-3 /proc/loadavg)"
started="$(date -u '+%Y-%m-%d %H:%M UTC')"

# Fixed iteration counts where the database grows with each call.
bench backend processing 'BenchmarkProcessDNSBatch100$' 50x
bench backend api 'BenchmarkSensorDNSHandler100Rows$' 200x
bench backend api 'BenchmarkIngestHandler500Pairs$' 100x
bench backend api 'BenchmarkPairDNSRows100$' 1s
bench backend api 'BenchmarkDeduplicateGatewayEchoes$/^distinct_pairs_5000$' 1s
bench backend dnsintel 'BenchmarkScoreDGA$' 1s
bench backend dnsintel 'BenchmarkBeaconScoreKnownPairFullTable$' 1s
bench backend dnsintel 'BenchmarkBeaconRecordNewPair$/^entries=50000$' 1s
bench backend dnsintel 'BenchmarkRebindingCheckKnownDomainFullTable$' 1s
bench backend dnsintel 'BenchmarkRebindingCheckNewDomain$/^entries=50000$' 1s
bench sensor dnscap 'BenchmarkParseDNSPacket$' 1s
bench sensor passive 'BenchmarkParseMDNSMessage$' 1s
measure_core
stop_core

# --- Report ------------------------------------------------------------------

board_name="$(board)"
printf '### Machine\n\n'
printf -- '- Date: %s\n' "$started"
printf -- '- Commit: %s%s\n' "$(commit)" "$([ -z "$(git -C "$root" status --porcelain 2>/dev/null)" ] || printf ' with uncommitted files')"
[ -z "$board_name" ] || printf -- '- Board: %s\n' "$board_name"
printf -- '- CPU: %s, %s cores, %s\n' "$(cpu_model)" "$(nproc)" "$(uname -m)"
printf -- '- Memory: %s MB\n' "$(awk '/^MemTotal:/ { printf "%.0f", $2 / 1024 }' /proc/meminfo)"
printf -- '- Go: %s\n' "$(cd "$root/backend" && go env GOVERSION)"
printf -- '- File system of the temporary database: %s\n' "$(df --output=fstype "$work" | tail -n 1)"
printf -- '- Load average before: %s, after: %s\n' "$load_before" "$(cut -d ' ' -f 1-3 /proc/loadavg)"

printf '\n### Cost per call\n\n'
printf '| Benchmark | Events per call | ns/op | B/op | allocs/op | events/s |\n'
printf '| --- | ---: | ---: | ---: | ---: | ---: |\n'
row BenchmarkProcessDNSBatch100 100 'Process a DNS batch'
row BenchmarkSensorDNSHandler100Rows 100 '`/sensor/dns`, 100 rows (50 lookups)'
row BenchmarkIngestHandler500Pairs 500 '`/ingest`, 500 firewall records'
row BenchmarkPairDNSRows100 100 'Pair query and response rows, 100'
row BenchmarkDeduplicateGatewayEchoes/distinct_pairs_5000 5000 'Pair query and response rows, 5,000'
row BenchmarkScoreDGA 1 'DGA score'
row BenchmarkBeaconScoreKnownPairFullTable 1 'Beacon, known pair, full table'
row BenchmarkBeaconRecordNewPair/entries=50000 1 'Beacon, new pair, full table'
row BenchmarkRebindingCheckKnownDomainFullTable 1 'Rebinding, known domain, full table'
row BenchmarkRebindingCheckNewDomain/entries=50000 1 'Rebinding, new domain, full table'
row BenchmarkParseDNSPacket/query 1 'Parse a DNS query packet'
row BenchmarkParseDNSPacket/response 1 'Parse a DNS response packet'
row BenchmarkParseMDNSMessage 1 'Parse an mDNS message'

printf '\n### Handler latency\n\n'
printf '| Request | p50 ms | p95 ms | p99 ms |\n| --- | ---: | ---: | ---: |\n'
latency() {
  local percent cells=""
  for percent in 50 95 99; do
    local value; value="$(metric "$1" "p$percent-ms")"
    [ -n "$value" ] || missing=1
    cells="$cells $(cell "$value") |"
  done
  printf '| %s |%s\n' "$2" "$cells"
}
latency BenchmarkSensorDNSHandler100Rows '`/sensor/dns`, 100 rows, 200 requests'
latency BenchmarkIngestHandler500Pairs '`/ingest`, 500 records, 100 requests'

printf '\n### Storage and process\n\n'
printf '| Measure | Value |\n| --- | ---: |\n'
stored="$(metric BenchmarkSensorDNSHandler100Rows stored-events)"
resource "Database after ${stored:-?} DNS events" "$(metric BenchmarkSensorDNSHandler100Rows db-MiB)" ' MiB'
resource 'Database growth per DNS event' "$(metric BenchmarkSensorDNSHandler100Rows bytes/event)" ' bytes'
resource 'Database growth per firewall event' "$(metric BenchmarkIngestHandler500Pairs bytes/event)" ' bytes'
resource 'Core memory (RSS), idle' "$rss_idle" ' MiB'
resource "Core CPU, idle over $idle_seconds s, share of one core" "$cpu_idle" ' %'
resource "Core memory (RSS) after $((load_requests * load_per_request)) DNS events" "$rss_loaded" ' MiB'
resource 'Core memory, peak' "$rss_peak" ' MiB'
resource "Time to store those events, 100 per request" "$load_seconds" ' s'

if [ "$missing" -ne 0 ]; then
  note "some values were not measured, see the messages above"
  exit 1
fi
