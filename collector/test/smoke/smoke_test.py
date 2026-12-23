#!/usr/bin/env python3
"""Container smoke test for the Vedetta collector image.

The golden suites next door (run_tests.lua, test_parser.py) check the Lua transform
and the parser regex without Fluent Bit. This one builds the real image, runs it with
the shipped configuration, and checks what reaches Core over HTTP, so a base image
update cannot change delivery without a failing test.

A stub HTTP server stands in for Core ("backend:8080"). Phases, in one container:

  corpus      every corpus input with a golden file, over UDP 5140
  rollup      wan_drops.log inside one live 15-minute window -> exactly one event
  pihole      the tail -> parser -> Lua path for DNS lines
  retry-500   Core answers 500 to the first attempts of each chunk; nothing is lost
  retry-401   the same with 401 (Core up, ingest token not accepted yet)

It fails closed: missing or unknown corpus files, zero inputs, zero events, extra or
duplicate events, a wrong Authorization header, a container exit, or any warning or
error in the collector log that a phase did not provoke are all failures.

Needs Linux, Docker, and Python 3.9+ (standard library only). Usage:

  python3 collector/test/smoke/smoke_test.py
  python3 collector/test/smoke/smoke_test.py --base-image fluent/fluent-bit:X.Y

--base-image replaces the Dockerfile's FROM for this run only, to compare versions.
"""
import argparse
import datetime as dt
import http.server
import json
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

COLLECTOR = pathlib.Path(__file__).resolve().parents[2]
CORPUS = COLLECTOR.parent / "specs" / "001-unifi-log-ingestion" / "corpus"
TOKEN = "smoke-placeholder-token"
INGEST_PATH = "/api/v1/ingest"
UTC = dt.timezone.utc

FLUSH_SECONDS = 5            # [SERVICE] Flush
SETTLE_SECONDS = FLUSH_SECONDS + 3   # long enough for an unwanted extra event to show
ROLLUP_WINDOW_SECONDS = 900  # unifi_transform.lua
RETRY_FAILURES = 3           # failed attempts per chunk; must stay below Retry_Limit
RETRY_TIMEOUT = 150          # Fluent Bit backs off exponentially with jitter

# Corpus inputs without a golden file. Everything else must have one.
DERIVED_INPUTS = {"wan_drops"}

SYSLOG_LINE = re.compile(r"^(<\d+>)([A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d)( .*)$")
EVENT_ID = re.compile(r"^(unifi|pihole)-[0-9a-f-]{36}-\d+$")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
LOG_PROBLEM = re.compile(r"\[\s*(warn|error|fatal)\s*\]", re.I)


class SmokeFailure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise SmokeFailure(message)


def docker(*args, stdin=None):
    done = subprocess.run(["docker", *args], input=stdin, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    check(done.returncode == 0, f"docker {args[0]} failed: {done.stderr.strip()}")
    return done.stdout.strip()


# --- stub Core ---------------------------------------------------------------

class Core:
    """Records every POST; can reject the first N attempts of each distinct body."""

    def __init__(self, address):
        self.lock = threading.Lock()
        self.accepted = []      # bodies answered with 200, in order
        self.attempts = {}      # body -> number of attempts
        self.problems = []      # requests that were not a valid ingest call
        self.fail_status = None
        self.fail_count = 0
        self.rejected = {}      # status -> number of rejections sent
        core = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                status = core.receive(self.path, self.headers, body)
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        try:
            self.server = http.server.ThreadingHTTPServer((address, 8080), Handler)
        except OSError as err:
            raise SmokeFailure(f"cannot listen on {address}:8080 ({err})") from None
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def receive(self, path, headers, body):
        with self.lock:
            if path != INGEST_PATH:
                self.problems.append(f"unexpected path {path}")
            if headers.get_all("Authorization") != [f"Bearer {TOKEN}"]:
                self.problems.append(f"wrong Authorization: {headers.get_all('Authorization')}")
            if headers.get("Content-Type") != "application/json":
                self.problems.append(f"wrong Content-Type: {headers.get('Content-Type')}")
            self.attempts[body] = self.attempts.get(body, 0) + 1
            if self.fail_status and self.attempts[body] <= self.fail_count:
                self.rejected[self.fail_status] = self.rejected.get(self.fail_status, 0) + 1
                return self.fail_status
            self.accepted.append(body)
            return 200

    def reject_first(self, count, status):
        with self.lock:
            self.fail_count, self.fail_status = count, status

    def events_since(self, mark):
        with self.lock:
            bodies = self.accepted[mark:]
        return [event for body in bodies for event in decode(body)]


def decode(body):
    """Decode a batch. Json_date_key is "timestamp", which the transform also sets, so
    refuse a repeated key rather than let the decoder pick one."""
    def pairs(items):
        event = dict(items)
        check(len(event) == len(items), f"repeated key in event: {[key for key, _ in items]}")
        return event
    batch = json.loads(body, object_pairs_hook=pairs)
    check(isinstance(batch, list), "ingest body is not a JSON array")
    return batch


# --- corpus ------------------------------------------------------------------

def read_lines(path):
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_corpus():
    inputs = {path.stem: read_lines(path) for path in sorted((CORPUS / "inputs").iterdir())}
    golden = {path.name.removesuffix(".expected.json"): [json.loads(x) for x in read_lines(path)]
              for path in sorted((CORPUS / "expected").iterdir())}
    check(inputs, "no corpus inputs found")
    for name, lines in inputs.items():
        check(lines, f"corpus input {name} is empty")
    check(set(inputs) == set(golden) | DERIVED_INPUTS,
          f"corpus inputs {sorted(inputs)} and golden files {sorted(golden)} do not line up; "
          "add the missing file or handle it here")
    check(any(golden.values()), "golden files hold no events")
    return inputs, golden


def corpus_time(text):
    return dt.datetime.strptime("2026 " + " ".join(text.split()), "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)


def shift(lines, offset):
    """Move syslog timestamps by a fixed offset. RFC 3164 has no year and Fluent Bit
    assumes the current one, so replaying fixed dates would depend on today's date."""
    out = []
    for line in lines:
        match = SYSLOG_LINE.match(line)
        if match:
            when = corpus_time(match[2]) + offset
            line = f"{match[1]}{when:%b} {when.day:2d} {when:%H:%M:%S}{match[3]}"
        out.append(line)
    return out


def past_offset(times, now):
    """Offset that puts the corpus on the latest single-digit day of this year that is
    more than a rollup window ago. The padded day ("Jul  3") is part of what we test."""
    first, last = min(times), max(times)
    limit = now - dt.timedelta(seconds=ROLLUP_WINDOW_SECONDS + 60)
    for back in range(32):
        day = (now - dt.timedelta(days=back)).date()
        offset = dt.datetime.combine(day, first.time(), UTC) - first
        if day.year == now.year and day.day <= 9 and last + offset < limit:
            return offset
    offset = limit - last
    check((first + offset).year == now.year, "too close to New Year (UTC) to replay the corpus; retry later")
    return offset


def iso(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


# --- event comparison --------------------------------------------------------

def same(want, got):
    """Deep equality where 0 equals 0.0 but True does not equal 1."""
    if isinstance(want, bool) or isinstance(got, bool):
        return want is got
    if isinstance(want, (int, float)) and isinstance(got, (int, float)):
        return want == got
    if isinstance(want, dict) and isinstance(got, dict):
        return want.keys() == got.keys() and all(same(want[k], got[k]) for k in want)
    if isinstance(want, list) and isinstance(got, list):
        return len(want) == len(got) and all(map(same, want, got))
    return type(want) is type(got) and want == got


def normalize(event):
    event = {k: v for k, v in event.items() if k != "event_id"}
    if "metadata" in event:
        event["metadata"] = json.loads(event["metadata"])
    return event


def compare(want, got, label):
    """Match events regardless of order; report every one that has no partner."""
    left = [normalize(event) for event in got]
    missing = []
    for event in map(normalize, want):
        for index, candidate in enumerate(left):
            if same(event, candidate):
                del left[index]
                break
        else:
            missing.append(event)
    detail = "".join(f"\n    missing: {json.dumps(e, sort_keys=True)}" for e in missing)
    detail += "".join(f"\n    unexpected: {json.dumps(e, sort_keys=True)}" for e in left)
    check(not missing and not left, f"{label}: expected {len(want)} events, got {len(got)}{detail}")


# --- the run -----------------------------------------------------------------

class Smoke:
    def __init__(self, base_image):
        self.base_image = base_image
        self.name = f"vedetta-smoke-{uuid.uuid4().hex[:8]}"
        self.core = None
        self.seen_ids = set()
        self.unparsable = 0
        self.corpus, self.golden = load_corpus()

    def build(self):
        dockerfile = (COLLECTOR / "Dockerfile").read_text(encoding="utf-8")
        if self.base_image:
            dockerfile, count = re.subn(r"(?m)^FROM \S+", f"FROM {self.base_image}", dockerfile)
            check(count == 1, "expected exactly one FROM in the Dockerfile")
        docker("build", "-q", "-t", self.name, "-f", "-", str(COLLECTOR), stdin=dockerfile)
        info = json.loads(docker("image", "inspect", self.name))[0]
        self.info(f"base={re.search(r'(?m)^FROM (.+)$', dockerfile)[1]} size={info['Size'] / 1e6:.0f}MB "
                  f"user={info['Config'].get('User') or 'root'} ports={sorted(info['Config']['ExposedPorts'])}")

    def start(self, log_dir):
        docker("network", "create", self.name)
        gateway = json.loads(docker("network", "inspect", self.name))[0]["IPAM"]["Config"][0]["Gateway"]
        self.core = Core(gateway)
        self.pihole_log = log_dir / "pihole.log"
        self.pihole_log.touch()
        started = time.monotonic()
        docker("run", "-d", "--name", self.name, "--network", self.name,
               "--add-host", f"backend:{gateway}", "-p", "127.0.0.1::5140/udp",
               "-e", f"VEDETTA_INGEST_TOKEN={TOKEN}", "-v", f"{log_dir}:/var/log/pihole:ro", self.name)
        self.wait(lambda: "UDP server binding 0.0.0.0:5140" in self.logs(), 30, "syslog listener to start")
        self.info(f"listening after {time.monotonic() - started:.1f}s")
        port = docker("port", self.name, "5140/udp").splitlines()[0].rsplit(":", 1)[1]
        self.target = ("127.0.0.1", int(port))
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        time.sleep(2)
        self.check_running()    # a bad output option stops it after the listener is up
        self.info("idle memory " + docker("stats", "--no-stream", "--format", "{{.MemUsage}}", self.name))

    def info(self, text):
        print(f"  INFO {text}", flush=True)

    def logs(self):
        done = subprocess.run(["docker", "logs", self.name], text=True, errors="replace",
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return ANSI.sub("", done.stdout)

    def check_running(self):
        state = json.loads(docker("inspect", self.name))[0]["State"]
        check(state["Running"], f"collector exited with code {state['ExitCode']}")

    def wait(self, condition, timeout, what):
        deadline = time.monotonic() + timeout
        while not condition():
            self.check_running()
            check(time.monotonic() < deadline, f"timed out after {timeout}s waiting for {what}")
            time.sleep(0.3)

    def send(self, lines):
        parser = load_syslog_parser()
        for line in lines:
            self.unparsable += not parser.match(line)
            self.socket.sendto(line.encode(), self.target)
            time.sleep(0.001)   # UDP has no flow control; do not outrun the receiver

    def collect(self, mark, count, timeout=FLUSH_SECONDS * 4):
        """Wait for count events, then a little longer to catch any that should not exist."""
        try:
            self.wait(lambda: len(self.core.events_since(mark)) >= count, timeout, f"{count} events")
        except SmokeFailure as err:
            raise SmokeFailure(f"{err}; Core accepted {len(self.core.events_since(mark))}") from None
        time.sleep(SETTLE_SECONDS)
        self.check_running()
        events = self.core.events_since(mark)
        for event in events:
            check(EVENT_ID.match(event.get("event_id", "")), f"bad event_id {event.get('event_id')!r}")
            check(event["event_id"] not in self.seen_ids, f"duplicate event_id {event['event_id']}")
            self.seen_ids.add(event["event_id"])
        return events

    def tick(self):
        """A line the transform drops, but which lets it flush a finished rollup."""
        self.send([f"<30>{dt.datetime.now(UTC):%b %d %H:%M:%S} gateway-placeholder hostapd: tick"])

    # --- phases ---

    def phase_corpus(self):
        names = [name for name in self.corpus if name not in DERIVED_INPUTS]
        lines = [line for name in names for line in self.corpus[name]]
        offset = past_offset([corpus_time(m[2]) for m in map(SYSLOG_LINE.match, lines) if m], dt.datetime.now(UTC))
        want = []
        for event in (event for name in names for event in self.golden[name]):
            when = dt.datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
            want.append({**event, "timestamp": iso(when + offset)})
        mark = len(self.core.accepted)
        for name in names:
            self.send(shift(self.corpus[name], offset))
            self.tick()
        got = self.collect(mark, len(want))
        compare(want, got, "corpus")
        raw = b"".join(self.core.accepted[mark:])
        scores = sorted({m.decode() for m in re.findall(rb'"anomaly_score":([^,}]+)', raw)})
        self.info(f"{len(lines)} lines -> {len(got)} events; anomaly_score on the wire: {', '.join(scores)}")

    def phase_rollup(self):
        lines = self.corpus["wan_drops"]
        # Open the window so that it ends shortly after the last line is sent.
        now = dt.datetime.now(UTC).replace(microsecond=0)
        opened = now - dt.timedelta(seconds=ROLLUP_WINDOW_SECONDS - 25)
        check(opened.year == now.year, "too close to New Year (UTC) to replay the rollup; retry later")
        mark = len(self.core.accepted)
        self.send(shift(lines, opened - corpus_time(SYSLOG_LINE.match(lines[0])[2])))
        closes = opened + dt.timedelta(seconds=ROLLUP_WINDOW_SECONDS + 1)
        check(dt.datetime.now(UTC) < closes, "sending took longer than the rollup window left open")
        while dt.datetime.now(UTC) < closes:
            time.sleep(0.5)
        time.sleep(FLUSH_SECONDS + 1)
        check(not self.core.events_since(mark), "rollup was emitted before its window ended")
        self.tick()
        got = self.collect(mark, 1)

        ports = {}
        for line in lines:
            port = int(re.search(r" DPT=(\d+)", line)[1])
            ports[port] = ports.get(port, 0) + 1
        top = sorted(ports.items(), key=lambda item: (-item[1], item[0]))[:5]
        want = {
            "event_type": "firewall_log", "source_hash": "", "source_ip": "", "blocked": True,
            "anomaly_score": 0, "network_segment": "default", "timestamp": iso(opened),
            "tags": ["source:unifi", "fw:drop", "dir:in", "wan_scan_noise"],
            "threat_desc": f"WAN inbound scan noise: {len(lines)} drops in 15m",
            "metadata": json.dumps({
                "rollup": True, "window_seconds": ROLLUP_WINDOW_SECONDS, "count": len(lines),
                "unique_src": len({re.search(r" SRC=(\S+)", line)[1] for line in lines}),
                "top_dst_ports": [{"port": port, "count": count} for port, count in top],
                "interface": "eth8", "gateway": "gateway-placeholder", "dialect": "iptables"}),
        }
        compare([want], got, "rollup")
        self.info(f"{len(lines)} lines -> 1 event")

    def phase_pihole(self):
        # The shipped parser takes a timestamp of two space-separated tokens, so the
        # month and day are written together here.
        now = dt.datetime.now(UTC).replace(microsecond=0)
        stamp = f"{now:%b}{now.day:02d} {now:%H:%M:%S}"
        queries = [("lookup.example", "A", "192.0.2.55"), ("placeholder.example", "AAAA", "192.0.2.56")]
        mark = len(self.core.accepted)
        with self.pihole_log.open("a", encoding="utf-8") as log:
            for domain, kind, client in queries:
                log.write(f"{stamp} dnsmasq[123]: query[{kind}] {domain} from {client}\n")
        got = self.collect(mark, len(queries), timeout=30)
        for event in got:
            check(event["timestamp"].startswith(iso(now)[:-1]), f"pihole: wrong time {event['timestamp']}")
            del event["timestamp"]
        want = [{"event_type": "dns_query", "domain": domain, "query_type": kind, "source_ip": client,
                 "source_hash": "", "dns_source": "pihole", "network_segment": "default", "blocked": False}
                for domain, kind, client in queries]
        compare(want, got, "pihole")
        self.info(f"{len(queries)} lines -> {len(got)} events")

    def phase_retry(self, status):
        count = 20
        now = dt.datetime.now(UTC)
        lines = [f"<4>{now:%b} {now.day:2d} {now:%H:%M:%S} gateway-placeholder kernel: [LAN_OUT-2001-A]IN=br0 "
                 f"OUT=eth8 SRC=192.0.2.50 DST=203.0.113.20 PROTO=TCP SPT={40000 + i} DPT=443" for i in range(count)]
        mark, before = len(self.core.accepted), set(self.core.attempts)
        self.core.reject_first(RETRY_FAILURES, status)
        self.send(lines)
        try:
            got = self.collect(mark, count, timeout=RETRY_TIMEOUT)
        finally:
            self.core.reject_first(0, None)
        ports = sorted(json.loads(event["metadata"])["src_port"] for event in got)
        check(ports == [40000 + i for i in range(count)], f"expected each of {count} events once, got ports {ports}")
        # Core de-duplicates on event_id, so a retry has to resend the same bytes.
        attempts = [n for body, n in self.core.attempts.items() if body not in before]
        check(attempts and set(attempts) == {RETRY_FAILURES + 1},
              f"expected {RETRY_FAILURES + 1} identical attempts per chunk, got {attempts}")
        self.info(f"{count} events delivered after {RETRY_FAILURES} rejected attempts")

    def check_requests(self):
        check(not self.core.problems, "; ".join(sorted(set(self.core.problems))))
        check(self.core.accepted, "Core received nothing")
        self.info(f"{sum(self.core.attempts.values())} requests, all with the bearer token")

    def check_logs(self):
        """Every warning and error must be one this test caused, no more than it caused."""
        rejected = sum(self.core.rejected.values())
        allowed = [
            [re.compile(r"\[input:syslog:syslog\.\d+\] error parsing log message with parser 'syslog-rfc3164'"),
             self.unparsable],
            [re.compile(r"\[output:http:http\.\d+\] .*HTTP status=(%s)\b" % "|".join(map(str, self.core.rejected or [0]))),
             rejected],
            [re.compile(r"\[engine\] failed to flush chunk .* retry in \d+ seconds"), rejected],
        ]
        surprises = []
        for line in filter(LOG_PROBLEM.search, self.logs().splitlines()):
            for rule in allowed:
                if rule[0].search(line) and rule[1] > 0:
                    rule[1] -= 1
                    break
            else:
                surprises.append(line)
        check(not surprises, "unexpected warnings or errors in the collector log:\n    " + "\n    ".join(surprises))

    def check_stop(self):
        self.check_running()
        docker("stop", "-t", "15", self.name)
        code = json.loads(docker("inspect", self.name))[0]["State"]["ExitCode"]
        check(code == 0, f"collector exited with code {code} on a normal stop")

    def cleanup(self):
        if self.core:
            self.core.server.shutdown()
            self.core.server.server_close()
        for args in (["rm", "-f", "-v", self.name], ["network", "rm", self.name], ["rmi", self.name]):
            subprocess.run(["docker", *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def run(self):
        failures = 0
        with tempfile.TemporaryDirectory(prefix="vedetta-smoke-") as tmp:
            log_dir = pathlib.Path(tmp)
            log_dir.chmod(0o755)
            steps = [
                ("build", self.build),
                ("start", lambda: self.start(log_dir)),
                ("corpus", self.phase_corpus),
                ("rollup", self.phase_rollup),
                ("pihole", self.phase_pihole),
                ("retry-500", lambda: self.phase_retry(500)),
                ("retry-401", lambda: self.phase_retry(401)),
                ("requests", self.check_requests),
                ("logs", self.check_logs),
                ("stop", self.check_stop),
            ]
            try:
                for name, step in steps:
                    try:
                        step()
                        print(f"  PASS {name}", flush=True)
                    except SmokeFailure as err:
                        failures += 1
                        print(f"  FAIL {name}: {err}", flush=True)
                        if name in ("build", "start"):
                            break
                if failures:
                    print("---- collector log ----\n" + self.logs(), flush=True)
            finally:
                self.cleanup()
        print(f"\nRESULT: {'FAILED, ' + str(failures) + ' step(s)' if failures else 'passed'}")
        return 1 if failures else 0


def load_syslog_parser():
    """The shipped syslog-rfc3164 regex, to know which lines Fluent Bit must reject."""
    text = (COLLECTOR / "config" / "parsers.conf").read_text(encoding="utf-8")
    match = re.search(r"(?m)^\s*Name\s+syslog-rfc3164\s*$(?:.*\n)+?\s*Regex\s+(\S.*)$", text)
    check(match, "syslog-rfc3164 not found in parsers.conf")
    return re.compile(match[1].strip().replace("(?<", "(?P<"))


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--base-image", help="use this image instead of the one in collector/Dockerfile")
    try:
        smoke = Smoke(args.parse_args().base_image)
    except SmokeFailure as err:
        print(f"  FAIL corpus files: {err}\n\nRESULT: FAILED")
        return 1
    return smoke.run()


if __name__ == "__main__":
    sys.exit(main())
