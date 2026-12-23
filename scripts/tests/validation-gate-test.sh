#!/usr/bin/env bash
# Damages a good validation run in one way at a time and requires the report gate
# to refuse each. Needs Python only: the run is written from the manifest.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vedetta-gate-test.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

GOOD="${TMP_DIR}/good"
RUN="${TMP_DIR}/run"
DATA="backend/internal/validation/testdata"
CORPUS="specs/001-unifi-log-ingestion/corpus"
count=0

mkdir -p "${GOOD}/${DATA}" "${GOOD}/${CORPUS}" "${GOOD}/collector/test"
cp -R "${REPO_ROOT}/${DATA}/." "${GOOD}/${DATA}/"
cp -R "${REPO_ROOT}/${CORPUS}/inputs" "${REPO_ROOT}/${CORPUS}/expected" "${GOOD}/${CORPUS}/"
cp "${REPO_ROOT}"/collector/test/*.lua "${REPO_ROOT}"/collector/test/*.py "${GOOD}/collector/test/"

python3 - "${GOOD}" "${DATA}" <<'PY'
import hashlib, json, sys
from pathlib import Path

root, data = Path(sys.argv[1]), Path(sys.argv[1]) / sys.argv[2]
raw = (data / "manifest.json").read_bytes()
manifest = json.loads(raw)
package = "github.com/vedetta-network/vedetta/backend/internal/validation"
keys = ("inserted", "duplicate", "rejected", "merged", "failed")
cases, stream = [], []
for suite in manifest["suites"]:
    for case in json.loads((data / suite["file"]).read_bytes())["cases"]:
        got = {key: case["expect"].get(key, 0) for key in keys}
        cases.append({"id": case["id"], "suite": suite["id"], "status": "pass",
                      "events_sent": sum(got.values()), "dispositions": got})
        stream.append({"Action": "pass", "Package": package, "Test": "TestFixtures/" + case["id"]})
stream += [{"Action": "pass", "Package": package, "Test": "TestFixtures"}, {"Action": "pass", "Package": package}]
report = {"schema": 1, "manifest_sha256": hashlib.sha256(raw).hexdigest(), "cases": cases}
(root / "report.json").write_text(json.dumps(report))
(root / "go.json").write_text("".join(json.dumps(event) + "\n" for event in stream))
for program in manifest["programs"]:
    passes = program["min_passes"]
    (root / (program["id"] + ".txt")).write_text("  PASS case\n" * passes + f"RESULT: {passes} passed, 0 failed\n")
PY

gate() {
  python3 "${SCRIPT_DIR}/validation-report-gate.py" --root "${RUN}" --report "${RUN}/report.json" --go-json "${RUN}/go.json" \
    --program "collector-transform=${RUN}/collector-transform.txt" --program "collector-parser=${RUN}/collector-parser.txt"
}

# refuses LABEL TEXT PYTHON: apply PYTHON to a fresh copy, where it can use the
# helpers below, and require a refusal that says TEXT.
refuses() {
  local label="$1" text="$2" output
  rm -rf "${RUN}"
  cp -R "${GOOD}" "${RUN}"
  (cd "${RUN}" && python3 -c '
import json, sys
from pathlib import Path
data = Path(sys.argv[1])
corpus = Path(sys.argv[2])
dga = data / "detectors/dga.json"

def edit(path, change):
    value = json.loads(Path(path).read_text())
    change(value)
    Path(path).write_text(json.dumps(value))

def lines(path, change):
    Path(path).write_text("".join(change(Path(path).read_text().splitlines(True))))

exec(sys.argv[3])
' "${DATA}" "${CORPUS}" "$3")
  if output="$(gate)"; then
    echo "not ok - ${label}: the gate accepted it" >&2
    exit 1
  fi
  if [[ "${output}" != *"${text}"* ]]; then
    printf 'not ok - %s: refused for another reason, wanted "%s"\n%s\n' "${label}" "${text}" "${output}" >&2
    exit 1
  fi
  count=$((count + 1))
  echo "ok ${count} - refuses ${label}"
}

cp -R "${GOOD}" "${RUN}"
if ! gate >"${TMP_DIR}/good.txt"; then
  echo "not ok - the gate refuses a good run" >&2
  cat "${TMP_DIR}/good.txt" >&2
  exit 1
fi
count=$((count + 1))
echo "ok ${count} - accepts a good run"

# Fixtures and manifest
refuses "a missing manifest" "cannot read" '(data / "manifest.json").unlink()'
refuses "an empty manifest" "is empty" '(data / "manifest.json").write_text("")'
refuses "a manifest without suites" "listed 0 times" 'edit(data / "manifest.json", lambda m: m.update(suites=[], total_cases=0))'
refuses "a detector suite taken out of the manifest" "suite detector.dga is listed 0 times" \
  'dga.unlink(); edit(data / "manifest.json", lambda m: m.update(suites=[s for s in m["suites"] if s["id"] != "detector.dga"]))'
refuses "a missing fixture" "cannot read" 'dga.unlink()'
refuses "an empty fixture" "is empty" 'dga.write_text("")'
refuses "a changed fixture" "is not the one in the manifest" 'dga.write_text(dga.read_text() + "\n")'
refuses "a wrong case count" "the manifest has" 'edit(data / "manifest.json", lambda m: m["suites"][0].update(cases=99))'
refuses "a wrong case total" "the manifest total is" 'edit(data / "manifest.json", lambda m: m.update(total_cases=1))'
refuses "a fixture that is not listed" "extra.json is not in the manifest" '(data / "detectors/extra.json").write_text("{}")'
refuses "a suite without one of its classes" "has no near_match case" \
  'edit(dga, lambda f: f.update(cases=[c for c in f["cases"] if c["class"] != "near_match"]))'
refuses "a suite without a control" "has no control_negative case" \
  'edit(dga, lambda f: f.update(cases=[c for c in f["cases"] if c["class"] != "control_negative"]))'
refuses "a changed corpus input" "hash or line count" 'lines(corpus / "inputs/wan_drops.log", lambda l: l[:-1])'
refuses "an empty corpus input" "is empty" '(corpus / "inputs/cef.log").write_text("")'
refuses "a corpus file that is not listed" "extra.log is not in the manifest" '(corpus / "inputs/extra.log").write_text("x\n")'

# What ran
refuses "a skipped case" "reports skip" \
  'lines("go.json", lambda l: [l[0].replace("\"pass\"", "\"skip\"")] + l[1:])'
refuses "a skipped test outside the cases" "reports skip" \
  'lines("go.json", lambda l: l + ["{\"Action\": \"skip\", \"Test\": \"TestOther\"}\n"])'
refuses "a failed test" "reports fail" 'lines("go.json", lambda l: l + ["{\"Action\": \"fail\", \"Test\": \"TestOther\"}\n"])'
refuses "a case that did not run" "passes in go test, not one" 'lines("go.json", lambda l: l[1:])'
refuses "a test run that was cut off" "did not report the validation package" 'lines("go.json", lambda l: l[:-1])'
refuses "an empty test run" "is empty" 'Path("go.json").write_text("")'
refuses "output that is not from go test" "not a go test event" 'lines("go.json", lambda l: l + ["panic\n"])'

# What was recorded
refuses "a missing report" "cannot read" 'Path("report.json").unlink()'
refuses "a report without cases" "passes in the report, not one" 'edit("report.json", lambda r: r.update(cases=[]))'
refuses "a report for another manifest" "made with another manifest" 'edit("report.json", lambda r: r.update(manifest_sha256="0" * 64))'
refuses "a failed control" "fail is recorded for control case" \
  'edit("report.json", lambda r: next(c for c in r["cases"] if ".control." in c["id"]).update(status="fail"))'
refuses "a case that is not recorded" "has 0 passes in the report" 'edit("report.json", lambda r: r["cases"].pop())'
refuses "a case that is recorded twice" "has 2 passes in the report" 'edit("report.json", lambda r: r["cases"].append(r["cases"][0]))'
refuses "a recorded case that does not exist" "recorded in the report but not in the manifest" \
  'edit("report.json", lambda r: r["cases"].append(dict(r["cases"][0], id="extra.case")))'
refuses "a case without events" "sent 0 events" \
  'edit("report.json", lambda r: r["cases"][0].update(events_sent=0, dispositions={}))'
refuses "events that are not accounted for" "and accounts for" 'edit("report.json", lambda r: r["cases"][0].update(events_sent=500))'
refuses "dispositions that differ from the fixture" "the fixture has" \
  'edit("report.json", lambda r: r["cases"][0].update(events_sent=1, dispositions={"failed": 1}))'

# Collector test programs
refuses "a missing collector test program" "cannot read" 'Path("collector/test/run_tests.lua").unlink()'
refuses "a collector test program that did not run" "is empty" 'Path("collector-parser.txt").write_text("")'
refuses "a collector test program with fewer passes" "are required" \
  'Path("collector-transform.txt").write_text("  PASS case\nRESULT: 1 passed, 0 failed\n")'
refuses "a failure in a collector test program" "1 failures are listed" \
  'lines("collector-transform.txt", lambda l: ["  FAIL case\n"] + l)'

echo "1..${count}"
