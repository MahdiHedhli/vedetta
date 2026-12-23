#!/usr/bin/env python3
"""Decide whether a run of the validation package proves anything.

A green "go test" also happens when fixtures are missing, cases are skipped or a
filter matches nothing. This gate compares three records that must agree: the
manifest with its fixtures, the "go test -json" stream, and the report that the
tests wrote. It also checks that the collector's own test programs really ran.

It never writes a file. After an intended fixture change, regenerate the manifest
by hand (see backend/internal/validation/manifest.go).

Contract: specs/011-ingestion-integrity/contracts/fixture-manifest.md
"""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

TESTDATA = Path("backend/internal/validation/testdata")
PACKAGE = "github.com/vedetta-network/vedetta/backend/internal/validation"
CASE_TEST = "TestFixtures/"

# Removing a suite from the manifest must not go unnoticed, so both are named here.
DETECTORS = ("threat_intelligence", "dga", "dns_tunnel", "beaconing",
             "dns_rebinding", "dns_bypass", "ips", "firewall_first_seen")
SCENARIOS = ("replay", "collector", "sensor", "attribution")
CONTROLS = ("control_positive", "control_negative")
DETECTOR_CLASSES = ("positive", "negative", "near_match", "benign", "allowlist", "suppression")
DISPOSITIONS = ("inserted", "duplicate", "rejected", "merged", "failed")


class Gate:
    def __init__(self, root):
        self.root = root
        self.problems = []
        self.expected = {}  # case ID -> (suite, dispositions)
        self.manifest_hash = None
        self.lines = []
        self.events, self.totals = 0, Counter()

    def fail(self, message):
        self.problems.append(message)

    def read(self, path, may_be_empty=False):
        try:
            raw = path.read_bytes()
        except OSError as error:
            self.fail(f"cannot read {path}: {error.strerror}")
            return None
        if not raw.strip() and not may_be_empty:
            self.fail(f"{path} is empty")
            return None
        return raw

    def read_json(self, path):
        raw = self.read(path)
        if raw is None:
            return None, None
        try:
            value = json.loads(raw)
        except ValueError as error:
            self.fail(f"{path} is not JSON: {error}")
            return None, None
        if not isinstance(value, dict) or value.get("schema") != 1:
            self.fail(f"{path} is not a schema 1 document")
            return None, None
        return value, hashlib.sha256(raw).hexdigest()

    def check_fixtures(self):
        base = self.root / TESTDATA
        manifest, self.manifest_hash = self.read_json(base / "manifest.json")
        if manifest is None:
            return {}
        listed = {"manifest.json"}
        suites = Counter()
        for suite in manifest.get("suites") or []:
            name, file = suite["id"], suite["file"]
            suites[name] += 1
            listed.add(file)
            fixture, digest = self.read_json(base / file)
            if fixture is None:
                continue
            if digest != suite["sha256"]:
                self.fail(f"{file}: hash {digest} is not the one in the manifest")
            cases = fixture.get("cases") or []
            if len(cases) != suite["cases"] or not cases:
                self.fail(f"{file}: has {len(cases)} cases, the manifest has {suite['cases']}")
            if fixture.get("suite") != name:
                self.fail(f"{file}: belongs to suite {fixture.get('suite')}, not {name}")
            controls = [case["id"] for case in cases if case["class"] in CONTROLS]
            if controls != suite["controls"]:
                self.fail(f"{file}: controls differ from the manifest")
            classes = Counter(case["class"] for case in cases)
            required = CONTROLS + (DETECTOR_CLASSES if name.startswith("detector.") else ())
            for item in required:
                if not classes[item]:
                    self.fail(f"suite {name} has no {item} case")
            for item in set(classes) - set(CONTROLS + DETECTOR_CLASSES):
                self.fail(f"suite {name} has the unknown class {item}")
            for case in cases:
                if case["id"] in self.expected:
                    self.fail(f"case {case['id']} is defined twice")
                self.expected[case["id"]] = (name, {key: case["expect"].get(key, 0) for key in DISPOSITIONS})

        for name in [f"detector.{item}" for item in DETECTORS] + [f"scenario.{item}" for item in SCENARIOS]:
            if suites[name] != 1:
                self.fail(f"suite {name} is listed {suites[name]} times, not once")
        if len(self.expected) != manifest.get("total_cases") or not self.expected:
            self.fail(f"fixtures have {len(self.expected)} cases, the manifest total is {manifest.get('total_cases')}")
        for path in sorted(base.rglob("*")):
            if path.is_file() and path.relative_to(base).as_posix() not in listed:
                self.fail(f"{path.relative_to(base).as_posix()} is not in the manifest")

        external = manifest.get("external") or []
        if not external:
            self.fail("the manifest pins no external inputs")
        for item in external:
            # Zero lines in the manifest is the only way for an input to be empty.
            raw = self.read(self.root / item["path"], may_be_empty=item["lines"] == 0)
            if raw is None:
                continue
            lines = len(raw.splitlines())
            if hashlib.sha256(raw).hexdigest() != item["sha256"] or lines != item["lines"]:
                self.fail(f"{item['path']}: hash or line count ({lines}) is not the one in the manifest")
        pinned = {item["path"] for item in external}
        for directory in {str(Path(path).parent) for path in pinned}:
            for path in sorted((self.root / directory).glob("*")):
                if path.relative_to(self.root).as_posix() not in pinned:
                    self.fail(f"{path.relative_to(self.root).as_posix()} is not in the manifest")
        return manifest

    def check_go_output(self, path):
        raw = self.read(path)
        if raw is None:
            return
        passed, finished = Counter(), False
        for number, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
            try:
                event = json.loads(line)
                action = event["Action"]
            except (ValueError, KeyError, TypeError):
                self.fail(f"{path}:{number}: not a go test event")
                continue
            test = event.get("Test", "")
            if action in ("skip", "fail", "build-fail"):
                self.fail(f"go test reports {action} for {test or event.get('Package') or event.get('ImportPath')}")
            elif action == "pass" and event.get("Package") == PACKAGE:
                if test.startswith(CASE_TEST):
                    passed[test[len(CASE_TEST):]] += 1
                finished = finished or not test
        if not finished:
            self.fail("go test did not report the validation package as passed")
        self.compare("go test", passed)

    def check_report(self, path):
        report, _ = self.read_json(path)
        if report is None:
            return
        if report.get("manifest_sha256") != self.manifest_hash:
            self.fail("the report was made with another manifest")
        recorded = Counter()
        for case in report.get("cases") or []:
            name = case["id"]
            if case.get("status") == "pass":
                recorded[name] += 1
            else:
                control = " control" if ".control." in name else ""
                self.fail(f"{case.get('status')} is recorded for{control} case {name}")
            got = {key: case["dispositions"].get(key, 0) for key in DISPOSITIONS}
            if case["events_sent"] < 1 or case["events_sent"] != sum(got.values()):
                self.fail(f"case {name} sent {case['events_sent']} events and accounts for {sum(got.values())}")
            suite, want = self.expected.get(name, (case["suite"], got))
            if got != want or case["suite"] != suite:
                self.fail(f"case {name} is recorded as {case['suite']} {got}, the fixture has {suite} {want}")
            self.lines.append(f"  {name}: {case['events_sent']} events")
            self.events += case["events_sent"]
            self.totals.update(got)
        self.compare("the report", recorded)

    def compare(self, source, passed):
        """Every case of the manifest passes exactly once, and no other case exists."""
        for name in self.expected:
            if passed[name] != 1:
                self.fail(f"case {name} has {passed[name]} passes in {source}, not one")
        for name in sorted(set(passed) - set(self.expected)):
            self.fail(f"case {name} is recorded in {source} but not in the manifest")

    def check_programs(self, programs, outputs):
        if not programs:
            self.fail("the manifest pins no collector test programs")
        for program in programs:
            name = program["id"]
            self.read(self.root / program["path"])
            if name not in outputs:
                self.fail(f"no output was given for program {name}")
                continue
            raw = self.read(Path(outputs.pop(name)))
            if raw is None:
                continue
            text = raw.decode("utf-8", "replace")
            passes = len(re.findall(r"^\s*PASS\b", text, re.M))
            failures = len(re.findall(r"^\s*FAIL\b", text, re.M))
            result = re.findall(r"^RESULT: (\d+) passed, (\d+) failed$", text, re.M)
            if failures or result != [(str(passes), "0")]:
                self.fail(f"{name}: {passes} passes and {failures} failures are listed, the result is {result}")
            if passes < program["min_passes"]:
                self.fail(f"{name}: {passes} passes, at least {program['min_passes']} are required")
            print(f"  {name}: {passes} passes")
        for name in outputs:
            self.fail(f"program {name} is not in the manifest")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--report", type=Path, required=True, help="file named by VEDETTA_VALIDATION_REPORT")
    parser.add_argument("--go-json", type=Path, required=True, help="output of go test -json")
    parser.add_argument("--program", action="append", default=[], metavar="ID=FILE", help="output of a collector test program")
    args = parser.parse_args()

    gate = Gate(args.root)
    try:
        manifest = gate.check_fixtures()
        gate.check_go_output(args.go_json)
        gate.check_report(args.report)
        gate.check_programs(manifest.get("programs") or [], dict(item.split("=", 1) for item in args.program))
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        gate.fail(f"a record does not have the expected form: {type(error).__name__} {error}")

    if gate.problems:
        for problem in gate.problems:
            print(f"FAIL: {problem}")
        print(f"validation gate: {len(gate.problems)} problems")
        return 1
    print("\n".join(gate.lines))
    for suite, count in Counter(suite for suite, _ in gate.expected.values()).items():
        print(f"  {suite}: {count} cases")
    totals = ", ".join(f"{gate.totals[key]} {key}" for key in DISPOSITIONS)
    print(f"validation gate: {len(gate.expected)} cases passed with {gate.events} events ({totals})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
