"""Focused tests for optional timing evidence, independent of the Windows gate."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from read_windows_ci_timings import read_durations, read_receipt
from windows_regression_ci import ASSESSMENT_BALANCED_SCHEDULE, DISTRIBUTION_SCHEDULE, GROUPS
from windows_suite_pilot import ASSESSMENT, ASSESSMENT_SPLIT, DISTRIBUTION_SPLIT, PLAN


def suite_evidence(suite, milliseconds=1):
    return (
        f"PILOT_SUITE_BEGIN {suite}\n"
        f"child output for {suite}\n"
        f"PILOT_SUITE_END {suite} 0\n"
        f"WINDOWS_SUITE_ELAPSED_MS {suite} {milliseconds}\n"
    )


class TimingStreamTests(unittest.TestCase):
    def test_ordered_ascii_durations_include_quality(self):
        stdout = suite_evidence("First", 0) + suite_evidence("Quality", 42)
        self.assertEqual(
            read_durations(stdout.replace("\n", "\r\n"), ["First", "Quality"]),
            {"First": 0, "Quality": 42},
        )

    def test_refuses_incomplete_or_unreliable_stream(self):
        good = suite_evidence("Quality")
        marker = "WINDOWS_SUITE_ELAPSED_MS Quality 1\n"
        rejected = {
            "missing": good.replace(marker, ""),
            "duplicate": good + marker,
            "orphan": marker + good,
            "blank before timing": good.replace(marker, "\n" + marker),
            "other suite": good.replace(marker, "WINDOWS_SUITE_ELAPSED_MS Other 1\n"),
            "negative": good.replace(marker, "WINDOWS_SUITE_ELAPSED_MS Quality -1\n"),
            "decimal": good.replace(marker, "WINDOWS_SUITE_ELAPSED_MS Quality 1.0\n"),
            "localized digits": good.replace(marker, "WINDOWS_SUITE_ELAPSED_MS Quality ١\n"),
            "failed": good.replace("END Quality 0", "END Quality 1"),
            "extra end": good + "PILOT_SUITE_END Quality 0\n",
            "wrong order": suite_evidence("Later") + good,
        }
        for name, stdout in rejected.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                read_durations(stdout, ["Quality"])


class TimingReceiptTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.receipt = root / "receipt.json"
        self.context = {
            "repository": "example/fixture", "run": 31, "attempt": 1,
            "event": "pull_request", "ref": "refs/pull/25/merge", "pr": 25,
            "commit": "a" * 40, "tree": "b" * 40, "head": "c" * 40, "base": "d" * 40,
        }
        self.record = {
            "context": self.context.copy(),
            "version": "7.6.10",
            "result": {
                "commit": self.context["commit"],
                "tree": self.context["tree"],
                "overlapWitness": 20,
            },
        }
        self.use_schedule(self.record, GROUPS, {"PSEdition": "Core", "PSVersion": "7.6.10"})

    def use_schedule(self, record, groups, runtime):
        record["suiteIds"] = [suite for group in groups for suite in PLAN[group]]
        record["result"]["samples"] = []
        for group in groups:
            suites = list(PLAN[group])
            output = self.receipt.parent / group / "stdout.log"
            output.parent.mkdir(exist_ok=True)
            stdout = "".join(suite_evidence(suite) for suite in suites).encode("utf-8-sig")
            output.write_bytes(stdout)
            record["result"]["samples"].append({
                "group": group, "suiteIds": suites,
                "stdoutSha256": hashlib.sha256(stdout).hexdigest(),
                "started": 10, "rootExited": 2_000_000_010,
                "runtime": runtime.copy(),
                "exitCode": 0,
                "jobAccounting": {"activeProcesses": 0, "terminatedForLimits": 0, "totalProcesses": 2},
            })

    def read(self, record, context=None, version="7.6.10"):
        self.receipt.write_text(json.dumps(record), encoding="utf-8")
        return read_receipt(self.receipt, self.context if context is None else context, version)

    def test_exact_receipt(self):
        timing = self.read(self.record)
        self.assertEqual(timing["context"], self.context)
        self.assertEqual(timing["suiteElapsedMilliseconds"]["Remaining"]["Quality"], 1)

    def test_assessment_balanced_receipt_requires_its_explicit_windows_5_1_schedule(self):
        desktop = {"PSEdition": "Desktop", "PSVersion": "5.1.26100.1"}
        self.record["version"] = "5.1"
        self.use_schedule(self.record, GROUPS, desktop)
        self.assertEqual(self.read(self.record, version="5.1")["suiteElapsedMilliseconds"]["Remaining"][ASSESSMENT], 1)

        self.use_schedule(self.record, ASSESSMENT_SPLIT, desktop)
        with self.assertRaisesRegex(ValueError, "missing or duplicate suite group"):
            self.read(self.record, version="5.1")
        self.record["suiteSchedule"] = ASSESSMENT_BALANCED_SCHEDULE
        timing = self.read(self.record, version="5.1")["suiteElapsedMilliseconds"]
        self.assertEqual(timing[ASSESSMENT_SPLIT[0]][ASSESSMENT], 1)
        self.assertNotIn(ASSESSMENT, timing[ASSESSMENT_SPLIT[1]])

        for version in ("7.6.10", "7.7.0"):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "ineligible"):
                self.read({**self.record, "version": version}, version=version)
        with self.assertRaisesRegex(ValueError, "ineligible"):
            self.read({**self.record, "suiteSchedule": None}, version="5.1")

    def test_distribution_schedule_must_match_the_recorded_groups(self):
        for version in ("5.1", "7.6.10", "7.7.0"):
            with self.subTest(version=version):
                runtime = ({"PSEdition": "Desktop", "PSVersion": "5.1.26100.1"} if version == "5.1"
                           else {"PSEdition": "Core", "PSVersion": version})
                record = {**self.record, "version": version}
                self.use_schedule(record, DISTRIBUTION_SPLIT, runtime)
                with self.assertRaises(ValueError):
                    self.read(record, version=version)
                with self.assertRaises(ValueError):
                    self.read({**record, "suiteSchedule": ASSESSMENT_BALANCED_SCHEDULE}, version=version)
                record["suiteSchedule"] = DISTRIBUTION_SCHEDULE
                timing = self.read(record, version=version)["suiteElapsedMilliseconds"]
                self.assertEqual(len(timing["RegressionOnly"]), 11)
                self.assertEqual(timing["DistributionAndQuality"],
                                 {"Invoke-PackagedDistributionTests.ps1": 1, "Quality": 1})
                self.use_schedule(record, GROUPS, runtime)
                with self.assertRaises(ValueError):
                    self.read(record, version=version)

    def test_refuses_wrong_context_or_lane(self):
        for key in self.context:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "context differs"):
                self.read(self.record, {**self.context, key: "other"})
        with self.assertRaisesRegex(ValueError, "different runtime lane"):
            self.read(self.record, version="7.7.0")

    def test_refuses_timing_from_tampered_stream(self):
        path = self.receipt.parent / GROUPS[0] / "stdout.log"
        path.write_bytes(path.read_bytes() + b"extra bytes\n")
        with self.assertRaisesRegex(ValueError, "stdout bytes"):
            self.read(self.record)

    def test_refuses_intervals_plan_and_success_inconsistency(self):
        controls = (
            ("rootExited", 40, "elapsed interval"),
            ("exitCode", 2, "did not settle"),
            ("suiteIds", [], "suite group membership"),
            ("runtime", {"PSEdition": "Desktop", "PSVersion": "5.1.1.1"}, "different runtimes"),
        )
        for key, value, diagnostic in controls:
            record = copy.deepcopy(self.record)
            record["result"]["samples"][0][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, diagnostic):
                self.read(record)


if __name__ == "__main__":
    unittest.main()
