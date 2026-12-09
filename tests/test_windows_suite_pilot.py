"""Negative controls for the Windows suite pilot evidence gate."""

import copy
import pathlib
import tempfile
import unittest

import windows_suite_pilot as pilot


CONTEXT = {
    "repository": "example/pilot", "pr": 4, "head": "a" * 40, "base": "b" * 40,
    "commit": "c" * 40, "tree": "d" * 40, "run": 5, "attempt": 1, "event": "pull_request",
}
ENGINE = r"C:\PowerShell\pwsh.exe"


def transcript(version, group):
    edition = "Desktop" if version == "5.1" else "Core"
    engine_version = "5.1.26100.33822" if version == "5.1" else version
    out = [
        f"Test executable: {ENGINE}", "Name  : PSVersion", f"Value : {engine_version}",
        "Name  : PSEdition", f"Value : {edition}", "64-bit process: True",
        "Runtime: fixture", "PILOT_CULTURE=en-US", "PILOT_UI_CULTURE=en-US",
    ]
    for suite in pilot.PLAN[group]:
        out.append(f"PILOT_SUITE_BEGIN {suite}")
        if suite in pilot.COUNTS:
            summary = pilot.COUNTS[suite]
            out.extend(f"PASS {suite} scenario {i}" for i in range(int(summary.split()[0])))
            out.append(summary)
        out.extend(pilot.POSITIVE.get(suite, ()))
        if suite == "Invoke-PackagedDistributionTests.ps1":
            out.extend((
                f"PACKAGE_TREE={CONTEXT['tree']}", "PACKAGE_FILES=36",
                "PACKAGE_INVENTORY_SHA256=" + "1" * 64, "PASS unpacked package inventory matches tracked Git bytes",
            ))
            for route in ("Class", "Command"):
                out.extend(f"PASS unpacked package {case} via {route}" for case in pilot.PACKAGE_SUFFIXES)
        if suite == "Invoke-DirectoryAnalysisTests.ps1":
            out.append("PASS directory collector: AclCoverage")
        if suite == "Quality":
            out.extend((
                "Tests Passed: 8, Failed: 0, Skipped: 0, Inconclusive: 0, NotRun: 0",
                "Static security diagnostics: 0",
            ))
            out.extend(f"PILOT_PESTER_CASE test {i}" for i in range(8))
        out.append(f"PILOT_SUITE_END {suite} 0")
    return out


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.target = ("5.1", 1, "All")
        for engine in pilot.RUNTIMES:
            for pair in pilot.PAIRS:
                for group in pilot.GROUPS:
                    self.sample(self.root, engine, pair, group, transcript(engine, group))

    def sample(self, parent, version, pair, group, output, **changes):
        directory = parent / pilot.artifact_name(CONTEXT, version, pair, group)
        directory.mkdir(exist_ok=True, parents=True)
        stdout, stderr = directory / "stdout.log", directory / "stderr.log"
        stdout.write_text("\n".join(output) + "\n", encoding="utf-8")
        stderr.write_bytes(b"")
        data = {
            "context": CONTEXT, "version": version, "pair": pair, "group": group,
            "seconds": 2, "exitCode": 0, "engine": ENGINE,
            "engineSha256": "2" * 64, "toolsSha256": "3" * 64,
            "environment": {"imageOS": "fixture", "imageVersion": "1"},
            "runtime": pilot.runtime_facts(output, version, ENGINE),
            "suiteIds": list(pilot.PLAN[group]), "stdoutSha256": pilot.hash_file(stdout),
            "stderrSha256": pilot.hash_file(stderr),
        }
        pilot.write_json(directory / "receipt.json", dict(data, **changes))

    def accepted(self):
        return pilot.read_receipts(self.root, CONTEXT)

    def set_target(self, output=None, **changes):
        version, pair, group = self.target
        self.sample(self.root, version, pair, group, output or transcript(version, group), **changes)

    def test_complete_plan_and_parity(self):
        self.assertEqual(len(pilot.SERIAL), 13)
        self.assertEqual(len(self.accepted()), 18)
        self.assertEqual(pilot.PLAN["OpsGpoAuxiliary"], (
            "Invoke-GpoReaderTests.ps1", "Invoke-OperationsTests.ps1", "Invoke-AuxiliaryTests.ps1",
        ))
        result = pilot.compare_pair("5.1", 1, self.accepted(), None)
        self.assertFalse(result["timingComparable"])

    def test_failed_child(self):
        self.set_target(exitCode=27)
        with self.assertRaisesRegex(pilot.EvidenceError, "failed suite process"):
            self.accepted()

    def test_empty_suite(self):
        output = [line for line in transcript("5.1", "All") if "scenario " not in line]
        self.set_target(output)
        with self.assertRaisesRegex(pilot.EvidenceError, "too few executed scenarios"):
            self.accepted()

    def test_skipped_scenario(self):
        output = transcript("5.1", "All")
        output.insert(10, "SKIP fixture missing capability")
        self.set_target(output)
        with self.assertRaisesRegex(pilot.EvidenceError, "skipped scenario"):
            self.accepted()

    def test_failed_suite_marker(self):
        output = transcript("5.1", "All")
        i = output.index("PILOT_SUITE_END Quality 0")
        output[i] = "PILOT_SUITE_END Quality 1"
        self.set_target(output)
        with self.assertRaisesRegex(pilot.EvidenceError, "did not finish successfully"):
            self.accepted()

    def test_missing_sample(self):
        directory = self.root / pilot.artifact_name(CONTEXT, *self.target)
        (directory / "receipt.json").unlink()
        with self.assertRaisesRegex(pilot.EvidenceError, "missing pilot samples"):
            self.accepted()

    def test_duplicate_sample_even_with_different_timing(self):
        other = self.root / "duplicate"
        self.sample(other, *self.target, transcript("5.1", "All"), seconds=1)
        with self.assertRaisesRegex(pilot.EvidenceError, "duplicate sample identity"):
            self.accepted()

    def test_wrong_revision_or_attempt(self):
        for field, value in (("commit", "e" * 40), ("tree", "f" * 40), ("attempt", 2)):
            with self.subTest(field=field):
                self.set_target(context=dict(CONTEXT, **{field: value}))
                with self.assertRaisesRegex(pilot.EvidenceError, "revision, PR event, or run attempt differs"):
                    self.accepted()

    def test_missing_pester_identity(self):
        output = transcript("5.1", "All")
        output.remove("PILOT_PESTER_CASE test 0")
        self.set_target(output)
        with self.assertRaisesRegex(pilot.EvidenceError, "missing or duplicate Pester"):
            self.accepted()

    def test_standard_route_accepts_added_cases_without_lowering_coverage(self):
        output = transcript("5.1", "All")
        operation_summary = "279 operations tests passed; 0 failed"
        i = output.index(operation_summary)
        output[i:i + 1] = ["PASS additional operations case", "280 operations tests passed; 0 failed"]
        pester_summary = "Tests Passed: 8, Failed: 0, Skipped: 0, Inconclusive: 0, NotRun: 0"
        i = output.index(pester_summary)
        output[i:i + 1] = [pester_summary.replace("8", "9"), "PILOT_PESTER_CASE additional case"]
        output[output.index("PACKAGE_FILES=36")] = "PACKAGE_FILES=37"
        self.assertEqual(tuple(pilot.results(output, [], "All", CONTEXT["tree"], minimum_counts=True)),
                         pilot.SERIAL)
        output[output.index("280 operations tests passed; 0 failed")] = "278 operations tests passed; 0 failed"
        with self.assertRaisesRegex(pilot.EvidenceError, "reduced regression count"):
            pilot.results(output, [], "All", CONTEXT["tree"], minimum_counts=True)

    def test_positive_counts_cannot_mask_different_scenarios(self):
        receipts = self.accepted()
        control = copy.deepcopy(receipts)
        group = control[("5.1", 1, "OpsGpoAuxiliary")]
        group["scenarios"]["Invoke-OperationsTests.ps1"][0] = "PASS different scenario"
        with self.assertRaisesRegex(pilot.EvidenceError, "scenario parity differs"):
            pilot.compare_pair("5.1", 1, control, None)

    def test_real_overlap_and_runner_cost_are_separate(self):
        receipts = self.accepted()
        rows = {
            "All": [0, 2, 3, 18, 20],
            "OpsGpoAuxiliary": [0, 2, 3, 10, 12],
            "Remaining": [1, 4, 5, 12, 15],
        }
        timings = {}
        for number, (group, values) in enumerate(rows.items(), 1):
            timing = dict(zip(("queued", "start", "testStart", "testEnd", "end"), values))
            timings["5.1", 1, group] = dict(timing, runner=number, job=number)
        result = pilot.compare_pair("5.1", 1, receipts, timings)
        self.assertTrue(result["timingComparable"])
        self.assertEqual(result["overlapSeconds"], 5)
        self.assertEqual((result["serialTestWindowSeconds"], result["splitTestWindowSeconds"]), (15, 9))
        self.assertEqual((result["serialRunnerSeconds"], result["splitRunnerSeconds"]), (18, 21))
        timings["5.1", 1, "Remaining"]["runner"] = 2
        with self.assertRaisesRegex(pilot.EvidenceError, "share a hosted runner"):
            pilot.compare_pair("5.1", 1, receipts, timings)

    def test_sequential_groups_do_not_get_timing_credit(self):
        receipts = self.accepted()
        timings = {}
        for number, group in enumerate(pilot.GROUPS, 1):
            start = number * 10
            timings["5.1", 1, group] = {
                "runner": number, "job": number, "queued": 0, "start": start, "end": start + 8,
                "testStart": start + 1, "testEnd": start + 7,
            }
        result = pilot.compare_pair("5.1", 1, receipts, timings)
        self.assertEqual(result["overlapSeconds"], 0)
        self.assertFalse(result["timingComparable"])


if __name__ == "__main__":
    unittest.main()
