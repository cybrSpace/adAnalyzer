"""Evidence controls for the optional, exact same-runner experiment."""

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_windows_suite_pilot import CONTEXT, ENGINE, transcript

import windows_same_runner_pilot as same
import windows_suite_pilot as pilot
import windows_suite_runner as runner


class SameRunnerReceiptTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "receipt.json"
        phases = []
        for phase_index, phase in enumerate(same.order(1)):
            start = phase_index * 40 * 10**9
            samples = []
            tree = same.REFERENCE_TREE if phase == "reference" else CONTEXT["tree"]
            revision = same.REFERENCE if phase == "reference" else CONTEXT["commit"]
            for group_number, group in enumerate(same.GROUPS[phase]):
                output = self.root / phase / group
                output.mkdir(parents=True)
                out, err = output / "stdout.log", output / "stderr.log"
                stdout = [line.replace("PACKAGE_TREE=" + CONTEXT["tree"], "PACKAGE_TREE=" + tree)
                          for line in transcript("7.6.10", group)]
                stdout = ["PACKAGE_INVENTORY_SHA256=" + same.PACKAGE_DIGEST
                          if line.startswith("PACKAGE_INVENTORY_SHA256=") else line for line in stdout]
                out.write_text("\n".join(stdout), encoding="utf-8")
                err.write_text("", encoding="utf-8")
                samples.append({
                    "group": group, "started": start + (1 + group_number) * 10**9,
                    "finished": start + (25 + group_number) * 10**9,
                    "rootExited": start + (25 + group_number) * 10**9,
                    "runtime": pilot.runtime_facts(stdout, "7.6.10", ENGINE),
                    "limits": {"limitFlags": 0x2008, "activeProcessLimit": 48},
                    "exitCode": 0,
                    "jobAccounting": {"activeProcesses": 0, "totalProcesses": 8, "terminatedForLimits": 0},
                    "suiteIds": list(pilot.PLAN[group]), "stdoutSha256": pilot.hash_file(out),
                    "stderrSha256": pilot.hash_file(err),
                })
            phases.append({"phase": phase, "commit": revision, "tree": tree,
                           "overlapWitness": start + 3 * 10**9 if phase == "split" else None,
                           "started": start, "finished": start + 39 * 10**9, "samples": samples})
        self.receipt = {
            "context": CONTEXT, "version": "7.6.10", "pair": 1, "role": same.ROLE,
            "engine": ENGINE, "engineSha256": "1" * 64, "toolsSha256": "2" * 64,
            "runner": {"imageOS": "synthetic"}, "phases": phases,
        }

    def result(self, edited=None):
        pilot.write_json(self.path, edited or self.receipt)
        return same.compare_receipt(self.path, CONTEXT, "7.6.10", 1)

    def test_complete_same_host_parity(self):
        report = self.result()
        self.assertEqual(report["seconds"], {"reference": 39, "serial": 39, "split": 39})
        self.assertEqual(report["executionSeconds"], {"reference": 24, "serial": 24, "split": 25})
        self.assertEqual(report["overlapSeconds"], 23)
        self.assertEqual(same.order(2), ("split", "serial", "reference"))

    def test_wrong_revision_and_attempt(self):
        for field, value in (("commit", "a" * 40), ("attempt", 2)):
            with self.subTest(field=field):
                r = copy.deepcopy(self.receipt)
                r["context"][field] = value
                with self.assertRaisesRegex(pilot.EvidenceError, "identity or revision"):
                    self.result(r)
        r = copy.deepcopy(self.receipt)
        r["phases"][0]["commit"] = CONTEXT["commit"]
        with self.assertRaisesRegex(pilot.EvidenceError, "phase checkout differs"):
            self.result(r)

    def test_overlap_is_never_inferred_from_completion(self):
        r = copy.deepcopy(self.receipt)
        r["phases"][-1]["samples"][1]["started"] = r["phases"][-1]["samples"][0]["finished"]
        with self.assertRaisesRegex(pilot.EvidenceError, "no actual same-runner group overlap"):
            self.result(r)
        r = copy.deepcopy(self.receipt)
        r["phases"][-1]["overlapWitness"] = None
        with self.assertRaisesRegex(pilot.EvidenceError, "no actual same-runner group overlap"):
            self.result(r)

    def test_refuse_absent_peer_and_unsettled_job(self):
        r = copy.deepcopy(self.receipt)
        r["phases"][-1]["samples"].pop()
        with self.assertRaisesRegex(pilot.EvidenceError, "phase omitted"):
            self.result(r)
        r = copy.deepcopy(self.receipt)
        r["phases"][-1]["samples"][0]["jobAccounting"]["activeProcesses"] = 1
        with self.assertRaisesRegex(pilot.EvidenceError, "settlement"):
            self.result(r)
        r["phases"][-1]["samples"][0]["jobAccounting"].update(activeProcesses=0, terminatedForLimits=1)
        with self.assertRaisesRegex(pilot.EvidenceError, "settlement"):
            self.result(r)

    def test_package_bytes_must_match_the_pinned_reference(self):
        r = copy.deepcopy(self.receipt)
        out = self.root / "serial" / "All" / "stdout.log"
        out.write_text(out.read_text().replace(same.PACKAGE_DIGEST, "0" * 64), encoding="utf-8")
        r["phases"][1]["samples"][0]["stdoutSha256"] = pilot.hash_file(out)
        with self.assertRaisesRegex(pilot.EvidenceError, "packaged product bytes"):
            self.result(r)

    def test_reject_terminal_observations_after_the_deadline(self):
        job = Mock()
        job.poll.return_value = 0
        job.accounting.return_value = {"activeProcesses": 0, "terminatedForLimits": 0}
        clock = Mock(side_effect=(1, 20))
        with self.assertRaisesRegex(pilot.EvidenceError, "deadline"):
            runner.wait_for_jobs({"All": job}, clock, 15)

    def test_root_exit_does_not_end_measurement_before_settlement(self):
        job = Mock()
        job.poll.return_value = 0
        job.accounting.side_effect = [
            {"activeProcesses": 1, "terminatedForLimits": 0},
            {"activeProcesses": 0, "terminatedForLimits": 0},
        ]
        clock = Mock(side_effect=range(1, 15))
        with patch.object(runner.time, "sleep"):
            observed = runner.wait_for_jobs({"All": job}, clock, 15)["All"]
        self.assertEqual(job.accounting.call_count, 2)
        self.assertLess(observed["rootExited"], observed["finished"])

    def test_hosted_evidence_requires_completed_containment(self):
        started, completed = "2026-01-01T01:02:03Z", "2026-01-01T01:04:05Z"
        guard_name = "Verify the checked-out revision and RSAT-free runner"
        containment_name = "Verify Windows process containment"
        names = (guard_name, containment_name, "Collect suite evidence")
        job = {
            "name": "Pilot (7.6.10, 1, SameRunner)",
            "id": 100, "runner_id": 101, "run_id": CONTEXT["run"], "run_attempt": CONTEXT["attempt"],
            "head_sha": CONTEXT["head"], "status": "completed", "conclusion": "success",
            "created_at": started, "started_at": started, "completed_at": completed,
            "steps": [{"name": name, "status": "completed", "conclusion": "success",
                       "started_at": started, "completed_at": completed} for name in names],
        }
        key = ("7.6.10", 1, same.ROLE)
        path = self.root / "jobs.json"
        pilot.write_json(path, {"jobs": [job]})
        timing = pilot.load_job_timings(path, CONTEXT, {key: None}, required_steps=(containment_name,))[key]
        self.assertEqual(timing["testEnd"] - timing["testStart"], 122)
        job["steps"][1]["conclusion"] = "skipped"
        pilot.write_json(path, {"jobs": [job]})
        with self.assertRaisesRegex(pilot.EvidenceError, containment_name):
            pilot.load_job_timings(path, CONTEXT, {key: None}, required_steps=(containment_name,))

    def test_groups_get_private_writable_environment(self):
        inherited = {"Temp": "shared", "PSMODULEANALYSISCACHEPATH": "shared",
                     "GITHUB_OUTPUT": "host-command-file", "GH_TOKEN": "fixture-token",
                     "RUNNER_TRACKING_ID": "runner-owned-tracking"}
        root, left, right = self.root / "checkout", self.root / "left", self.root / "right"
        with patch.dict(runner.os.environ, inherited, clear=True):
            first, second = (runner.suite_environment(root, temp) for temp in (left, right))
        first = {k.upper(): v for k, v in first.items()}
        second = {k.upper(): v for k, v in second.items()}
        self.assertEqual(first["TEMP"], str(left))
        self.assertEqual(second["RUNNER_TEMP"], str(right))
        self.assertEqual(first["GITHUB_WORKSPACE"], str(root))
        self.assertEqual(first["RUNNER_TRACKING_ID"], "runner-owned-tracking")
        self.assertNotEqual(first["PSMODULEANALYSISCACHEPATH"], second["PSMODULEANALYSISCACHEPATH"])
        self.assertTrue({"GITHUB_OUTPUT", "GH_TOKEN"}.isdisjoint(first))

    def test_transcript_change_requires_exact_outcome_parity(self):
        group = "OpsGpoAuxiliary"
        r = copy.deepcopy(self.receipt)
        out = self.root / "split" / group / "stdout.log"
        old = out.read_text()
        out.write_text(old.replace("scenario 0", "new scenario 0", 1), encoding="utf-8")
        with self.assertRaisesRegex(pilot.EvidenceError, "digest differs"):
            self.result(r)
        r["phases"][-1]["samples"][0]["stdoutSha256"] = pilot.hash_file(out)
        with self.assertRaisesRegex(pilot.EvidenceError, "scenario parity differs"):
            self.result(r)


if __name__ == "__main__":
    unittest.main()
