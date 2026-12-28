"""Event, coverage, and diagnostic checks for the standard Windows test route."""

import copy
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import windows_regression_ci as ci

REPOSITORY = "example/adAnalyzer"
COMMIT, TREE, BASE, HEAD = (letter * 40 for letter in "cdba")
SERIAL = (
    "Invoke-PackagedDistributionTests.ps1", "Invoke-RegressionTests.ps1",
    "Invoke-ClassContractTests.ps1", "Invoke-NativeClassTests.ps1",
    "Invoke-SelfContainedTests.ps1", "Invoke-GpoReaderTests.ps1",
    "Invoke-PolicyAnalysisTests.ps1", "Invoke-DirectoryAnalysisTests.ps1",
    "Invoke-OperationsTests.ps1", "Invoke-AssessmentTests.ps1",
    "Invoke-HostAnalysisTests.ps1", "Invoke-AuxiliaryTests.ps1", "Quality",
)
FIRST = ("Invoke-GpoReaderTests.ps1", "Invoke-OperationsTests.ps1", "Invoke-AuxiliaryTests.ps1")
REMAINING = tuple(suite for suite in SERIAL if suite not in FIRST)
BAD = (ci.evidence.EvidenceError, KeyError, TypeError, ValueError)


def pull_request(base_ref="main.v2", fork=False):
    return {
        "repository": {"full_name": REPOSITORY}, "number": 10,
        "pull_request": {
            "base": {"sha": BASE, "ref": base_ref, "repo": {"full_name": REPOSITORY}},
            "head": {"sha": HEAD, "ref": "feature", "repo": {"full_name": "contributor/fork" if fork else REPOSITORY}},
        },
    }


def push():
    return {"repository": {"full_name": REPOSITORY}, "ref": "refs/heads/main.v2", "after": COMMIT, "deleted": False}


class EventContextTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ad-event-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.event_file = Path(self.temporary.name) / "event.json"
        self.environment = {
            "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(self.event_file),
            "GITHUB_REPOSITORY": REPOSITORY, "GITHUB_REF": "refs/pull/10/merge", "GITHUB_SHA": COMMIT,
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2",
        }

    def context(self, event, *, environment=None, parents=(BASE, HEAD), observed=(COMMIT, TREE)):
        self.event_file.write_text(json.dumps(event), encoding="utf-8")
        env = dict(self.environment, **(environment or {}))
        header = "tree " + TREE + "\n" + "".join("parent " + value + "\n" for value in parents) + "\nfixture merge\n"

        def git(*arguments):
            self.assertEqual(arguments, ("cat-file", "commit", COMMIT), "event validation attempted unexpected Git work")
            return header

        with patch.dict(ci.os.environ, env, clear=True), \
                patch.object(ci.evidence, "observed_checkout", return_value=observed), \
                patch.object(ci.evidence, "git", side_effect=git):
            return ci.event_context()

    def assert_identity(self, context, event):
        self.assertEqual(context["repository"], REPOSITORY)
        self.assertEqual((context["commit"], context["tree"]), (COMMIT, TREE))
        self.assertEqual((context["run"], context["attempt"], context["event"]), (123, 2, event))

    def test_pr_targets_and_forks_preserve_existing_formal_coverage(self):
        for branch in ("main.v2", "main"):
            for fork in (False, True):
                with self.subTest(branch=branch, fork=fork):
                    context = self.context(pull_request(branch, fork))
                    self.assert_identity(context, "pull_request")
                    self.assertEqual((context["pr"], context["base"], context["head"]), (10, BASE, HEAD))

        # The temporary package deferral must be explicit, exact and reversible.
        candidate = pull_request()
        candidate.update(action="synchronize", number=36)
        pr = candidate["pull_request"]
        pr["draft"] = True
        pr["base"]["sha"] = "ff5bf15c4b4bf81586fefda2db96187921f1a0b6"
        pr["head"].update(ref="fix/remediation-uncertain-effects", repo={"full_name": "cybrSpace/adAnalyzer"})
        with patch.object(ci.evidence, "git", return_value="changed input") as read_tree:
            self.assertFalse(ci.catalog_development(candidate, "cybrSpace/adAnalyzer", COMMIT))
            read_tree.assert_called_once_with("ls-tree", "-r", COMMIT)
            pr["draft"] = False
            self.assertFalse(ci.catalog_development(candidate, "cybrSpace/adAnalyzer", COMMIT))
            read_tree.assert_called_once()
        for scope, deferred in (("Full", []), ("CatalogDevelopment", list(ci.DEFERRED))):
            log = ["PACKAGE_CHECK_SCOPE=" + scope] + ["PACKAGE_DEFERRED=" + s for s in deferred]
            ci.verify_package_scope(log, scope)
            for bad in (log[1:], log + log, log + ["PACKAGE_DEFERRED=Recovery"], log[:-1]):
                with self.subTest(scope=scope, bad=bad), self.assertRaises(BAD):
                    ci.verify_package_scope(bad, scope)

    def test_empty_fork_payload_uses_trusted_merge_ref_and_header(self):
        context = self.context({})
        self.assert_identity(context, "pull_request")
        self.assertEqual((context["pr"], context["base"], context["head"]), (10, BASE, HEAD))
        self.assertEqual(context["associationSource"], "merge-ref")
        # With no payload, the trusted commit header supplies the parent roles.
        reversed_header = self.context({}, parents=(HEAD, BASE))
        self.assertEqual((reversed_header["base"], reversed_header["head"]), (HEAD, BASE))

    def test_partial_payload_does_not_get_empty_payload_fallback(self):
        for event in ({"repository": {"full_name": REPOSITORY}}, {"number": 10}, {"pull_request": pull_request()["pull_request"]}, [], None):
            with self.subTest(event=event), self.assertRaises(BAD):
                self.context(event)

    def test_pr_requires_exact_two_ordered_distinct_parents(self):
        for event in (pull_request(), {}):
            for parents in ((BASE,), (HEAD, BASE), (BASE, HEAD, "e" * 40), (BASE, BASE)):
                if not event and parents == (HEAD, BASE):
                    continue
                with self.subTest(empty=not event, parents=parents), self.assertRaises(BAD):
                    self.context(event, parents=parents)

    def test_empty_payload_parents_must_be_exact_hex_shas(self):
        for parents in (("bad", HEAD), (BASE, "g" * 40), (BASE, HEAD + "\nparent " + BASE)):
            with self.subTest(parents=parents), self.assertRaises(BAD):
                self.context({}, parents=parents)

    def test_wrong_pr_ref_and_number_are_rejected(self):
        for ref in ("refs/pull/11/merge", "refs/pull/10/head", "refs/heads/main.v2", "refs/pull/0/merge"):
            for event in (pull_request(), {}):
                # Empty payload correctly binds a different positive merge-ref
                # number; full payload must match its own delivered number.
                if not event and ref == "refs/pull/11/merge":
                    continue
                with self.subTest(ref=ref, empty=not event), self.assertRaises(BAD):
                    self.context(event, environment={"GITHUB_REF": ref})
        for number in (0, -1, True, "10", 10.5):
            event = pull_request()
            event["number"] = number
            with self.subTest(number=number), self.assertRaises(BAD):
                self.context(event)

    def test_wrong_repository_or_checkout_is_rejected(self):
        for key in ("repository", "base"):
            event = pull_request()
            if key == "repository":
                event["repository"]["full_name"] = "other/repo"
            else:
                event["pull_request"]["base"]["repo"]["full_name"] = "other/repo"
            with self.subTest(key=key), self.assertRaises(BAD):
                self.context(event)
        with self.assertRaises(BAD):
            self.context(pull_request(), environment={"GITHUB_SHA": "e" * 40})

    def test_delivery_run_and_attempt_must_be_positive_integers(self):
        for name in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
            for value in ("0", "-1", "", "not-a-number", "1.5"):
                for event in (pull_request(), {}):
                    with self.subTest(name=name, value=value, empty=not event), self.assertRaises(BAD):
                        self.context(event, environment={name: value})

    def test_main_v2_push_binds_exact_after_and_checkout(self):
        context = self.context(push(), environment={"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main.v2"}, parents=(BASE,))
        self.assert_identity(context, "push")
        self.assertEqual(context["ref"], "refs/heads/main.v2")

    def test_push_rejects_deletion_wrong_ref_after_repository_or_empty_payload(self):
        changes = ({"deleted": True}, {"deleted": 0}, {"after": "e" * 40}, {"after": "0" * 40}, {"ref": "refs/heads/main"}, {"repository": {"full_name": "other/repo"}})
        for change in changes:
            with self.subTest(change=change), self.assertRaises(BAD):
                self.context(dict(push(), **change), environment={"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main.v2"})
        with self.assertRaises(BAD):
            self.context({}, environment={"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main.v2"})

    def test_other_event_kinds_are_rejected(self):
        for kind in ("pull_request_target", "workflow_dispatch", "workflow_run", "schedule"):
            with self.subTest(kind=kind), self.assertRaises(BAD):
                self.context(pull_request(), environment={"GITHUB_EVENT_NAME": kind})


def completion():
    runtime = {"PSVersion": "7.6.10", "PSEdition": "Core", "framework": "fixture", "culture": "en-US", "uiCulture": "en-US"}
    samples = []
    for ordinal, group in enumerate(("OpsGpoAuxiliary", "Remaining")):
        samples.append({
            "group": group, "suiteIds": list(FIRST if ordinal == 0 else REMAINING),
            "started": ordinal + 1, "rootExited": 100 + ordinal,
            "runtime": dict(runtime), "exitCode": 0,
            "jobAccounting": {"activeProcesses": 0, "totalProcesses": 8, "terminatedForLimits": 0},
        })
    return {"samples": samples, "overlapWitness": 3}


class CompletionTests(unittest.TestCase):
    def test_actual_thirteen_suite_inventory_and_ordered_partition(self):
        self.assertEqual(ci.evidence.SERIAL, SERIAL)
        self.assertEqual(ci.evidence.PLAN["OpsGpoAuxiliary"], FIRST)
        self.assertEqual(ci.evidence.PLAN["Remaining"], REMAINING)
        self.assertEqual(len(FIRST) + len(REMAINING), 13)
        self.assertEqual(ci.verify_completion(completion()), list(FIRST + REMAINING))

        moved = "Invoke-AssessmentTests.ps1"
        balanced_first = (*FIRST, moved)
        balanced_remaining = tuple(suite for suite in REMAINING if suite != moved)
        groups = ci.evidence.ASSESSMENT_SPLIT
        value = completion()
        for sample, group, suites in zip(value["samples"], groups, (balanced_first, balanced_remaining)):
            sample.update(group=group, suiteIds=list(suites))
        self.assertEqual(ci.verify_completion(value, groups), list(balanced_first + balanced_remaining))
        with self.assertRaises(BAD):
            ci.verify_completion(value)
        with self.assertRaises(BAD):
            ci.verify_completion(completion(), groups)
        value["samples"][1]["suiteIds"].append(moved)
        with self.assertRaises(BAD):
            ci.verify_completion(value, groups)

        groups = ("RegressionOnly", "DistributionAndQuality")
        for version in ("5.1", "7.6.10", "7.7.0"):
            self.assertEqual(ci.standard_groups(version), groups)
        regression, distribution = SERIAL[1:-1], (SERIAL[0], SERIAL[-1])
        value = completion()
        for sample, group, suites in zip(value["samples"], groups, (regression, distribution)):
            sample.update(group=group, suiteIds=list(suites))
        self.assertEqual(ci.verify_completion(value, groups), list(regression + distribution))
        for previous in (ci.GROUPS, ci.evidence.ASSESSMENT_SPLIT):
            with self.assertRaises(BAD):
                ci.verify_completion(value, previous)
        for index, suites in enumerate((regression, distribution)):
            for invalid in (suites[:-1], suites + suites[:1], suites[::-1]):
                broken = copy.deepcopy(value)
                broken["samples"][index]["suiteIds"] = list(invalid)
                with self.subTest(index=index, invalid=invalid), self.assertRaises(BAD):
                    ci.verify_completion(broken, groups)
            broken = copy.deepcopy(value)
            broken["samples"][index]["exitCode"] = 1
            with self.assertRaises(BAD):
                ci.verify_completion(broken, groups)

    def test_empty_missing_duplicate_or_reordered_group_rejected(self):
        value = completion()
        for samples in ([], value["samples"][:1], value["samples"] * 2, value["samples"][::-1]):
            with self.subTest(samples=samples), self.assertRaises(BAD):
                ci.verify_completion(dict(value, samples=copy.deepcopy(samples)))

    def test_missing_duplicate_or_unknown_suite_rejected(self):
        for replacement in (list(FIRST[:-1]), [FIRST[0], FIRST[0], FIRST[2]], [*FIRST, "Unexpected.ps1"]):
            value = completion()
            value["samples"][0]["suiteIds"] = replacement
            with self.subTest(replacement=replacement), self.assertRaises(BAD):
                ci.verify_completion(value)

    def test_each_group_must_keep_its_actual_suite_order_and_membership(self):
        value = completion()
        value["samples"][0]["suiteIds"].reverse()
        with self.assertRaises(BAD):
            ci.verify_completion(value)
        value = completion()
        left, right = value["samples"]
        left["suiteIds"][0], right["suiteIds"][0] = right["suiteIds"][0], left["suiteIds"][0]
        with self.assertRaises(BAD):
            ci.verify_completion(value)

    def test_no_overlap_or_runtime_mismatch_rejected(self):
        for witness in (None, 0, 100, 101):
            with self.subTest(witness=witness), self.assertRaises(BAD):
                ci.verify_completion(dict(completion(), overlapWitness=witness))
        value = completion()
        value["samples"][1]["runtime"]["PSEdition"] = "Desktop"
        with self.assertRaises(BAD):
            ci.verify_completion(value)

    def test_failed_process_unsettled_descendant_or_limit_rejected(self):
        mutations = (("exitCode", 27), ("activeProcesses", 1), ("totalProcesses", 0), ("terminatedForLimits", 1))
        for name, number in mutations:
            value = completion()
            row = value["samples"][0]
            if name == "exitCode":
                row[name] = number
            else:
                row["jobAccounting"][name] = number
            with self.subTest(name=name), self.assertRaises(BAD):
                ci.verify_completion(value)


class RawReplayTests(unittest.TestCase):
    def test_stdout_stderr_artifacts_remain_raw_and_actions_commands_are_suppressed(self):
        for groups in (ci.GROUPS, ci.evidence.ASSESSMENT_SPLIT, ci.evidence.DISTRIBUTION_SPLIT):
            with self.subTest(groups=groups):
                self.assert_safe_replay(groups)

    def assert_safe_replay(self, groups):
        with tempfile.TemporaryDirectory(prefix="ad-stream-fixture-") as value:
            root = Path(value)
            original = {}
            for group in groups:
                folder = root / group
                folder.mkdir()
                original[folder / "stdout.log"] = b"\xef\xbb\xbfstdout caf\xc3\xa9 \xf0\x9f\x9a\x80\r\ntrailing \t\x1b[31mred\x1b[0m\r\n::error::literal child text\nno final newline"
                original[folder / "stderr.log"] = b"stderr exception detail\r\n::warning::literal child text\ninvalid byte \xff"
            for path, raw in original.items():
                path.write_bytes(raw)
            out, err = io.StringIO(), io.StringIO()
            token = "0123456789abcdef0123456789abcdef"
            with patch.dict(ci.os.environ, {"GITHUB_ACTIONS": "true"}), \
                    patch.object(ci.sys, "stdout", out), patch.object(ci.sys, "stderr", err), \
                    patch.object(ci.uuid, "uuid4", return_value=SimpleNamespace(hex=token)):
                ci.replay_transcripts(root, groups)
            for path, raw in original.items():
                self.assertEqual(path.read_bytes(), raw)
            self.assertTrue(out.getvalue().startswith("::stop-commands::" + token + "\n"))
            self.assertTrue(out.getvalue().endswith("::" + token + "::\n"))
            self.assertEqual(out.getvalue().count("::stop-commands::" + token), 1)
            self.assertEqual([line for line in out.getvalue().splitlines() if line.startswith("Suite group ")],
                             [f"Suite group {group}" for group in groups])
            self.assertIn("::error::literal child text", out.getvalue())
            self.assertEqual(err.getvalue(), "")
            self.assertEqual(out.getvalue().count("stderr | stderr exception detail"), 2)
            self.assertIn("stderr | ::warning::literal child text", out.getvalue())
            self.assertIn("stderr | invalid byte \ufffd", out.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
