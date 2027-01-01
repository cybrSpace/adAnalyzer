"""Event, coverage, and diagnostic checks for the standard Windows test route."""

import copy
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_windows_suite_pilot import CONTEXT, transcript
import windows_regression_ci as ci
import windows_unit_scope as unit_scope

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

        # The former draft override cannot suppress checks, even in a stale environment.
        draft = pull_request()
        draft.update(action="synchronize", number=36)
        draft["pull_request"]["draft"] = True
        context = self.context(draft, environment={"GITHUB_REF": "refs/pull/36/merge",
                                                   "ADANALYZER_PACKAGE_SCOPE": "CatalogDevelopment"})
        self.assertEqual((context["packageScope"], context["deferred"]), ("Full", []))
        full = ["PACKAGE_CHECK_SCOPE=Full"]
        ci.verify_package_scope(full)
        for log in ([], full * 2, ["PACKAGE_CHECK_SCOPE=CatalogDevelopment"],
                    full + ["PACKAGE_DEFERRED=ManagedInstaller"], full + ["PACKAGE_DEFERRED="]):
            with self.subTest(log=log), self.assertRaises(BAD):
                ci.verify_package_scope(log)

        self.assert_draft_selection()

    def assert_draft_selection(self):
        # A real draft synchronization can opt in for one reviewed commit only.
        event = pull_request()
        parent = "f" * 40
        event.update(action="synchronize", before=parent, after=HEAD)
        event["pull_request"].update(state="open", draft=True)
        event["pull_request"]["head"]["ref"] = "fix/remediation-uncertain-effects"
        context = self.context(event, environment={"GITHUB_RUN_ATTEMPT": "1"})
        merge = f"tree {TREE}\nparent {BASE}\nparent {HEAD}\n\nmerge\n"
        source = f"tree {TREE}\nparent {parent}\n\nunit\n\nADAnalyzer-Unit: 10 {parent} {BASE}\n"
        status = f":100644 100644 {BASE} {HEAD} M\0"
        xml = status + "tests/XmlConsumerProjectionFixture.ps1\0"
        profile = status + "tests/ProfileClassFixture.ps1\0"
        admx = status + "bin/ADAdmxResolver.ps1\0"

        def select(diff=xml, commit=source, checkout=merge, *, route=False):
            def read(*args):
                if args == ("cat-file", "commit", COMMIT):
                    return checkout
                if args == ("cat-file", "commit", HEAD):
                    return commit
                self.assertEqual(args[0], "diff-tree")
                self.assertEqual(args[-3:], (parent, HEAD, "--"))
                self.assertIn("-z", args)
                self.assertIn("--no-renames", args)
                return diff
            with patch.object(unit_scope, "_git", side_effect=read):
                decision = unit_scope.select_unit(context, event)
                if not decision:
                    return None
                return decision.package if route else decision.suites

        self.assertEqual(select(), (SERIAL[8],))
        package = status + "tests/PackagedScanCoordinatorClientFixture.ps1\0"
        self.assertEqual(select(package), SERIAL[:1])
        self.assertEqual(select(status + "bin/ForegroundClient.cs\0", route=True), "Combined")
        collector = status + "tests/AssessmentCollectorClassFixture.ps1\0"
        self.assertEqual(select(collector), (SERIAL[0], SERIAL[9]))
        self.assertEqual(select(package + collector, route=True), "Combined")
        for name in [*unit_scope.OWNERS, *unit_scope.ROUTES]:
            self.assertTrue((Path(__file__).parent.parent / name).is_file(), name)
        catalog = status + "tests/CatalogScanFixture.ps1\0"
        storage = status + "bin/AssessmentCoordinator.cs\0"
        domain = status + "tests/PackagedDomainAssessmentFixture.ps1\0"
        worker = status + "tests/PackagedScanWorkerStopFixture.ps1\0"
        recovery = status + "tests/PackagedCheckpointResumeFixture.ps1\0"
        account = status + "tests/AccountAssessmentFixture.ps1\0"
        for changed, expected in ((xml, "FastSmoke"), (package, "Coordinator"), (catalog, "Catalog"),
                                  (worker, "Worker"), (domain, "Domain"), (recovery, "Recovery"), (account, "Account"),
                                  (worker + recovery, "Recovery"), (worker + catalog, "Catalog"),
                                  (domain + catalog, "Domain"), (account + recovery, "Assessment"),
                                  (catalog + recovery, "Assessment"), (catalog + package, "Combined"),
                                  (storage + package + catalog, "Full")):
            self.assertEqual(select(changed, route=True), expected)
        self.assertEqual(select(xml + catalog + package), (SERIAL[0], SERIAL[8]))
        self.check_shared_owners()
        self.assertEqual(select(package + xml), (SERIAL[0], SERIAL[8]))
        self.assertEqual(select(profile + xml + status + "tests/Invoke-OperationsTests.ps1\0"), SERIAL[8:10])
        self.assertEqual(select(admx), (SERIAL[5], SERIAL[6], SERIAL[8], SERIAL[9]))
        self.assertEqual(select(status + "bin/ADLocalGroupReader.ps1\0"), (SERIAL[11],))
        for bad in ("", xml[:-1], xml * 2, xml.replace(" M", " A"), xml.replace("100644", "100755"),
                    xml + status + ".github/workflows/powershell-tests.yml\0",
                    xml + status + "tests/UnknownCollectorClassFixture.ps1\0",
                    status + "bin/ADPrincipalGroupReader.ps1\0", status + "tmp/retired-bin/ADPrincipalGroupReader.ps1\0",
                    status + "bin/ADHostScanState.ps1\0", status + "tmp/retired-bin/ADHostScanState.ps1\0",
                    status + "bin/AssessmentHost.ps1\0", status + "tests/RetryFixture.ps1\nother\0"):
            with self.subTest(diff=bad):
                self.assertIsNone(select(diff=bad))
        for bad in (source.replace("Unit: 10", "Unit: 11"), source.replace("10 " + parent, "10 " + BASE),
                    source.replace(parent, BASE), source.replace(BASE, HEAD), source.replace(TREE, HEAD),
                    source.replace("\n\nunit", "\nparent " + BASE + "\n\nunit"),
                    source.split("ADAnalyzer-Unit")[0], source + "more\n", source + f"ADAnalyzer-Unit: 10 {parent} {BASE}\n"):
            with self.subTest(source=bad):
                self.assertIsNone(select(commit=bad))
        self.assertIsNone(select(checkout=merge.replace(BASE, HEAD)))
        with patch.object(unit_scope, "_git", side_effect=OSError("shallow checkout")):
            self.assertIsNone(unit_scope.select_unit(context, event))
        with patch.object(unit_scope, "_git", side_effect=AssertionError("unexpected Git request")):
            for change in ({"action": "opened"}, {"after": BASE}, {"before": "--help"}, {"before": "0" * 40}):
                with self.subTest(change=change):
                    self.assertIsNone(unit_scope.select_unit(context, {**event, **change}))
            for change in ({"head": pull_request()["pull_request"]["head"]}, {"draft": False},
                           {"state": "closed"}, {"head": pull_request(fork=True)["pull_request"]["head"]},
                           {"base": pull_request("main")["pull_request"]["base"]}):
                with self.subTest(change=change):
                    other = {**event, "pull_request": {**event["pull_request"], **change}}
                    self.assertIsNone(unit_scope.select_unit(context, other))
            self.assertIsNone(unit_scope.select_unit(context, {}))
            self.assertIsNone(unit_scope.select_unit({**context, "attempt": 2}, event))
            self.assertIsNone(unit_scope.select_unit({**context, "event": "push"}, event))

    def check_shared_owners(self):
        root = Path(__file__).parent.parent
        for path, early, later, first, second in (
                ("bin/AssessmentRules.cs", "class CatalogMembership", "class ScanCoordinator", "Domain", "Full"),
                ("bin/AssessmentCatalog.cs", "class DomainDefaults", "class CatalogEvidence", "Domain", "Combined"),
                ("tests/PackagedScanCoordinatorFixture.ps1", "function New-OperatorRoster",
                 "Assert-PhysicalReceiptCapacity", "Coordinator", "Full"),
                ("README.md", "ADAnalyzer", "Invoke-ADAnalyzerForeground", "Assessment", "Combined")):
            parent = (root / path).read_text(encoding="utf-8")
            for marker, expected in ((early, first), (later, second)):
                self.assertIn(marker, parent)
                line = next(line for line in parent.splitlines() if marker in line)
                candidate = parent.replace(line, line + "\n        " + marker, 1)
                if path == "README.md":
                    candidate = parent + "\n" + marker
                with patch.object(unit_scope, "_git", side_effect=[parent, candidate]):
                    self.assertEqual(unit_scope._route(path, HEAD, TREE), expected, marker)
        before = (root / "tests/Invoke-PackagedDistributionTests.ps1").read_text(encoding="utf-8")
        for anchor, extra, expected in (
                ('                "PASS packaged catalog 909', '                "PASS example via $case"', "Catalog"),
                ("                        'PASS packaged Windows coordinator rejected detached",
                 "                        'PASS packaged example'", "Coordinator")):
            self.assertIn(anchor, before)
            after = before.replace(anchor, extra + "\n" + anchor, 1)
            self.assertEqual(unit_scope._added_cases(before, after), expected)
            self.assertEqual(unit_scope._added_cases(after, before), "Full")
            self.assertEqual(unit_scope._added_cases(before, before + extra + "\n"), "Full")
            self.assertEqual(unit_scope._added_cases(before, after + "# changed\n"), "Full")
            self.assertEqual(unit_scope._added_cases(before, after.replace(extra, extra + " ; exit 0")), "Full")

        # Whitespace does not move a PowerShell assertion outside its conditional.
        guards = "                        if (-not $developmentChecks) {\n"
        sections = before.split(guards)
        self.assertEqual(len(sections), 3)
        for index in (1, 2):
            edited = sections.copy()
            edited[index] = "                        'PASS new protected history check'\n" + edited[index]
            self.assertEqual(unit_scope._added_cases(before, guards.join(edited)), "Full")

        path = "tests/PackagedScanCoordinatorFixture.ps1"
        original = (root / path).read_text(encoding="utf-8")
        for anchor in ("# Keep disk-heavy history fills", "'PASS Desktop legacy receipt",
                       "'PASS packaged Windows issued manual batches", "'PASS packaged Windows journal refused admission before"):
            self.assertEqual(original.count(anchor), 1)
            edited = original.replace(anchor, "'PASS another physical test'\n" + anchor)
            with patch.object(unit_scope, "_git", side_effect=[original, edited]):
                self.assertEqual(unit_scope._route(path, HEAD, TREE), "Full", anchor)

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

        self.assert_unit_evidence(groups, value)

    def assert_unit_evidence(self, groups, value):
        # Draft smoke is a distinct plan. Neither set of receipts can satisfy the other.
        affected = (SERIAL[8],)
        unit = ci.evidence.UNIT_SPLIT
        plan = (*SERIAL[1:5], *affected), (SERIAL[0], SERIAL[-1])
        sample = completion()
        for row, name, suites in zip(sample["samples"], unit, plan):
            row.update(group=name, suiteIds=list(suites))
        self.assertEqual(ci.verify_completion(sample, unit, affected=affected), list(plan[0] + plan[1]))
        for proposal in ((), affected * 2, ("unknown",), (SERIAL[10], SERIAL[6]), (SERIAL[5],)):
            with self.subTest(proposal=proposal), self.assertRaises(BAD):
                ci.verify_completion(sample, unit, affected=proposal)
        with self.assertRaises(BAD):
            ci.verify_completion(sample, groups)
        with self.assertRaises(BAD):
            ci.verify_completion(value, unit, affected=affected)

        packaged = copy.deepcopy(sample)
        packaged["samples"][0]["suiteIds"] = list(SERIAL[1:5])
        packaged["samples"][1]["group"] = groups[1]
        self.assertEqual(ci.verify_completion(packaged, (unit[0], groups[1]), affected=SERIAL[:1]),
                         list(SERIAL[1:5] + plan[1]))
        with self.assertRaises(BAD):
            ci.verify_completion(packaged, unit, affected=SERIAL[:1])
        with self.assertRaises(BAD):
            ci.verify_completion(packaged, (unit[0], groups[1]), affected=affected)

        smoke = ["PACKAGE_CHECK_SCOPE=FastSmoke", "PACKAGE_SMOKE_LOADERS=Class,Command",
                 "COLD_CLIENT=StandaloneMixedCaseFile", "PACKAGE_FILES=51", f"PACKAGE_TREE={TREE}",
                 "PACKAGE_INVENTORY_SHA256=" + "f" * 64,
                 "PASS unpacked package inventory matches tracked Git bytes",
                 "PASS unpacked Windows bundled assembly identity via Manifest and Binary"]
        for loader in ("Class", "Command"):
            smoke.extend(["PASS unpacked checkpoint finish clock before journal publication",
                          f"PASS unpacked package deferred host coverage via {loader}",
                          f"PASS unpacked package offline report and plan via {loader}",
                          f"PASS unpacked account assessment RawDirectoryPackaged via {loader}",
                          f"PASS unpacked account assessment ProfileFilePackaged via {loader}"])

        def verify(lines):
            ci.verify_package_scope(lines, expected="FastSmoke")
            ci.evidence.check_positive_evidence(SERIAL[0], lines, TREE, minimum_counts=True, smoke=True)

        for package, group in ci.evidence.PACKAGE_GROUPS.items():
            pair = unit[0], group
            mapped = copy.deepcopy(packaged)
            mapped["samples"][1]["group"] = group
            self.assertEqual(ci.verify_completion(mapped, pair, affected=SERIAL[:1], package=package),
                             list(SERIAL[1:5] + plan[1]))
            with self.assertRaises(BAD):
                ci.verify_completion(mapped, pair, affected=SERIAL[:1], package="Full")
            log = ["PACKAGE_CHECK_SCOPE=" + package, "PACKAGE_AFFECTED_LOADERS=Class,Command",
                   "COLD_CLIENT=StandaloneMixedCaseFile"]
            for loader in ("Class", "Command"):
                if package in ("Catalog", "Domain", "Assessment", "Combined"):
                    log.extend([f"PASS packaged internal Domain paging adapter via {loader}",
                                f"PASS packaged catalog 909 decisions via {loader}"])
                if package in ("Domain", "Assessment", "Combined"):
                    log.append(f"PASS packaged Domain shared decisions and structured report via {loader}")
                if package in ("Account", "Assessment", "Combined"):
                    log.append(f"PASS unpacked account assessment OriginalEvidencePackaged via {loader}")
            if package not in ("Coordinator", "Account"):
                log.append("PASS packaged worker bounded admission and detached intent")
            if package != "Account":
                log.append("PASS packaged worker cleanup fault retires the credential and retains capacity")
            if package in ("Recovery", "Assessment", "Combined"):
                log.extend(["PASS protected Save acknowledged and freshly recovered exact publication",
                            "PASS packaged checkpoint retention bounded wraparound and unsafe clock refusal"])
            elif package in ("Catalog", "Worker", "Domain", "Account"):
                with self.assertRaises(BAD):
                    ci.verify_package_scope(log + ["PASS packaged checkpoint retention bounded wraparound and unsafe clock refusal"],
                                            expected=package)
            if package in ("Coordinator", "Combined"):
                log.extend(["COORDINATOR_DEPTH=Development",
                            "PASS packaged Windows coordinator held one scan across two native identities and a terminated client",
                            "PASS packaged Windows journal refused admission at the injected 16384 receipt counter boundary"])
            ci.verify_package_scope(log, expected=package)
            with self.assertRaises(BAD):
                ci.verify_package_scope(log)
            for i in range(len(log)):
                for bad in (log[:i] + log[i + 1:], log + [log[i]], log + ["Issued protected history to 8191"]):
                    with self.assertRaises(BAD):
                        ci.verify_package_scope(bad, expected=package)
        verify(smoke)
        with self.assertRaises(BAD):
            ci.verify_package_scope(smoke)
        with self.assertRaises(BAD):
            ci.evidence.check_positive_evidence(SERIAL[0], smoke, TREE, minimum_counts=True)
        for i in range(len(smoke)):
            for invalid in (smoke[:i] + smoke[i + 1:], smoke + [smoke[i]]):
                with self.subTest(line=i), self.assertRaises(BAD):
                    verify(invalid)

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

        # Exercise the standard wrapper, including failure replay and private teardown.
        # Both groups always emit all passing suite summaries, even when a child stalls.
        grace = ci.runner.PROCESS_GRACE * 1_000_000_000
        for case, delay, refusal in (
                ("timely", grace - 1, None),
                ("at grace", grace, "did not settle after its root exited"),
                ("late", grace + 1, "did not settle after its root exited"),
                ("skip", 0, "skipped scenario"),
                ("timeout", ci.runner.PHASE_TIMEOUT * 1_000_000_000 - 1, "exceeded its deadline")):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as folder:
                self.assert_wrapper_result(Path(folder), case, delay, refusal)

    def assert_wrapper_result(self, root, case, delay, refusal):
        args = SimpleNamespace(output=root / "output", version="7.6.10", engine=Path(__file__).resolve())
        groups = ci.evidence.DISTRIBUTION_SPLIT
        jobs, closed, streams = {}, [], {}
        now = 0

        def advance(seconds):
            nonlocal now
            self.assertEqual(now, 1)  # One pending poll, then a scheduler delay.
            self.assertGreater(seconds, 0)
            self.assertGreater(delay, 0)
            now += delay

        @contextmanager
        def prepare(command, checkout, env, stdout, stderr):
            group = command[command.index("-SuiteGroup") + 1]
            second = group == groups[1]
            self.assertEqual(env["GITHUB_WORKSPACE"], str(checkout))
            self.assertEqual((stdout, stderr),
                             (args.output / group / "stdout.log", args.output / group / "stderr.log"))
            lines = transcript(args.version, group)
            lines[0] = "Test executable: " + command[0]
            if second:
                lines.insert(lines.index("PILOT_SUITE_BEGIN " + SERIAL[0]) + 1, "PACKAGE_CHECK_SCOPE=Full")
            streams[stdout] = ("\n".join(lines) + "\n").encode()
            streams[stderr] = b"SKIP required package child\n" if second and case == "skip" else b""
            stdout.write_bytes(streams[stdout])
            stderr.write_bytes(streams[stderr])
            job = jobs[group] = Mock()

            def poll():
                nonlocal now
                # Both roots are alive for the wrapper's initial overlap check.
                if job.poll.call_count <= (1 if second else 2):
                    return None
                now = max(now, 1)
                return None if second and case == "timeout" else 0

            job.poll.side_effect = poll
            job.stop.return_value = True
            job.limit_configuration.return_value = {"limitFlags": 0x2008, "activeProcessLimit": 48}
            settled = {"activeProcesses": 0, "terminatedForLimits": 0, "totalProcesses": 2}
            job.accounting.return_value = settled
            if second and case not in ("skip", "timeout"):
                job.accounting.side_effect = [dict(settled, activeProcesses=1), settled]
            if not second and case == "timeout":
                job.stop.side_effect = OSError("synthetic stop failure")
            try:
                yield job
            finally:
                closed.append(group)

        out, err = io.StringIO(), io.StringIO()
        plan = dict(CONTEXT, packageScope="Full", deferred=[]), ()
        with (redirect_stdout(out), redirect_stderr(err),
              patch.dict(ci.runner.os.environ, RUNNER_TEMP=str(root)),
              patch.object(ci, "os", SimpleNamespace(name="nt", environ={})),
              patch.object(ci, "execution_plan", return_value=plan),
              patch.object(ci, "time", SimpleNamespace(monotonic_ns=lambda: now)),
              patch.object(ci.runner, "time", SimpleNamespace(sleep=advance)),
              patch.object(ci.runner, "prepare_directory", side_effect=lambda _, path, *rest: path.mkdir()),
              patch.object(ci.runner, "assert_checkout"),
              patch.object(ci.evidence, "find_tool_digest", return_value="1" * 64),
              patch.object(ci.runner, "PreparedJob", prepare)):
            if refusal:
                with self.assertRaisesRegex(ci.evidence.EvidenceError, refusal):
                    ci.run(args)
            else:
                receipt = ci.run(args)
                self.assertCountEqual(receipt["suiteIds"], SERIAL)
                sample = receipt["result"]["samples"][1]
                self.assertEqual(sample["finished"] - sample["rootExited"], delay)

        self.assertEqual(closed, list(reversed(groups)))
        self.assertEqual(len(streams), 4)
        self.assertEqual(list(root.iterdir()), [args.output])
        self.assertEqual("STANDARD_WINDOWS_RECEIPT=" in out.getvalue(), not refusal)
        self.assertEqual("synthetic stop failure" in err.getvalue(), case == "timeout")
        for group, job in jobs.items():
            job.resume.assert_called_once_with()
            if case in ("timely", "skip"):
                job.stop.assert_not_called()
            else:
                job.stop.assert_called_once_with(ci.runner.PROCESS_GRACE)
            self.assertIn("Suite group " + group, out.getvalue())
        files = {path for path in args.output.rglob("*") if path.is_file()}
        self.assertEqual(files, set(streams) if refusal else {*streams, args.output / "receipt.json"})
        self.assertLess(sum(map(len, streams.values())), 128 * 1024)
        for path, raw in streams.items():
            self.assertEqual(path.read_bytes(), raw)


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
