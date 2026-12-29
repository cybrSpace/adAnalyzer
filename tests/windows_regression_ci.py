"""Run the standard Windows regression check once in two isolated suite groups."""

import argparse
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

import windows_suite_pilot as evidence
import windows_suite_runner as runner
import windows_unit_scope as scope

GROUPS = ("OpsGpoAuxiliary", "Remaining")
ASSESSMENT_BALANCED_SCHEDULE = "assessment-balanced-v1"
DISTRIBUTION_SCHEDULE = "distribution-balanced-v1"
UNIT_SCHEDULE = "draft-affected-v3"


def standard_groups(version):
    evidence.require(version in evidence.RUNTIMES, "unrecognized Windows runtime")
    return evidence.DISTRIBUTION_SPLIT


def verify_package_scope(transcript, *, expected="Full"):
    evidence.require(expected in ("FastSmoke", "Full", *evidence.PACKAGE_GROUPS), "unknown scope")
    evidence.require(evidence.prefixed(transcript, "PACKAGE_CHECK_SCOPE=") == [expected],
                     "package check scope missing or incorrect")
    partial = expected in evidence.PACKAGE_GROUPS
    evidence.require(evidence.prefixed(transcript, "PACKAGE_AFFECTED_LOADERS=")
                     == (["Class,Command"] if partial else []), "wrong affected loaders")
    broker = expected in ("Coordinator", "Combined")
    evidence.require(evidence.prefixed(transcript, "COORDINATOR_DEPTH=")
                     == (["Development"] if broker else []), "wrong coordinator depth")
    if partial:
        # The package harness checks every selected case. Independently reject missing,
        # repeated or out-of-scope stages in the captured Windows stream.
        broad = expected in ("Assessment", "Combined")
        for loader in ("Class", "Command"):
            for case, enabled in (
                    ("packaged internal Domain paging adapter", broad or expected in ("Domain", "Catalog")),
                    ("packaged catalog 909 decisions", broad or expected in ("Domain", "Catalog")),
                    ("packaged Domain shared decisions and structured report", broad or expected == "Domain"),
                    ("unpacked account assessment OriginalEvidencePackaged", broad or expected == "Account")):
                evidence.require(transcript.count(f"PASS {case} via {loader}") == int(enabled),
                                 f"incorrect coverage of {case} via {loader}")
        for case, enabled in (
                ("packaged worker bounded admission and detached intent", expected not in ("Coordinator", "Account")),
                ("packaged worker cleanup fault retires the credential and retains capacity", expected != "Account"),
                ("protected Save acknowledged and freshly recovered exact publication", broad or expected == "Recovery"),
                ("packaged checkpoint retention bounded wraparound and unsafe clock refusal", broad or expected == "Recovery")):
            evidence.require(transcript.count("PASS " + case) == int(enabled), f"incorrect coverage of {case}")
        for case in ("coordinator held one scan across two native identities and a terminated client",
                     "journal refused admission at the injected 16384 receipt counter boundary"):
            evidence.require(transcript.count("PASS packaged Windows " + case) == int(broker),
                             "incorrect coordinator coverage")
        for prefix in ("Issued protected history to ", "Protected receipt boundary issueMs="):
            evidence.require(not evidence.prefixed(transcript, prefix), "unexpected capacity work")
        evidence.require(evidence.prefixed(transcript, "COLD_CLIENT=") == ["StandaloneMixedCaseFile"],
                         "missing cold launch")
    if expected == "FastSmoke":
        evidence.require(evidence.prefixed(transcript, "PACKAGE_SMOKE_LOADERS=") == ["Class,Command"]
                         and evidence.prefixed(transcript, "COLD_CLIENT=") == ["StandaloneMixedCaseFile"],
                         "missing packaged smoke routes")
    evidence.require(not evidence.prefixed(transcript, "PACKAGE_DEFERRED="),
                     "unexpected deferred package checks")


def event_context():
    kind = os.environ["GITHUB_EVENT_NAME"]
    event = evidence.read_json(Path(os.environ["GITHUB_EVENT_PATH"]))
    evidence.require(isinstance(event, dict), "expected an event object")
    repository = os.environ["GITHUB_REPOSITORY"]
    ref, expected = os.environ["GITHUB_REF"], os.environ["GITHUB_SHA"]
    commit, tree = evidence.observed_checkout()
    evidence.require(commit == expected, "checkout differs from the event commit")
    if event or kind != "pull_request":
        evidence.require(event["repository"]["full_name"] == repository, "event repository differs")
    run, attempt = int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"])
    evidence.require(run > 0 and attempt > 0, "invalid workflow run or attempt")
    context = {"repository": repository, "ref": ref, "commit": commit, "tree": tree,
               "run": run, "attempt": attempt, "event": kind, "packageScope": "Full", "deferred": []}
    if kind == "pull_request":
        merge_ref = re.fullmatch(r"refs/pull/([1-9][0-9]*)/merge", ref)
        evidence.require(merge_ref is not None, "wrong PR merge ref")
        number = int(merge_ref[1])
        header = evidence.git("cat-file", "commit", commit).split("\n\n", 1)[0]
        parents = evidence.prefixed(header.splitlines(), "parent ")
        evidence.require(len(parents) == len(set(parents)) == 2 and
                         all(evidence.HEX40.fullmatch(parent) for parent in parents),
                         "PR checkout must contain two exact merge parents")
        source = "merge-ref"
        if event:
            pr = event["pull_request"]
            base, head = pr["base"], pr["head"]
            evidence.require(type(event["number"]) is int and event["number"] == number, "wrong PR merge ref")
            evidence.require(base["repo"]["full_name"] == repository, "PR base repository differs")
            evidence.require(parents == [base["sha"], head["sha"]],
                             "checkout parents differ from the exact event base and head")
            source = "event-payload"
        # Fork events can omit the payload. The exact GitHub merge ref still binds both parents.
        context.update(pr=number, base=parents[0], head=parents[1], associationSource=source)
    elif kind == "push":
        evidence.require(ref == event["ref"] == "refs/heads/main.v2", "unexpected push ref")
        evidence.require(event["deleted"] is False and event["after"] == commit,
                         "push was deleted or does not match the checkout")
    else:
        raise evidence.EvidenceError("expected a pull_request or main.v2 push event")
    return context


def execution_plan():
    context = event_context()
    event = evidence.read_json(Path(os.environ["GITHUB_EVENT_PATH"]))
    decision = scope.select_unit(context, event)
    affected = decision.suites if decision else ()
    if affected:
        deferred = [s for s in evidence.SERIAL[5:-1] if s not in affected]
        context["packageScope"] = decision.package
        if decision.package != "Full":
            deferred.insert(0, {
                "FastSmoke": "Full packaged distribution",
                "Account": "Catalog, Domain, worker, recovery, installer and coordinator",
                "Worker": "Full account, catalog, Domain, recovery, installer and coordinator",
                "Catalog": "Full account, Domain integration, recovery, installer and coordinator",
                "Domain": "Full account, recovery, installer and coordinator",
                "Recovery": "Full account, catalog, Domain, installer and coordinator",
                "Assessment": "Installer and coordinator",
                "Coordinator": "Full assessment and physical history limits",
                "Combined": "Physical history limits",
            }[decision.package])
        context.update(previousHead=event["before"], affected=list(affected), deferred=deferred)
    return context, affected


def verify_completion(result, groups=GROUPS, *, affected=(), package=None):
    if affected:
        evidence.require(groups == evidence.unit_groups(affected, package), "unit selection requires the draft plan")
    else:
        evidence.require(groups in (GROUPS, evidence.ASSESSMENT_SPLIT, evidence.DISTRIBUTION_SPLIT),
                         "unrecognized completion plan")
    samples = result["samples"]
    evidence.require(tuple(row["group"] for row in samples) == groups, "missing or duplicate suite group")
    evidence.require(all(tuple(row["suiteIds"]) == evidence.suite_plan(row["group"], affected) for row in samples),
                     "suite group membership or order differs from the execution plan")
    suites = [suite for row in samples for suite in row["suiteIds"]]
    expected = set(evidence.SERIAL)
    if affected:
        expected.difference_update(s for s in evidence.SERIAL[5:-1] if s not in affected)
    evidence.require(len(suites) == len(set(suites)) and set(suites) == expected,
                     "suite groups do not cover the selected plan exactly once")
    first, second = samples
    witness = result["overlapWitness"]
    evidence.require(witness is not None and
                     max(row["started"] for row in samples) <= witness < min(row["rootExited"] for row in samples),
                     "suite process overlap was not observed")
    evidence.require(first["runtime"] == second["runtime"], "suite groups ran in different runtimes")
    for row in samples:
        counts = row["jobAccounting"]
        evidence.require(row["exitCode"] == 0 and counts["activeProcesses"] == 0 and
                         counts["terminatedForLimits"] == 0 and counts["totalProcesses"] > 0,
                         "a suite process tree did not settle successfully")
    return suites


def replay_transcripts(output, groups=GROUPS):
    # Captured child output is diagnostic data. Keep it from issuing Actions commands.
    token = uuid.uuid4().hex
    hosted = os.environ.get("GITHUB_ACTIONS") == "true"
    if hosted:
        print(f"::stop-commands::{token}", flush=True)
    try:
        for group in groups:
            print(f"Suite group {group}", flush=True)
            for name in ("stdout.log", "stderr.log"):
                transcript = output / group / name
                if not transcript.is_file():
                    continue
                text = transcript.read_text(encoding="utf-8-sig", errors="replace")
                if name == "stderr.log":
                    text = "".join(f"stderr | {line}\n" for line in text.splitlines())
                if text:
                    print(text, end="" if text.endswith("\n") else "\n", flush=True)
    finally:
        if hosted:
            print(f"::{token}::", flush=True)


def run(args):
    evidence.require(os.name == "nt", "standard Windows regression requires Windows")
    context, affected = execution_plan()
    package = context["packageScope"]
    groups = evidence.unit_groups(affected, package) if affected else standard_groups(args.version)
    if affected:
        print("Draft unit only. Full verification still required. Affected suites:", ", ".join(affected))
        print("Deferred until full verification:", ", ".join(context["deferred"]))
    print("WINDOWS_GATE=" + ("Unit" if affected else "Full"), flush=True)
    origin = Path.cwd()
    engine = args.engine.resolve(strict=True)
    engine_sha = evidence.hash_file(engine)
    tools_sha = evidence.find_tool_digest(origin)
    args.output.mkdir(parents=True, exist_ok=False)
    print(f"Running {args.version} suite groups on one runner", flush=True)
    start = time.monotonic_ns()

    def clock():
        return time.monotonic_ns() - start

    try:
        result = runner.run_groups(args.output, groups, args.version, context["commit"], context["tree"],
                                   str(engine), tools_sha, origin, clock, minimum_counts=True, affected=affected)
    finally:
        primary = sys.exc_info()[1]
        try:
            replay_transcripts(args.output, groups)
        except OSError as error:
            if primary is None:
                raise
            print(f"Could not replay captured suite output: {error}", file=sys.stderr)
    suites = verify_completion(result, groups, affected=affected, package=package)
    verify_package_scope(evidence.lines(args.output / groups[1] / "stdout.log"), expected=package)
    evidence.require((result["commit"], result["tree"]) == (context["commit"], context["tree"]),
                     "suite evidence differs from the event checkout")
    evidence.require(execution_plan() == (context, affected), "event or checkout drifted during tests")
    evidence.require(evidence.hash_file(engine) == engine_sha and evidence.find_tool_digest(origin) == tools_sha,
                     "selected engine or pinned tools changed during tests")
    receipt = {"context": context, "version": args.version, "engineSha256": engine_sha,
               "toolsSha256": tools_sha, "suiteIds": suites, "result": result}
    receipt["suiteSchedule"] = UNIT_SCHEDULE if affected else DISTRIBUTION_SCHEDULE
    evidence.write_json(args.output / "receipt.json", receipt)
    print("STANDARD_WINDOWS_RECEIPT=" + json.dumps(receipt, separators=(",", ":")), flush=True)
    return receipt


def main():
    # Match the runner shell's decoding independently of the Windows ANSI code page.
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--version", choices=evidence.RUNTIMES, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        run(args)
    except (ValueError, OSError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Windows regression failed: {error}", file=sys.stderr)
        for cleanup in getattr(error, "cleanup_errors", ()):
            print(f"Windows regression cleanup failed: {cleanup}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
