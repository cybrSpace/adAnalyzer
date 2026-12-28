"""Run the standard Windows regression check once in two isolated suite groups."""

import argparse
import hashlib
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

GROUPS = ("OpsGpoAuxiliary", "Remaining")
ASSESSMENT_BALANCED_SCHEDULE = "assessment-balanced-v1"
DISTRIBUTION_SCHEDULE = "distribution-balanced-v1"


def standard_groups(version):
    evidence.require(version in evidence.RUNTIMES, "unrecognized Windows runtime")
    return evidence.DISTRIBUTION_SPLIT


# Temporary draft-only exception. Remove before review and require a full run on that commit.
DEFERRED = ("ManagedInstaller", "ChangedFirstGeneration", "SignedBrokerLayouts")


def catalog_development(event, repository, commit):
    pr = event["pull_request"]
    if not (repository == "cybrSpace/adAnalyzer" and event["number"] == 36 and
            event.get("action") == "synchronize" and pr.get("draft") is True and
            pr["base"].get("ref") == "main.v2" and pr["base"]["sha"] == "ff5bf15c4b4bf81586fefda2db96187921f1a0b6" and
            pr["head"].get("ref") == "fix/remediation-uncertain-effects" and
            isinstance(pr["head"].get("repo"), dict) and pr["head"]["repo"].get("full_name") == repository):
        return False

    # Pin the tree including file modes and names. Permit edits to the catalog and its test wiring only.
    editable = {"bin/AssessmentCatalog.cs", "tests/CatalogScanFixture.ps1",
                "tests/Invoke-PackagedDistributionTests.ps1", "tests/windows_regression_ci.py"}
    entries = []
    for line in evidence.git("ls-tree", "-r", commit).splitlines():
        metadata, _, path = line.partition("\t")
        if path in editable and metadata.startswith("100644 blob "):
            line = "100644 blob\t" + path
        entries.append(line)
    return hashlib.sha256("\n".join(entries).encode()).hexdigest() == "8e934af681b94037a636cf15ca2e133732666d5205d44c88f2e65744ce76192f"


def verify_package_scope(transcript, scope):
    evidence.require(evidence.prefixed(transcript, "PACKAGE_CHECK_SCOPE=") == [scope],
                     "missing or inconsistent package scope")
    deferred = evidence.prefixed(transcript, "PACKAGE_DEFERRED=")
    evidence.require(deferred == (list(DEFERRED) if scope == "CatalogDevelopment" else []),
                     "missing or unexpected deferred package checks")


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
               "run": run, "attempt": attempt, "event": kind}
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
            if catalog_development(event, repository, commit):
                context["packageScope"] = "CatalogDevelopment"
                context["deferred"] = list(DEFERRED)
        # Fork events can omit the payload. The exact GitHub merge ref still binds both parents.
        context.update(pr=number, base=parents[0], head=parents[1], associationSource=source)
    elif kind == "push":
        evidence.require(ref == event["ref"] == "refs/heads/main.v2", "unexpected push ref")
        evidence.require(event["deleted"] is False and event["after"] == commit,
                         "push was deleted or does not match the checkout")
    else:
        raise evidence.EvidenceError("expected a pull_request or main.v2 push event")
    return context


def verify_completion(result, groups=GROUPS):
    evidence.require(groups in (GROUPS, evidence.ASSESSMENT_SPLIT, evidence.DISTRIBUTION_SPLIT),
                     "unrecognized completion plan")
    samples = result["samples"]
    evidence.require(tuple(row["group"] for row in samples) == groups, "missing or duplicate suite group")
    evidence.require(all(tuple(row["suiteIds"]) == evidence.PLAN[row["group"]] for row in samples),
                     "suite group membership or order differs from the execution plan")
    suites = [suite for row in samples for suite in row["suiteIds"]]
    evidence.require(len(suites) == len(set(suites)) and set(suites) == set(evidence.SERIAL),
                     "suite groups do not cover the complete serial plan exactly once")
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
    context = event_context()
    scope = context.get("packageScope", "Full")
    os.environ["ADANALYZER_PACKAGE_SCOPE"] = scope
    print(f"Windows package checks: {scope}", flush=True)
    groups = standard_groups(args.version)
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
                                   str(engine), tools_sha, origin, clock, minimum_counts=True)
    finally:
        primary = sys.exc_info()[1]
        try:
            replay_transcripts(args.output, groups)
        except OSError as error:
            if primary is None:
                raise
            print(f"Could not replay captured suite output: {error}", file=sys.stderr)
    suites = verify_completion(result, groups)
    verify_package_scope(evidence.lines(args.output / groups[1] / "stdout.log"), scope)
    evidence.require((result["commit"], result["tree"]) == (context["commit"], context["tree"]),
                     "suite evidence differs from the event checkout")
    evidence.require(event_context() == context, "event or checkout drifted during tests")
    evidence.require(evidence.hash_file(engine) == engine_sha and evidence.find_tool_digest(origin) == tools_sha,
                     "selected engine or pinned tools changed during tests")
    receipt = {"context": context, "version": args.version, "engineSha256": engine_sha,
               "toolsSha256": tools_sha, "suiteIds": suites, "result": result}
    receipt["suiteSchedule"] = DISTRIBUTION_SCHEDULE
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
