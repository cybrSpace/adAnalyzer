"""Collect and compare the optional split-runner Windows suite pilot."""

import argparse
import hashlib
import json
import math
import os
import platform
import re
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath


RUNTIMES = ("5.1", "7.6.10", "7.7.0")
PAIRS = (1, 2)
GROUPS = ("All", "OpsGpoAuxiliary", "Remaining")
SERIAL = (
    "Invoke-PackagedDistributionTests.ps1",
    "Invoke-RegressionTests.ps1",
    "Invoke-ClassContractTests.ps1",
    "Invoke-NativeClassTests.ps1",
    "Invoke-SelfContainedTests.ps1",
    "Invoke-GpoReaderTests.ps1",
    "Invoke-PolicyAnalysisTests.ps1",
    "Invoke-DirectoryAnalysisTests.ps1",
    "Invoke-OperationsTests.ps1",
    "Invoke-AssessmentTests.ps1",
    "Invoke-HostAnalysisTests.ps1",
    "Invoke-AuxiliaryTests.ps1",
    "Quality",
)
FIRST = ("Invoke-GpoReaderTests.ps1", "Invoke-OperationsTests.ps1", "Invoke-AuxiliaryTests.ps1")
PLAN = dict(zip(GROUPS, (SERIAL, FIRST, tuple(s for s in SERIAL if s not in FIRST))))
# Existing comparison pilots keep their established default groups.
ASSESSMENT_SPLIT = ("OpsGpoAuxiliaryWithAssessment", "RemainingWithoutAssessment")
ASSESSMENT = "Invoke-AssessmentTests.ps1"
PLAN[ASSESSMENT_SPLIT[0]] = (*FIRST, ASSESSMENT)
PLAN[ASSESSMENT_SPLIT[1]] = tuple(suite for suite in PLAN["Remaining"] if suite != ASSESSMENT)

# Preserve the serial order within each group. Distribution and Quality bookend the serial plan.
DISTRIBUTION_SPLIT = ("RegressionOnly", "DistributionAndQuality")
PLAN[DISTRIBUTION_SPLIT[0]] = SERIAL[1:-1]
PLAN[DISTRIBUTION_SPLIT[1]] = (SERIAL[0], SERIAL[-1])
UNIT_SPLIT = ("UnitRegression", "SmokeAndQuality")


# Every focused package still runs the same fresh Class and Command smoke checks.
FOCUSED_PACKAGES = ("Catalog", "Domain", "Worker", "Recovery")
PACKAGE_GROUPS = {name: name + "AndQuality" for name in
                  (*FOCUSED_PACKAGES, "Account", "Assessment", "Coordinator", "Combined")}


def unit_groups(affected, package=None):
    require(affected and tuple(s for s in SERIAL[:-1] if s in affected) == affected,
            "invalid affected suite order or membership")
    if SERIAL[0] in affected:
        require(package in (None, "Full", *PACKAGE_GROUPS), "missing package owner")
        return UNIT_SPLIT[0], PACKAGE_GROUPS.get(package, DISTRIBUTION_SPLIT[1])
    require(package in (None, "FastSmoke"), "unexpected package owner")
    return UNIT_SPLIT


def suite_plan(group, affected=()):
    if not affected:
        return PLAN[group]
    require(group in unit_groups(affected) or (SERIAL[0] in affected and group in PACKAGE_GROUPS.values()),
            "unexpected unit group")
    if group == UNIT_SPLIT[0]:
        return (*SERIAL[1:5], *(s for s in SERIAL[5:-1] if s in affected))
    return SERIAL[0], SERIAL[-1]


COUNTS = {
    "Invoke-RegressionTests.ps1": "47 entry-point/profile tests passed; 0 failed",
    "Invoke-ClassContractTests.ps1": "80 class-contract tests passed; 0 failed",
    "Invoke-GpoReaderTests.ps1": "122 GPO-reader tests passed; 0 failed",
    "Invoke-PolicyAnalysisTests.ps1": "89 policy-analysis tests passed; 0 failed",
    "Invoke-DirectoryAnalysisTests.ps1": "119 directory tests passed; 0 failed",
    "Invoke-OperationsTests.ps1": "279 operations tests passed; 0 failed",
    "Invoke-AssessmentTests.ps1": "120 assessment-integration tests passed; 0 failed",
    "Invoke-HostAnalysisTests.ps1": "25 host-analysis tests passed; 0 failed",
    "Invoke-AuxiliaryTests.ps1": "261 auxiliary tests passed; 0 failed",
}
POSITIVE = {
    "Invoke-NativeClassTests.ps1": (
        "PASS full module imports against the shipped Active Directory assembly",
        "PASS environment graph initializes without querying Active Directory",
    ),
    "Invoke-SelfContainedTests.ps1": (
        "PASS manifest registers bundled AD commands and provider without installed RSAT",
        "PASS package exports its own offline GPO reader without GPMC",
    ),
}
PACKAGE_SUFFIXES = (
    "deferred host coverage", "offline report and plan", "linked assessment collection",
    "linked assessment comparison", "linked assessment evidence boundaries",
)
HEX40 = re.compile(r"[a-f0-9]{40}")
HEX64 = re.compile(r"[a-fA-F0-9]{64}")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


class EvidenceError(ValueError):
    """A planned execution has no eligible witness."""


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def hash_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], encoding="utf-8", errors="surrogateescape").strip()


def observed_checkout():
    commit, tree = git("rev-parse", "HEAD", "HEAD^{tree}").splitlines()
    require(HEX40.fullmatch(commit) and HEX40.fullmatch(tree), "invalid checkout identity")
    require(not git("status", "--porcelain=v1", "--untracked-files=no"), "checkout has tracked changes")
    return commit, tree


def event_context():
    require(os.environ["GITHUB_EVENT_NAME"] == "pull_request", "expected a pull_request event")
    event = read_json(Path(os.environ["GITHUB_EVENT_PATH"]))
    pr = event["pull_request"]
    repo = os.environ["GITHUB_REPOSITORY"]
    head, base = pr["head"], pr["base"]
    require(head["repo"]["full_name"] == base["repo"]["full_name"] == repo, "unexpected PR repository")
    require(base["ref"] == "main.v2", "unexpected PR base")
    require(os.environ["GITHUB_REF"] == f"refs/pull/{event['number']}/merge", "wrong PR merge ref")
    commit, tree = observed_checkout()
    require(commit == os.environ["GITHUB_SHA"], "checkout differs from event revision")
    header = git("cat-file", "commit", commit).split("\n\n", 1)[0]
    require(prefixed(header.splitlines(), "parent ") == [base["sha"], head["sha"]],
            "checkout parents differ from the exact event base and head")
    return {
        "repository": repo, "pr": event["number"], "head": head["sha"], "base": base["sha"],
        "commit": commit, "tree": tree, "run": int(os.environ["GITHUB_RUN_ID"]),
        "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]), "event": "pull_request",
    }


def artifact_name(context, version, pair, group):
    return f"suite-pilot-{context['attempt']}-{version}-{pair}-{group}"


def find_tool_digest(repository_root=Path(".")):
    root = repository_root / "tools" / "modules"
    digest = hashlib.sha256()
    for package, version in (("Pester", "6.2.0"), ("PSScriptAnalyzer", "1.25.0")):
        directory = root / package / version
        require((directory / f"{package}.psd1").is_file(), f"missing pinned tool {package} {version}")
        for path in sorted(p for p in directory.rglob("*") if p.is_file()):
            # Record loaded tool inputs, without install timestamps or download metadata.
            if path.suffix.lower() in (".psd1", ".psm1", ".ps1", ".ps1xml", ".dll", ".json"):
                digest.update(f"{path.relative_to(root).as_posix()}\0{hash_file(path)}\n".encode())
    return digest.hexdigest()


def lines(path):
    return [ANSI.sub("", s).strip() for s in
            path.read_bytes().decode("utf-8-sig", errors="surrogateescape").splitlines()]


def single_fact(values, label):
    require(bool(values) and len(set(values)) == 1, f"missing or inconsistent {label} witness")
    return values[0]


def prefixed(transcript, prefix):
    return [line[len(prefix):] for line in transcript if line.startswith(prefix)]


def runtime_facts(transcript, version, engine):
    facts = {}
    for name in ("PSVersion", "PSEdition"):
        values = []
        for left, right in zip(transcript, transcript[1:]):
            if re.fullmatch(rf"Name\s*:\s*{name}", left):
                match = re.fullmatch(r"Value\s*:\s*(\S+)", right)
                require(match is not None, f"invalid {name} witness")
                values.append(match[1])
        facts[name] = single_fact(values, name)
    if version == "5.1":
        require(re.fullmatch(r"5\.1\.\d+\.\d+", facts["PSVersion"]) and facts["PSEdition"] == "Desktop",
                "expected Windows PowerShell 5.1 Desktop")
    else:
        require(facts["PSVersion"] == version and facts["PSEdition"] == "Core",
                "expected the pinned PowerShell Core runtime")
    actual = single_fact(prefixed(transcript, "Test executable: "), "test executable")
    require(PureWindowsPath(actual) == PureWindowsPath(engine), "unexpected test executable")
    require(single_fact(prefixed(transcript, "64-bit process: "), "architecture") == "True",
            "expected a 64-bit test process")
    facts["framework"] = single_fact(prefixed(transcript, "Runtime: "), "runtime")
    facts["culture"] = single_fact(prefixed(transcript, "PILOT_CULTURE="), "culture")
    facts["uiCulture"] = single_fact(prefixed(transcript, "PILOT_UI_CULTURE="), "UI culture")
    return facts


def check_positive_evidence(suite, evidence, tree, *, minimum_counts=False, smoke=False, short_package=False):
    def once(marker):
        require(evidence.count(marker) == 1, f"{suite}: missing or repeated marker {marker}")

    if suite in COUNTS:
        baseline, label = COUNTS[suite].split(" ", 1)
        if minimum_counts:
            summaries = [line.removesuffix(" " + label) for line in evidence if line.endswith(" " + label)]
            require(len(summaries) == 1 and re.fullmatch(r"[0-9]+", summaries[0]) and
                    int(summaries[0]) >= int(baseline), f"{suite}: missing, repeated, or reduced regression count")
            baseline = summaries[0]
        else:
            once(COUNTS[suite])
        require(sum(line.startswith("PASS ") for line in evidence) >= int(baseline),
                f"{suite}: too few executed scenarios")
    for marker in POSITIVE.get(suite, ()):
        once(marker)
    if suite == "Invoke-PackagedDistributionTests.ps1":
        require(prefixed(evidence, "PACKAGE_TREE=") == [tree], "missing or conflicting package checkout")
        if minimum_counts:
            count = prefixed(evidence, "PACKAGE_FILES=")
            require(len(count) == 1 and re.fullmatch(r"[1-9][0-9]*", count[0]), "missing package file count")
        else:
            once("PACKAGE_FILES=36")
        inventory = prefixed(evidence, "PACKAGE_INVENTORY_SHA256=")
        require(len(inventory) == 1 and HEX64.fullmatch(inventory[0]), "missing package inventory proof")
        once("PASS unpacked package inventory matches tracked Git bytes")
        if smoke:
            once("PACKAGE_SMOKE_LOADERS=Class,Command")
        if smoke or short_package:
            once("PASS unpacked Windows bundled assembly identity via Manifest and Binary")
            require(evidence.count("PASS unpacked checkpoint finish clock before journal publication") == 2,
                    "missing checkpoint smoke controls")
        for route in ("Class", "Command"):
            if smoke or short_package:
                for case in ("RawDirectoryPackaged", "ProfileFilePackaged"):
                    once(f"PASS unpacked account assessment {case} via {route}")
            for status in (PACKAGE_SUFFIXES[:2] if smoke or short_package else PACKAGE_SUFFIXES):
                once(f"PASS unpacked package {status} via {route}")
    if suite == "Quality":
        label = ", Failed: 0, Skipped: 0, Inconclusive: 0, NotRun: 0"
        if minimum_counts:
            summaries = prefixed(evidence, "Tests Passed: ")
            match = re.fullmatch(r"([0-9]+)" + re.escape(label), summaries[0]) if len(summaries) == 1 else None
            require(match is not None and int(match[1]) >= 8,
                    "missing, repeated, or reduced passing Pester count")
            count = int(match[1])
        else:
            once("Tests Passed: 8" + label)
            count = 8
        once("Static security diagnostics: 0")
        names = prefixed(evidence, "PILOT_PESTER_CASE ")
        require(len(names) == len(set(names)) == count and all(names), "missing or duplicate Pester case")
    if suite == "Invoke-DirectoryAnalysisTests.ps1":
        once("PASS directory collector: AclCoverage")


def results(stdout, stderr, group, tree, *, minimum_counts=False, affected=()):
    expected = suite_plan(group, affected)
    require(not any(re.match(r"^(?:FAIL|SKIP)\b", s) for s in [*stdout, *stderr]),
            "child transcript contains a failed or skipped scenario")
    suites = {}
    current = None
    for line in stdout:
        if line.startswith("PILOT_SUITE_BEGIN "):
            suite = line.removeprefix("PILOT_SUITE_BEGIN ")
            require(current is None and suite in expected and suite not in suites,
                    f"unexpected, duplicate, or unfinished suite {suite}")
            current = suite
            suites[current] = []
        elif line.startswith("PILOT_SUITE_END "):
            require(current is not None and line == f"PILOT_SUITE_END {current} 0",
                    f"suite did not finish successfully: {line}")
            check_positive_evidence(current, suites[current], tree, minimum_counts=minimum_counts,
                                    smoke=group == UNIT_SPLIT[1], short_package=group in (
                                        PACKAGE_GROUPS[p] for p in (*FOCUSED_PACKAGES, "Coordinator")))
            current = None
        elif current and (line.startswith(("PASS ", "PACKAGE_", "Tests Passed:",
                                            "Static security diagnostics:", "PILOT_PESTER_CASE "))
                          or re.fullmatch(r"\d+ \S+ tests passed; 0 failed", line)):
            suites[current].append(line)
    require(current is None and tuple(suites) == expected, "missing suite or wrong planned order")
    return suites


def collect(args):
    require(os.name == "nt", "pilot collection requires a Windows runner")
    require(bool(os.environ.get("ImageOS")) and bool(os.environ.get("ImageVersion")),
            "runner image identity unavailable")
    context = event_context()
    args.output.mkdir(parents=True, exist_ok=True)
    require({p.name for p in args.output.iterdir()} <= {"python.txt"}, "evidence output is already occupied")
    temp = args.output.parent / "suite-pilot-temp"
    temp.mkdir(exist_ok=False)
    engine = str(args.engine.resolve(strict=True))
    inputs = find_tool_digest()
    stdout, stderr = args.output / "stdout.log", args.output / "stderr.log"
    command = [
        engine, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", "tests/Invoke-TestSuite.ps1",
        "-ExpectedVersion", args.version, "-Mode", "All", "-SuiteGroup", args.group, "-ReportSuiteEvidence",
    ]
    started = time.perf_counter()
    with stdout.open("xb") as out, stderr.open("xb") as err:
        child = subprocess.run(
            command, stdout=out, stderr=err, check=False,
            env={**os.environ, "TEMP": str(temp), "TMP": str(temp), "TMPDIR": str(temp)},
        )
    elapsed = time.perf_counter() - started
    require(child.returncode == 0, f"PowerShell suite process failed with exit {child.returncode}")
    require(observed_checkout() == (context["commit"], context["tree"]), "checkout drifted during tests")
    require(find_tool_digest() == inputs, "pinned tool inputs changed during tests")
    out_lines = lines(stdout)
    suite_results = results(out_lines, lines(stderr), args.group, context["tree"])
    facts = runtime_facts(out_lines, args.version, engine)
    write_json(args.output / "receipt.json", {
        "context": context, "version": args.version, "pair": args.pair, "group": args.group,
        "exitCode": child.returncode, "seconds": elapsed, "engine": engine,
        "runtime": facts, "toolsSha256": inputs, "suiteIds": list(suite_results),
        "environment": {
            "imageOS": os.environ["ImageOS"], "imageVersion": os.environ["ImageVersion"],
            "windows": platform.version(), "machine": platform.machine(),
            "processor": platform.processor(), "logicalCPUs": os.cpu_count(),
            "python": platform.python_version(),
        },
        "engineSha256": hash_file(Path(engine)),
        "stdoutSha256": hash_file(stdout), "stderrSha256": hash_file(stderr),
    })
    print(f"PASS {args.version} pair {args.pair} {args.group} ({len(suite_results)} suites)")


def read_receipts(directory, context):
    expected = {(v, p, g) for v in RUNTIMES for p in PAIRS for g in GROUPS}
    receipts = {}
    for path in sorted(directory.rglob("receipt.json")):
        data = read_json(path)
        version, pair, group = identity = (data["version"], data["pair"], data["group"])
        require(identity in expected and identity not in receipts, "unexpected or duplicate sample identity")
        require(data["context"] == context, "sample revision, PR event, or run attempt differs")
        require(path.parent.name == artifact_name(context, *identity), "sample artifact does not match its identity")
        require(data["exitCode"] == 0, "sample records a failed suite process")
        require(math.isfinite(data["seconds"]) and data["seconds"] > 0, "invalid recorded elapsed time")
        stdout, stderr = path.parent / "stdout.log", path.parent / "stderr.log"
        require(hash_file(stdout) == data["stdoutSha256"] and hash_file(stderr) == data["stderrSha256"],
                "sample transcript differs from the receipt")
        out_lines = lines(stdout)
        require(runtime_facts(out_lines, version, data["engine"]) == data["runtime"],
                "sample runtime differs from the transcript")
        data["scenarios"] = results(out_lines, lines(stderr), group, context["tree"])
        require(list(data["scenarios"]) == data["suiteIds"], "sample suite list differs from transcript")
        receipts[identity] = data
    require(set(receipts) == expected, f"missing pilot samples: {sorted(expected - set(receipts))}")
    return receipts


def timestamp(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def load_job_timings(path, context, receipts, required_steps=()):
    raw = read_json(path)
    pages = [raw] if isinstance(raw, dict) else raw
    jobs = [job for page in pages for job in page["jobs"]]
    records = {}
    for job in jobs:
        match = re.fullmatch(r"Pilot \((5\.1|7\.6\.10|7\.7\.0), ([12]), (\w+)\)", job["name"])
        if not match:
            continue
        version, pair, group = match.groups()
        key = version, int(pair), group
        require(key in receipts and key not in records, "unexpected or duplicate hosted job")
        require(job["run_id"] == context["run"] and job["run_attempt"] == context["attempt"] and
                job["head_sha"] == context["head"] and job["status"] == "completed" and
                job["conclusion"] == "success", "hosted job is ineligible")
        steps = job["steps"]
        guarded = [s for s in steps if s["name"] == "Verify the checked-out revision and RSAT-free runner"]
        collected = [s for s in steps if s["name"] == "Collect suite evidence"]
        require(len(guarded) == len(collected) == 1 and
                all(s["status"] == "completed" and s["conclusion"] == "success" for s in guarded + collected),
                "hosted job lacks successful checkout, RSAT, or suite evidence steps")
        for name in required_steps:
            witnesses = [step for step in steps if step["name"] == name]
            require(len(witnesses) == 1 and witnesses[0]["status"] == "completed" and
                    witnesses[0]["conclusion"] == "success", f"hosted job lacks successful {name} step")
        sample = collected[0]
        row = {
            "job": job["id"], "runner": job["runner_id"],
            "queued": timestamp(job["created_at"]), "start": timestamp(job["started_at"]),
            "end": timestamp(job["completed_at"]), "testStart": timestamp(sample["started_at"]),
            "testEnd": timestamp(sample["completed_at"]),
        }
        require(row["queued"] <= row["start"] <= row["testStart"] <= row["testEnd"] <= row["end"],
                "hosted job timestamps contradict the recorded order")
        records[key] = row
    require(records.keys() == receipts.keys(), "missing hosted timing or qualification evidence")
    return records


def compare_pair(version, pair, receipts, timings):
    all_key, left_key, right_key = [(version, pair, group) for group in GROUPS]
    serial, left, right = [receipts[k] for k in (all_key, left_key, right_key)]
    a, b = left["scenarios"], right["scenarios"]
    require(not (a.keys() & b.keys()) and (a | b) == serial["scenarios"], "suite or scenario parity differs")
    for field in ("runtime", "engineSha256", "toolsSha256"):
        require(serial[field] == left[field] == right[field], f"matched samples differ in {field}")
    result = {
        "version": version, "pair": pair, "serialTestSeconds": serial["seconds"],
        "groupTestSeconds": {left["group"]: left["seconds"], right["group"]: right["seconds"]},
        "sumGroupTestSeconds": left["seconds"] + right["seconds"],
        "environmentMatched": serial["environment"] == left["environment"] == right["environment"],
        "environments": [sample["environment"] for sample in (serial, left, right)],
    }
    if timings:
        s, x, y = [timings[k] for k in (all_key, left_key, right_key)]
        require(len({s["runner"], x["runner"], y["runner"]}) == 3, "samples share a hosted runner ID")
        overlap = max(0, min(x["testEnd"], y["testEnd"]) - max(x["testStart"], y["testStart"]))
        origin = min(s["queued"], x["queued"], y["queued"])
        result.update(
            jobIds=[s["job"], x["job"], y["job"]],
            queueSeconds=[run["start"] - run["queued"] for run in (s, x, y)],
            overlapSeconds=overlap,
            serialTestWindowSeconds=s["testEnd"] - s["testStart"],
            splitTestWindowSeconds=max(x["testEnd"], y["testEnd"]) - min(x["testStart"], y["testStart"]),
            serialRunnerSeconds=s["end"] - s["start"],
            splitRunnerSeconds=x["end"] - x["start"] + y["end"] - y["start"],
            serialCompletionSeconds=s["end"] - origin,
            splitCompletionSeconds=max(x["end"], y["end"]) - origin,
        )
    result["timingComparable"] = bool(timings and result["environmentMatched"] and result["overlapSeconds"] > 0)
    return result


def compare(args):
    context = event_context()
    receipts = read_receipts(args.input, context)
    timings = load_job_timings(args.job_timing, context, receipts) if args.job_timing else None
    pairs = [compare_pair(v, p, receipts, timings) for v in RUNTIMES for p in PAIRS]
    timing = {}
    for version in RUNTIMES:
        comparable = [p for p in pairs if p["version"] == version and p["timingComparable"]]
        def median_delta(baseline, split):
            if len(comparable) != len(PAIRS):
                return None
            return statistics.median(p[baseline] - p[split] for p in comparable)

        timing[version] = {
            "comparablePairs": len(comparable),
            "medianTestWindowSavingSeconds": median_delta("serialTestWindowSeconds", "splitTestWindowSeconds"),
            "medianJobCompletionSavingSeconds": median_delta("serialCompletionSeconds", "splitCompletionSeconds"),
            "medianRunnerUsageSavingSeconds": median_delta("serialRunnerSeconds", "splitRunnerSeconds"),
        }
    report = {"context": context, "eligibleSamples": len(receipts), "coverage": "matched",
              "pairs": pairs, "timing": timing}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    write_json(args.output, report)
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    collector = commands.add_parser("collect")
    collector.add_argument("--engine", type=Path, required=True)
    collector.add_argument("--version", required=True, choices=RUNTIMES)
    collector.add_argument("--pair", type=int, required=True, choices=PAIRS)
    collector.add_argument("--group", required=True, choices=GROUPS)
    collector.add_argument("--output", type=Path, required=True)
    collector.set_defaults(action=collect)
    comparer = commands.add_parser("compare")
    comparer.add_argument("--input", type=Path, required=True)
    comparer.add_argument("--output", type=Path, required=True)
    comparer.add_argument("--job-timing", type=Path)
    comparer.set_defaults(action=compare)
    args = parser.parse_args()
    try:
        args.action(args)
    except (EvidenceError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Pilot evidence error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
