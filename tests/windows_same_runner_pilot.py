"""Same-runner experiment for the existing, synthetic Windows PowerShell suites."""

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

import windows_suite_pilot as pilot
from windows_pilot_job import PreparedJob

REFERENCE = "bdc42cf7edf9addda6d3a782e1bc047a7d56d62b"
REFERENCE_TREE = "ebf05c2b082a96d475a676415a9dba077b097c64"
PHASES = ("reference", "serial", "split")
GROUPS = {
    "reference": ("All",),
    "serial": ("All",),
    "split": ("OpsGpoAuxiliary", "Remaining"),
}
ROLE = "SameRunner"
PHASE_TIMEOUT = 55 * 60
PROCESS_GRACE = 5
GIT_TIMEOUT = 60
PACKAGE_DIGEST = "A8691097AFA4D1D550E2B45D263D5965A1BC6CD5DD0B73A85C6FABAB11101605"


def order(pair):
    return PHASES if pair == 1 else PHASES[::-1]


def git_at(root, *args):
    return subprocess.check_output(
        ["git", "-C", str(root), *args], encoding="utf-8", errors="surrogateescape",
        timeout=GIT_TIMEOUT,
    ).strip()


def assert_checkout(root, revision, tree):
    actual = git_at(root, "rev-parse", "HEAD", "HEAD^{tree}").splitlines()
    pilot.require(actual == [revision, tree], "private checkout differs from pinned source")
    pilot.require(not git_at(root, "status", "--porcelain=v1", "--untracked-files=no"),
                  "private checkout has tracked changes")


def verify_reference(root, context):
    pilot.require(git_at(root, "rev-parse", f"{REFERENCE}^{{tree}}") == REFERENCE_TREE,
                  "reference source tree differs")
    subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor", REFERENCE, context["head"]],
                   check=True, timeout=GIT_TIMEOUT)


def prepare_directory(origin, path, revision, tree, tools_sha):
    subprocess.run(["git", "clone", "--quiet", "--no-hardlinks", "--no-checkout", str(origin), str(path)],
                   check=True, timeout=GIT_TIMEOUT)
    subprocess.run(["git", "-C", str(path), "checkout", "--quiet", "--detach", revision],
                   check=True, timeout=GIT_TIMEOUT)
    shutil.copytree(origin / "tools" / "modules", path / "tools" / "modules")
    assert_checkout(path, revision, tree)
    pilot.require(pilot.find_tool_digest(path) == tools_sha, "private pinned tools differ")


def wait_for_jobs(jobs, clock, deadline):
    records = dict()
    pending = dict(jobs)
    root_exits = {}
    while pending:
        for group, job in list(pending.items()):
            pilot.require(clock() < deadline, "suite execution exceeded its deadline")
            result = job.poll()
            if result is None:
                continue
            pilot.require(result == 0, f"{group} PowerShell suite process exited with {result}")
            observed = clock()
            pilot.require(observed < deadline, "suite execution exceeded its deadline")
            root_exit = root_exits.setdefault(group, observed)
            accounting = job.accounting()
            finished = clock()
            pilot.require(finished < deadline, "suite execution exceeded its deadline")
            pilot.require(accounting["terminatedForLimits"] == 0, f"{group} hit its process limit")
            if accounting["activeProcesses"] != 0:
                pilot.require(finished - root_exit < PROCESS_GRACE * 1_000_000_000,
                              f"{group} did not settle after its root exited")
                continue
            records[group] = {"rootExited": root_exit, "finished": finished, "exitCode": result,
                              "jobAccounting": accounting}
            del pending[group]
        if pending:
            remaining = (deadline - clock()) / 1_000_000_000
            if remaining > 0:
                time.sleep(min(0.2, remaining))
    return records


def stop_failed_jobs(jobs):
    for group, job in jobs.items():
        try:
            if not job.stop(PROCESS_GRACE):
                print(f"{group}: bounded termination could not verify settlement", file=sys.stderr)
        except (OSError, RuntimeError) as error:
            print(f"{group}: termination failed: {error}", file=sys.stderr)


@contextmanager
def private_work_directory():
    temporary = tempfile.TemporaryDirectory(prefix="same-runner-", dir=os.environ["RUNNER_TEMP"])
    try:
        yield Path(temporary.name)
    except BaseException:
        try:
            temporary.cleanup()
        except OSError as cleanup:
            print(f"Could not clean the failed experiment's private directory: {cleanup}", file=sys.stderr)
        raise
    else:
        temporary.cleanup()


def suite_environment(root, temp):
    # Each group keeps its own writable paths and module-discovery cache.
    private = {
        "GITHUB_WORKSPACE": str(root),
        "RUNNER_TEMP": str(temp),
        "TEMP": str(temp),
        "TMP": str(temp),
        "TMPDIR": str(temp),
        "PSModuleAnalysisCachePath": str(temp / "ModuleAnalysisCache"),
    }
    command_files = {"GITHUB_ENV", "GITHUB_OUTPUT", "GITHUB_PATH", "GITHUB_STATE", "GITHUB_STEP_SUMMARY"}
    credentials = {"ACTIONS_RUNTIME_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"}
    replaced = {name.upper() for name in private} | command_files | credentials
    environment = {name: value for name, value in os.environ.items() if name.upper() not in replaced}
    return {**environment, **private}


def run_phase(args, phase, context, engine, tools_sha, origin, clock):
    revision, tree = ((REFERENCE, REFERENCE_TREE) if phase == "reference" else
                      (context["commit"], context["tree"]))
    phase_start = clock()
    jobs, roots, transcripts, startup, limits = {}, {}, {}, {}, {}
    overlap_witness = None
    with private_work_directory() as folder:
        with ExitStack() as stack:
            try:
                for number, group in enumerate(GROUPS[phase]):
                    root = folder / str(number)
                    temp = folder / f"temp{number}"
                    temp.mkdir()
                    prepare_directory(origin, root, revision, tree, tools_sha)
                    roots[group] = root
                    evidence = args.output / phase / group
                    evidence.mkdir(parents=True, exist_ok=False)
                    out, err = evidence / "stdout.log", evidence / "stderr.log"
                    transcripts[group] = out, err
                    env = suite_environment(root, temp)
                    command = [engine, "-NoLogo", "-NoProfile", "-NonInteractive", "-File",
                               str(root / "tests" / "Invoke-TestSuite.ps1"), "-ExpectedVersion", args.version,
                               "-Mode", "All", "-SuiteGroup", group, "-ReportSuiteEvidence"]
                    jobs[group] = stack.enter_context(PreparedJob(command, root, env, out, err))
                    limits[group] = jobs[group].limit_configuration()
                deadline = clock() + PHASE_TIMEOUT * 1_000_000_000
                for group, job in jobs.items():
                    startup[group] = clock()
                    job.resume()
                if phase == "split":
                    first, second = jobs.values()
                    pilot.require(first.poll() is None, "first split group ended before measured overlap")
                    overlap_witness = clock()
                    pilot.require(second.poll() is None and first.poll() is None,
                                  "both split groups must be alive after startup")
                records = wait_for_jobs(jobs, clock, deadline)
            except BaseException:
                stop_failed_jobs(jobs)
                raise
        samples = []
        for group in GROUPS[phase]:
            root = roots[group]
            assert_checkout(root, revision, tree)
            pilot.require(pilot.find_tool_digest(root) == tools_sha, "private pinned tools changed during tests")
            out, err = transcripts[group]
            stdout = pilot.lines(out)
            suites = pilot.results(stdout, pilot.lines(err), group, tree)
            facts = pilot.runtime_facts(stdout, args.version, engine)
            samples.append({
                "group": group, "started": startup[group], **records[group], "limits": limits[group],
                "runtime": facts, "suiteIds": list(suites), "stdoutSha256": pilot.hash_file(out),
                "stderrSha256": pilot.hash_file(err),
            })
    phase_end = clock()
    return {"phase": phase, "commit": revision, "tree": tree,
            "started": phase_start, "finished": phase_end, "overlapWitness": overlap_witness,
            "samples": samples}


def collect(args):
    pilot.require(os.name == "nt", "same-runner collection requires hosted Windows")
    context = pilot.event_context()
    origin = Path.cwd()
    verify_reference(origin, context)
    args.output.mkdir(parents=True, exist_ok=True)
    pilot.require({p.name for p in args.output.iterdir()} <= {"python.txt"},
                  "same-runner evidence output is occupied")
    engine = str(args.engine.resolve(strict=True))
    engine_sha = pilot.hash_file(Path(engine))
    tools_sha = pilot.find_tool_digest(origin)
    clock_origin = time.monotonic_ns()

    def clock():
        return time.monotonic_ns() - clock_origin

    phases = []
    for phase in order(args.pair):
        print(f"Starting exact same-runner phase {phase}", flush=True)
        phases.append(run_phase(args, phase, context, engine, tools_sha, origin, clock))
        print(f"PASS same-runner phase {phase}", flush=True)
    pilot.require(pilot.observed_checkout() == (context["commit"], context["tree"]),
                  "main checkout drifted during the experiment")
    pilot.require(pilot.find_tool_digest(origin) == tools_sha, "source pinned tools drifted")
    pilot.require(pilot.hash_file(Path(engine)) == engine_sha, "pinned executable changed")
    pilot.write_json(args.output / "receipt.json", {
        "context": context, "version": args.version, "pair": args.pair, "role": ROLE,
        "engine": engine, "engineSha256": engine_sha, "toolsSha256": tools_sha,
        "runner": {
            "imageOS": os.environ["ImageOS"], "imageVersion": os.environ["ImageVersion"],
            "windows": platform.version(), "machine": platform.machine(),
            "processor": platform.processor(), "logicalCPUs": os.cpu_count(),
            "python": platform.python_version(),
        },
        "phases": phases,
    })


def stage_scenarios(directory, phase, version, engine, digest_context):
    name = phase["phase"]
    revision, tree = ((REFERENCE, REFERENCE_TREE) if name == "reference" else
                      (digest_context["commit"], digest_context["tree"]))
    pilot.require((phase["commit"], phase["tree"]) == (revision, tree), "phase checkout differs")
    pilot.require(tuple(sample["group"] for sample in phase["samples"]) == GROUPS[name],
                  "phase omitted, duplicated, or reordered a group")
    results = {}
    facts = []
    for sample in phase["samples"]:
        group = sample["group"]
        out, err = directory / name / group / "stdout.log", directory / name / group / "stderr.log"
        pilot.require(pilot.hash_file(out) == sample["stdoutSha256"] and
                      pilot.hash_file(err) == sample["stderrSha256"], "same-runner transcript digest differs")
        stdout = pilot.lines(out)
        result = pilot.results(stdout, pilot.lines(err), group, tree)
        pilot.require(not results.keys() & result.keys() and sample["suiteIds"] == list(result),
                      "overlapping or different suite evidence")
        facts.append(pilot.runtime_facts(stdout, version, engine))
        pilot.require(facts[-1] == sample["runtime"], "runtime evidence changed")
        pilot.require(sample["limits"] == {"limitFlags": 0x2008, "activeProcessLimit": 48},
                      "missing exact hosted containment limits")
        accounting = sample["jobAccounting"]
        pilot.require(sample["exitCode"] == 0 and accounting["activeProcesses"] == 0 and
                      accounting["totalProcesses"] > 0 and accounting["terminatedForLimits"] == 0,
                      "missing process-tree settlement evidence")
        pilot.require(phase["started"] <= sample["started"] < sample["finished"] <= phase["finished"],
                      "group timing falls outside the measured phase")
        pilot.require(sample["started"] <= sample["rootExited"] <= sample["finished"],
                      "group settled before its recorded root exit")
        results.update(result)
    return results, facts


def compare_receipt(path, context, version, pair):
    receipt = pilot.read_json(path)
    pilot.require((receipt["version"], receipt["pair"], receipt["role"]) == (version, pair, ROLE)
                  and receipt["context"] == context, "wrong same-runner sample identity or revision")
    pilot.require(pilot.HEX64.fullmatch(receipt["engineSha256"]) and
                  pilot.HEX64.fullmatch(receipt["toolsSha256"]), "missing pinned input digests")
    phases = receipt["phases"]
    pilot.require(tuple(p["phase"] for p in phases) == order(pair), "phases did not follow planned order")
    prior = 0
    scenario_sets, runtimes, seconds, execution_seconds = [], [], {}, {}
    split_overlap = None
    for phase in phases:
        pilot.require(prior <= phase["started"] < phase["finished"], "overlapping or invalid phases")
        prior = phase["finished"]
        scenario, facts = stage_scenarios(path.parent, phase, version, receipt["engine"], context)
        # The package logs verify their own tree. All three trees must package identical product bytes.
        package = scenario["Invoke-PackagedDistributionTests.ps1"]
        pilot.require(pilot.prefixed(package, "PACKAGE_INVENTORY_SHA256=") == [PACKAGE_DIGEST],
                      "packaged product bytes differ from the verified reference")
        scenario["Invoke-PackagedDistributionTests.ps1"] = [
            line for line in package if not line.startswith("PACKAGE_TREE=")
        ]
        scenario_sets.append(scenario)
        runtimes.extend(facts)
        seconds[phase["phase"]] = (phase["finished"] - phase["started"]) / 1_000_000_000
        execution_seconds[phase["phase"]] = (
            max(s["finished"] for s in phase["samples"]) - min(s["started"] for s in phase["samples"])
        ) / 1_000_000_000
        if phase["phase"] == "split":
            first, second = phase["samples"]
            latest_start = max(first["started"], second["started"])
            earliest_exit = min(first["rootExited"], second["rootExited"])
            witness = phase["overlapWitness"]
            pilot.require(witness is not None and latest_start <= witness < earliest_exit,
                          "no actual same-runner group overlap")
            split_overlap = (
                earliest_exit - latest_start
            ) / 1_000_000_000
        else:
            pilot.require(phase["overlapWitness"] is None, "unexpected overlap in a serial phase")
    pilot.require(all(x == scenario_sets[0] for x in scenario_sets), "phase suite or scenario parity differs")
    pilot.require(all(x == runtimes[0] for x in runtimes), "phase runtime identity differs")
    pilot.require(split_overlap is not None and split_overlap > 0, "no actual same-runner group overlap")
    return {"version": version, "pair": pair, "seconds": seconds, "executionSeconds": execution_seconds,
            "overlapSeconds": split_overlap, "elapsedSeconds": prior / 1_000_000_000,
            "runtime": runtimes[0], "runner": receipt["runner"], "toolsSha256": receipt["toolsSha256"],
            "engineSha256": receipt["engineSha256"]}


def compare(args):
    context = pilot.event_context()
    verify_reference(Path.cwd(), context)
    expected = {(v, p, ROLE) for v in pilot.RUNTIMES for p in pilot.PAIRS}
    samples = {}
    for path in sorted(args.input.rglob("receipt.json")):
        metadata = pilot.read_json(path)
        key = metadata["version"], metadata["pair"], metadata["role"]
        pilot.require(key in expected and key not in samples, "unexpected or duplicate same-runner sample")
        pilot.require(path.parent.name == pilot.artifact_name(context, *key), "receipt directory differs")
        samples[key] = compare_receipt(path, context, key[0], key[1])
    pilot.require(samples.keys() == expected, "missing same-runner samples")
    timings = pilot.load_job_timings(args.job_timing, context, samples,
                                     required_steps=("Verify Windows process containment",))
    for key, sample in samples.items():
        t = timings[key]
        # GitHub step timestamps have only whole-second resolution.
        pilot.require(sample["elapsedSeconds"] <= t["testEnd"] - t["testStart"] + 2,
                      "measured phases do not fit the hosted collection window")
        sample.update(job=t["job"], runnerId=t["runner"], queueSeconds=t["start"] - t["queued"],
                      hostedSeconds=t["end"] - t["start"], collectSeconds=t["testEnd"] - t["testStart"])
    summary = {}
    for version in pilot.RUNTIMES:
        pairs = [samples[version, pair, ROLE]["seconds"] for pair in pilot.PAIRS]
        summary[version] = {
            "repeats": len(pairs),
            "medianFixtureSavingSeconds": statistics.median(s["reference"] - s["serial"] for s in pairs),
            "medianConcurrencySavingSeconds": statistics.median(s["serial"] - s["split"] for s in pairs),
            "medianCombinedSavingSeconds": statistics.median(s["reference"] - s["split"] for s in pairs),
        }
    report = {"context": context, "reference": REFERENCE, "referenceTree": REFERENCE_TREE,
              "coverage": "matched", "eligiblePairs": len(samples), "pairs": list(samples.values()),
              "summary": summary}
    args.output.parent.mkdir(exist_ok=True, parents=True)
    pilot.write_json(args.output, report)
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(required=True)
    collector = actions.add_parser("collect")
    collector.add_argument("--engine", type=Path, required=True)
    collector.add_argument("--version", choices=pilot.RUNTIMES, required=True)
    collector.add_argument("--pair", choices=pilot.PAIRS, type=int, required=True)
    collector.add_argument("--output", type=Path, required=True)
    collector.set_defaults(action=collect)
    comparer = actions.add_parser("compare")
    comparer.add_argument("--input", type=Path, required=True)
    comparer.add_argument("--output", type=Path, required=True)
    comparer.add_argument("--job-timing", type=Path, required=True)
    comparer.set_defaults(action=compare)
    args = parser.parse_args()
    try:
        args.action(args)
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Same-runner pilot error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
