"""Same-runner experiment for the existing, synthetic Windows PowerShell suites."""

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

import windows_suite_pilot as pilot
import windows_suite_runner as runner

REFERENCE = "bdc42cf7edf9addda6d3a782e1bc047a7d56d62b"
REFERENCE_TREE = "ebf05c2b082a96d475a676415a9dba077b097c64"
PHASES = ("reference", "serial", "split")
GROUPS = {
    "reference": ("All",),
    "serial": ("All",),
    "split": ("OpsGpoAuxiliary", "Remaining"),
}
ROLE = "SameRunner"
PACKAGE_DIGEST = "A8691097AFA4D1D550E2B45D263D5965A1BC6CD5DD0B73A85C6FABAB11101605"


def order(pair):
    return PHASES if pair == 1 else PHASES[::-1]


def verify_reference(root, context):
    pilot.require(runner.git_at(root, "rev-parse", f"{REFERENCE}^{{tree}}") == REFERENCE_TREE,
                  "reference source tree differs")
    subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor", REFERENCE, context["head"]],
                   check=True, timeout=runner.GIT_TIMEOUT)


def run_phase(args, phase, context, engine, tools_sha, origin, clock):
    revision, tree = ((REFERENCE, REFERENCE_TREE) if phase == "reference" else
                      (context["commit"], context["tree"]))
    result = runner.run_groups(args.output / phase, GROUPS[phase], args.version, revision, tree,
                               engine, tools_sha, origin, clock)
    return {"phase": phase, **result}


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
