"""Read suite timings from an independently verified standard Windows CI artifact.

Use the original captured streams and receipt from the exact successful job.
Verify the GitHub job, check result, and archive digest before using this reader.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from windows_regression_ci import (
    ASSESSMENT_BALANCED_SCHEDULE, DISTRIBUTION_SCHEDULE, GROUPS, verify_completion,
)
from windows_suite_pilot import ASSESSMENT_SPLIT, DISTRIBUTION_SPLIT, RUNTIMES


BEGIN = "PILOT_SUITE_BEGIN "
END = "PILOT_SUITE_END "
TIMING = "WINDOWS_SUITE_ELAPSED_MS"


def read_durations(stdout, expected):
    durations = {}
    active = None
    awaiting = None
    for line in stdout.split("\n"):
        line = line.removesuffix("\r")
        if awaiting is not None:
            timing = re.fullmatch(rf"{TIMING} (\S+) ([0-9]+)", line)
            if not timing or timing[1] != awaiting:
                raise ValueError(f"missing or invalid duration for {awaiting}")
            durations[awaiting] = int(timing[2])
            awaiting = None
        elif line.startswith(BEGIN):
            suite = line.removeprefix(BEGIN)
            if active is not None or len(durations) >= len(expected) or expected[len(durations)] != suite:
                raise ValueError(f"unexpected suite start: {suite}")
            active = suite
        elif line.startswith(END):
            if active is None or line != f"{END}{active} 0":
                raise ValueError("missing or unsuccessful suite completion")
            awaiting, active = active, None
        elif line.startswith(TIMING):
            raise ValueError("orphan or duplicate duration")
    if active is not None or awaiting is not None or list(durations) != expected:
        raise ValueError("suite timing is incomplete")
    return durations


def read_receipt(path, expected_context, version):
    record = json.loads(path.read_text(encoding="utf-8-sig"))
    context = record["context"]
    if any(type(context[key]) is not type(value) or context[key] != value
           for key, value in expected_context.items()):
        raise ValueError("receipt context differs from the verified GitHub job")
    if record["version"] != version:
        raise ValueError("receipt belongs to a different runtime lane")
    result = record["result"]
    if (result["commit"], result["tree"]) != (context["commit"], context["tree"]):
        raise ValueError("receipt checkout and result disagree")
    # Decode each receipt against the plan used when the job ran.
    if "suiteSchedule" not in record:
        groups = GROUPS
    elif record["suiteSchedule"] == ASSESSMENT_BALANCED_SCHEDULE and version == "5.1":
        groups = ASSESSMENT_SPLIT
    elif record["suiteSchedule"] == DISTRIBUTION_SCHEDULE:
        groups = DISTRIBUTION_SPLIT
    else:
        raise ValueError("receipt schedule is ineligible for the verified runtime lane")
    if verify_completion(result, groups) != record["suiteIds"]:
        raise ValueError("receipt suite order differs from the verified standard suite plan")
    runtime = result["samples"][0]["runtime"]
    actual = runtime["PSVersion"]
    if version == "5.1":
        runtime_matches = runtime["PSEdition"] == "Desktop" and re.fullmatch(r"5\.1\.[0-9]+\.[0-9]+", actual)
    else:
        runtime_matches = runtime["PSEdition"] == "Core" and actual == version
    if not runtime_matches:
        raise ValueError("suite engine differs from the verified runtime lane")
    result_ms = {}
    for row in result["samples"]:
        group = row["group"]
        stdout = (path.parent / group / "stdout.log").read_bytes()
        if hashlib.sha256(stdout).hexdigest() != row["stdoutSha256"]:
            raise ValueError(f"stdout bytes do not match the receipt for {group}")
        durations = read_durations(stdout.decode("utf-8-sig", errors="surrogateescape"), row["suiteIds"])
        group_elapsed_ns = row["rootExited"] - row["started"]
        if group_elapsed_ns <= 0 or sum(durations.values()) * 1_000_000 > group_elapsed_ns:
            raise ValueError(f"timing exceeds the recorded elapsed interval for {group}")
        result_ms[group] = durations
    return {"context": context, "version": record["version"], "suiteElapsedMilliseconds": result_ms}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--attempt", type=int, required=True)
    parser.add_argument("--event", choices=("pull_request", "push"), required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--version", choices=RUNTIMES, required=True)
    parser.add_argument("--checkout", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--pr", type=int, help="expected PR number for pull_request")
    parser.add_argument("--head", help="expected PR source commit")
    parser.add_argument("--base", help="expected PR target commit")
    args = parser.parse_args()
    expected = {
        "repository": args.repository, "run": args.run, "attempt": args.attempt,
        "event": args.event, "commit": args.checkout, "tree": args.tree,
    }
    if args.event == "pull_request":
        if not args.pr or args.pr < 1 or not args.head or not args.base:
            parser.error("a pull request requires --pr, --head and --base")
        expected.update(pr=args.pr, head=args.head, base=args.base, ref=f"refs/pull/{args.pr}/merge")
    else:
        if args.pr is not None or args.head or args.base:
            parser.error("PR selectors require a pull request event")
        expected["ref"] = "refs/heads/main.v2"
    try:
        result = read_receipt(args.receipt, expected, args.version)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Timing evidence unavailable: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
