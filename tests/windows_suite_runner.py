"""Run PowerShell suite groups with private source, streams and process ownership."""

import os
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

import windows_suite_pilot as pilot
from windows_pilot_job import PreparedJob

PHASE_TIMEOUT = 55 * 60
PROCESS_GRACE = 5
GIT_TIMEOUT = 60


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
            # The first zero count must also be observed before the settlement deadline.
            pilot.require(finished - root_exit < PROCESS_GRACE * 1_000_000_000,
                          f"{group} did not settle after its root exited")
            if accounting["activeProcesses"] != 0:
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
            print(f"Could not clean the failed run's private directory: {cleanup}", file=sys.stderr)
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


def run_groups(output, groups, version, revision, tree, engine, tools_sha, origin, clock,
               *, minimum_counts=False, affected=()):
    pilot.require(1 <= len(groups) <= 2 and len(set(groups)) == len(groups), "invalid suite group plan")
    phase_start = clock()
    jobs, roots, transcripts, startup, limits = {}, {}, {}, {}, {}
    overlap_witness = None
    with private_work_directory() as folder:
        with ExitStack() as stack:
            try:
                for number, group in enumerate(groups):
                    root = folder / str(number)
                    temp = folder / f"temp{number}"
                    temp.mkdir()
                    prepare_directory(origin, root, revision, tree, tools_sha)
                    roots[group] = root
                    evidence = output / group
                    evidence.mkdir(parents=True, exist_ok=False)
                    out, err = evidence / "stdout.log", evidence / "stderr.log"
                    transcripts[group] = out, err
                    env = suite_environment(root, temp)
                    command = [engine, "-NoLogo", "-NoProfile", "-NonInteractive", "-File",
                               str(root / "tests" / "Invoke-TestSuite.ps1"), "-ExpectedVersion", version,
                               "-Mode", "All", "-SuiteGroup", group, "-ReportSuiteEvidence"]
                    if group == pilot.UNIT_SPLIT[0]:
                        command.extend(["-SelectedSuites", ",".join(pilot.suite_plan(group, affected))])
                    jobs[group] = stack.enter_context(PreparedJob(command, root, env, out, err))
                    limits[group] = jobs[group].limit_configuration()
                deadline = clock() + PHASE_TIMEOUT * 1_000_000_000
                for group, job in jobs.items():
                    startup[group] = clock()
                    job.resume()
                if len(groups) == 2:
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
        for group in groups:
            root = roots[group]
            assert_checkout(root, revision, tree)
            pilot.require(pilot.find_tool_digest(root) == tools_sha, "private pinned tools changed during tests")
            out, err = transcripts[group]
            stdout = pilot.lines(out)
            suites = pilot.results(stdout, pilot.lines(err), group, tree,
                                   minimum_counts=minimum_counts, affected=affected)
            facts = pilot.runtime_facts(stdout, version, engine)
            samples.append({
                "group": group, "started": startup[group], **records[group], "limits": limits[group],
                "runtime": facts, "suiteIds": list(suites), "stdoutSha256": pilot.hash_file(out),
                "stderrSha256": pilot.hash_file(err),
            })
    phase_end = clock()
    return {"commit": revision, "tree": tree,
            "started": phase_start, "finished": phase_end, "overlapWitness": overlap_witness,
            "samples": samples}
