"""Allow a narrower gate only on an intentionally intermediate draft commit.

After verifying the preceding unit on this PR and base, the publisher can end
the next commit message with ADAnalyzer-Unit: <PR number> <parent SHA> <base SHA>
using full lowercase IDs. Omit it on the last substantive commit. A short run
never qualifies for review. If work ends early, rerun *all* jobs and verify the
three exact Full receipts before promotion. A partial rerun cannot qualify.
"""

import os
import re
import subprocess

import windows_suite_pilot as evidence


# Only reviewed, single-owner fixtures. Shared fixtures, loaders, CI inputs,
# the production coordinator and unclassified files retain full verification.
FIXTURES = {
    "GpoReader": ("GpoReaderClass", "GpoCatalogClass", "GpoCatalogRowIsolation", "GpoXmlWriterClass"),
    "PolicyAnalysis": ("AdmxResolverClass", "PolicyValueSemantics", "RegistryPolicyReplay",
                       "RegistryReplayConversion"),
    "DirectoryAnalysis": ("AccountClassifierClass", "DirectoryObjectProjector", "DirectoryPolicyClass", "MembershipGraph"),
    "Operations": ("DtdProjection", "XmlNodeBoundary", "XmlConsumerProjection", "XmlNativeProperty", "GenericDictionary"),
    "Assessment": ("ProfileClass", "CheckFactory", "SavedReportDirectoryAlias", "DirectoryUsersComparison"),
    "HostAnalysis": ("HostPolicyClass",),
    "Auxiliary": ("Retry", "Formatter", "ConnectionCsv", "LocalGroup", "PrincipalGroup"),
}
OWNERS = {}
for owner, fixtures in FIXTURES.items():
    suite = f"Invoke-{owner}Tests.ps1"
    OWNERS["tests/" + suite] = (suite,)
    for fixture in fixtures:
        OWNERS[f"tests/{fixture}Fixture.ps1"] = (suite,)

# Packaged clients and their fixtures retain the complete distribution suite, including all real
# clients, both signing modes, storage and recovery. Other regression is independent.
for path in (
    "tests/PackagedScanCoordinatorFixture.ps1", "tests/PackagedScanCoordinatorClientFixture.ps1",
    "tests/ScanCoordinatorFixtureState.cs", "tests/ForegroundClientFixture.cs",
    "tests/ScanCoordinatorDesktopClient.cs", "tests/CoordinatorFamilyIntentFixture.ps1",
    "tests/installer/SignedCoordinatorFixture.ps1",
    "bin/Invoke-ADAnalyzerForeground.ps1", "bin/ForegroundClient.cs",
):
    OWNERS[path] = (evidence.SERIAL[0],)

# These helpers are consumed by the standalone etc scripts in Auxiliary.
for helper in ("ADHostScanState", "ADPrincipalGroupReader", "ADLocalGroupReader"):
    OWNERS[f"bin/{helper}.ps1"] = ("Invoke-AuxiliaryTests.ps1",)

# The packaged smoke stage runs the unpacked ADMX resolver. Include the registry,
# XML and assessment consumers as well as the direct policy contract.
OWNERS["bin/ADAdmxResolver.ps1"] = (
    "Invoke-GpoReaderTests.ps1", "Invoke-PolicyAnalysisTests.ps1",
    "Invoke-OperationsTests.ps1", "Invoke-AssessmentTests.ps1",
)


def _git(*args):
    # Keep raw path delimiters and trailer whitespace. No shell or history repair.
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args], timeout=30,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
    ).decode("utf-8")


def _commit(sha):
    header, separator, message = _git("cat-file", "commit", sha).partition("\n\n")
    tree, = evidence.prefixed(header.split("\n"), "tree ")
    if not separator or not evidence.HEX40.fullmatch(tree):
        raise ValueError("invalid commit")
    return tree, evidence.prefixed(header.split("\n"), "parent "), message.removesuffix("\n")


def _affected(parent, head):
    # No rename heuristics. Only edits to existing regular files can narrow coverage.
    raw = _git("diff-tree", "--no-commit-id", "--no-renames", "--no-ext-diff", "--no-textconv",
               "--ignore-submodules=none", "--raw", "--no-abbrev", "-r", "-z", parent, head, "--")
    records = raw.split("\0")
    if records.pop() or not records or len(records) % 2:
        return None
    paths = set()
    selected = set()
    for status, path in zip(records[::2], records[1::2]):
        edit = re.fullmatch(r":100644 100644 ([a-f0-9]{40}) ([a-f0-9]{40}) M", status)
        if not edit or edit[1] == edit[2] or "0" * 40 in edit.groups():
            return None
        if path not in OWNERS or path in paths:
            return None
        paths.add(path)
        selected.update(OWNERS[path])
    plan = tuple(suite for suite in evidence.SERIAL[:-1] if suite in selected)
    return plan if plan and len(plan) == len(selected) else None


def verified_offline(parent, head, checkout, base, *, number, expected_tree):
    """Check the single-commit delta and exact tested merge. No event authorization here."""
    try:
        if not all(evidence.HEX40.fullmatch(sha) and sha != "0" * 40 for sha in (parent, head, checkout, base)):
            return None
        if len({head, checkout, base}) != 3 or parent in (head, checkout):
            return None
        tree, parents, _ = _commit(checkout)
        if tree != expected_tree:
            return None
        source_tree, previous, message = _commit(head)
        if parents != [base, head] or previous != [parent] or tree != source_tree:
            return None
        # No inherited or stale opt-in. The final substantive commit omits the trailer.
        if (not message.endswith(f"\nADAnalyzer-Unit: {number} {parent} {base}")
                or message.lower().count("adanalyzer-unit:") != 1):
            return None
        return _affected(parent, head)
    except (OSError, TypeError, ValueError, subprocess.SubprocessError):
        return None


def select_unit(context, event):
    """Return ordered affected suites, or None to run the existing full gate."""
    try:
        pr = event["pull_request"]
        base, head = pr["base"], pr["head"]
        if (context["event"] != "pull_request" or context["associationSource"] != "event-payload"
                or type(context["attempt"]) is not int or context["attempt"] != 1
                or event["action"] != "synchronize" or type(event["number"]) is not int
                or event["number"] != context["pr"] or pr["state"] != "open" or pr["draft"] is not True
                or not (context["repository"] == event["repository"]["full_name"]
                        == base["repo"]["full_name"] == head["repo"]["full_name"])
                or base["ref"] != "main.v2" or head["ref"] != "fix/remediation-uncertain-effects"
                or base["sha"] != context["base"] or not (event["after"] == head["sha"] == context["head"])):
            return None
        return verified_offline(event["before"], context["head"], context["commit"], context["base"],
                                number=context["pr"], expected_tree=context["tree"])
    except (KeyError, TypeError):
        return None
