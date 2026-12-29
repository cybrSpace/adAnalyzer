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
from typing import NamedTuple

import windows_suite_pilot as evidence


# Only reviewed, single-owner fixtures. Shared fixtures, loaders, CI inputs,
# the production coordinator and unclassified files retain full verification.
FIXTURES = {
    "GpoReader": ("GpoReaderClass", "GpoCatalogClass", "GpoCatalogRowIsolation", "GpoXmlWriterClass"),
    "PolicyAnalysis": ("AdmxResolverClass", "PolicyValueSemantics", "RegistryPolicyReplay",
                       "RegistryReplayConversion"),
    "DirectoryAnalysis": ("AccountClassifierClass", "DirectoryObjectProjector", "DirectoryPolicyClass", "MembershipGraph"),
    "Operations": ("DtdProjection", "XmlNodeBoundary", "XmlConsumerProjection", "XmlNativeProperty", "GenericDictionary"),
    "Assessment": ("AssessmentCollectorClass", "ProfileClass", "CheckFactory", "SavedReportDirectoryAlias", "DirectoryUsersComparison"),
    "HostAnalysis": ("HostPolicyClass",),
    "Auxiliary": ("Retry", "Formatter", "ConnectionCsv", "LocalGroup", "PrincipalGroup"),
}
OWNERS = {}
for owner, fixtures in FIXTURES.items():
    suite = f"Invoke-{owner}Tests.ps1"
    OWNERS["tests/" + suite] = (suite,)
    for fixture in fixtures:
        OWNERS[f"tests/{fixture}Fixture.ps1"] = (suite,)

# Each package route includes fresh boot and both loaders. Always take the
# union for mixed edits. Changes to storage and signing need physical limits.
PACKAGE = {
    "Catalog": (
        "tests/CatalogScanFixture.ps1", "tests/InventoryApprovalFixture.ps1",
        "tests/PackagedDomainPagingFixture.ps1", "tests/DomainPagingCases.cs",
    ),
    "Domain": ("tests/PackagedDomainAssessmentFixture.ps1",),
    "Worker": (
        "tests/PackagedScanWorkerFixture.ps1", "tests/PackagedScanWorkerStopFixture.ps1",
        "tests/PackagedCopiedPreferenceFixture.ps1", "tests/CoordinatorFamilyIntentFixture.ps1",
    ),
    "Recovery": (
        "tests/PackagedCheckpointFixture.ps1", "tests/PackagedCheckpointResumeFixture.ps1",
        "tests/PackagedArtifactSaveRecoveryFixture.ps1", "tests/ProtectedSaveColdHandoffFixture.ps1",
    ),
    "Account": (
        "tests/ReadmePlanFixture.ps1", "tests/AccountAssessmentFixture.ps1",
        "tests/SavedAccountEvidenceFixture.ps1", "tests/CompareAccountEvidenceFixture.ps1",
        "tests/ComparePreparedAccountPairFixture.ps1", "tests/PreparedAccountEvidenceFixture.ps1",
        "tests/PreparedDisabledEvidenceColdFixture.ps1", "tests/RawAccountAssessmentFixture.ps1",
        "tests/AccountControlChecksFixture.ps1", "tests/AccountObservationFixture.ps1",
        "tests/AccountProfileFileFixture.ps1", "tests/PairedAccountOriginFixture.ps1",
        "tests/PackagedAccountReadPairFixture.ps1", "tests/PreparedAccountEvidenceColdFixture.ps1",
        "tests/RecordedReportCliFixture.ps1", "tests/SelectedDisabledComputerFixture.ps1",
    ),
    "Assessment": ("tests/AssessmentCollectorClassFixture.ps1",),
    "Coordinator": (
        "tests/PackagedScanCoordinatorClientFixture.ps1", "tests/ForegroundClientFixture.cs",
        "tests/ScanCoordinatorDesktopClient.cs",
        "bin/Invoke-ADAnalyzerForeground.ps1",
    ),
    "Combined": ("tests/CatalogWorkerFixture.ps1", "bin/ForegroundClient.cs",
                 "bin/DomainAssessment.cs", "bin/AssessmentDocuments.cs"),
    "Full": ("tests/installer/SignedCoordinatorFixture.ps1", "bin/AssessmentCoordinator.cs",
             "tests/ScanCoordinatorFixtureState.cs",
             "tests/PackageInventoryFixture.ps1"),
}
ROUTES = {path: owner for owner, paths in PACKAGE.items() for path in paths}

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


class Unit(NamedTuple):
    suites: tuple
    package: str


def _section(text, start, end):
    # Fail closed when the ownership boundary drifts or becomes ambiguous.
    if text.count(start) != 1 or text.count(end) != 1 or text.index(start) >= text.index(end):
        raise ValueError("unrecognized section")
    return text[text.index(start):text.index(end)]


def _route(path, old, new):
    if path in ROUTES:
        return ROUTES[path]
    if path not in {"README.md", "bin/AssessmentRules.cs", "bin/AssessmentCatalog.cs",
                    "tests/PackagedScanCoordinatorFixture.ps1", "tests/Invoke-PackagedDistributionTests.ps1"}:
        return None
    before, after = (_git("cat-file", "blob", sha) for sha in (old, new))
    if path == "README.md":
        # The packaged README is also an executable contract for foreground clients.
        def clients(text):
            return [line for line in text.splitlines() if "invoke-adanalyzerforeground" in line.lower()]
        return "Assessment" if clients(before) == clients(after) else "Combined"
    if path == "tests/Invoke-PackagedDistributionTests.ps1":
        # Adding expected cases is routine. Any executable harness change needs the full package.
        return _added_cases(before, after)
    if path == "tests/PackagedScanCoordinatorFixture.ps1":
        def stress(text):
            return (_section(text, "function Add-IssuedHistory(", "function Assert-ScheduledStorageCutover("),
                    _section(text, "    $pair = Get-IssuedFixturePair $lostId $freshId", "    [string]$verifiedIssued"),
                    # An edit inside a Full-only block need not mention its guard or limit.
                    _section(text, "    $foregroundReceipts = @()\n    if ($WaitForPackageChecks",
                             "    'PASS packaged shared Save preserved the issued answer"),
                    _section(text, "\n'PASS packaged Windows coordinator rejected detached offers",
                             "\n'PASS packaged Windows coordinator held one scan"),
                    _section(text, "\n'PASS packaged Windows journal refused admission at the injected",
                             "\n'PASS packaged Windows coordinator preserved a bounded scheduled occurrence"),
                    [line for line in text.splitlines() if re.search("DevelopmentChecks|16384|8192|HistoryFill", line, re.I)])
        return "Coordinator" if stress(before) == stress(after) else "Full"
    # The consolidated sources also contain broker persistence and shared evidence.
    if path == "bin/AssessmentRules.cs":
        def retained(text):
            return text.replace(_section(text, "    internal sealed class CatalogMembership\n",
                                         "    internal sealed class DomainRoles\n"), "", 1)
        return "Domain" if retained(before) == retained(after) else "Full"
    def shared(text):
        for start, end in (("internal sealed class CatalogRule", "internal static class CatalogMemory"),
                           ("internal static class DomainDefaults", "public sealed class InventoryPlan")):
            text = text.replace(_section(text, "    " + start + "\n", "    " + end + "\n"), "", 1)
        return text
    return "Domain" if shared(before) == shared(after) else "Combined"


def _added_cases(before, after):
    # Only positive literal additions inside an existing assertion list can narrow the package.
    tables = (
        ("Catalog", "$catalogExit = $LASTEXITCODE", "            foreach ($marker in @(\n", "\n            )) {",
         r'                "PASS [A-Za-z0-9 ,./:()-]+\$case[A-Za-z0-9 ,./:()-]*"'),
        ("Coordinator", "$workerWitnesses['PackagedScanCoordinatorFixture.ps1'] = @(", "\n", "\n                    )",
         r"                        'PASS [A-Za-z0-9 ,./:()-]+'"),
        ("Assessment", "$readmeMarkers = @(", "\n", "\n                    foreach ($marker in $readmeMarkers)",
         r"                        \$readmeMarkers \+= 'PASS [A-Za-z0-9 ,./:()-]+'"),
    )
    for owner, anchor, start, end, literal in tables:
        if before.count(anchor) != 1:
            continue
        left = before.find(start, before.index(anchor))
        right = before.find(end, left)
        if left < 0 or right < 0:
            continue
        left += len(start)
        if owner == "Coordinator":
            # Only extend the first unconditional list. Indentation alone cannot
            # show whether a receipt inside the table runs at development depth.
            rows = before[left:right].split("\n")
            right = left - 1
            for row in rows:
                if (row.strip() != "if ($developmentChecks) { 'COORDINATOR_DEPTH=Development' }"
                        and not re.fullmatch(r" +'PASS [^']+'", row)):
                    break
                right += len(row) + 1
        if right <= left or not after.startswith(before[:left]) or not after.endswith(before[right:]):
            continue
        original = before[left:right].split("\n")
        lines = after[left:len(after) - len(before[right:])].split("\n")
        additions = [line for line in lines if line not in original]
        if (additions and all(re.fullmatch(literal, line) for line in additions)
                and [line for line in lines if line in original] == original):
            return owner
    return "Full"


def _affected(parent, head):
    # No rename heuristics. Only edits to existing regular files can narrow coverage.
    raw = _git("diff-tree", "--no-commit-id", "--no-renames", "--no-ext-diff", "--no-textconv",
               "--ignore-submodules=none", "--raw", "--no-abbrev", "-r", "-z", parent, head, "--")
    records = raw.split("\0")
    if records.pop() or not records or len(records) % 2:
        return None
    paths = set()
    selected = set()
    routes = set()
    for status, path in zip(records[::2], records[1::2]):
        edit = re.fullmatch(r":100644 100644 ([a-f0-9]{40}) ([a-f0-9]{40}) M", status)
        if not edit or edit[1] == edit[2] or "0" * 40 in edit.groups():
            return None
        if path in paths:
            return None
        paths.add(path)
        if path in OWNERS:
            selected.update(OWNERS[path])
            if path not in ROUTES:
                continue
        route = _route(path, *edit.groups())
        if route is None:
            return None
        routes.add(route)
        selected.add(evidence.SERIAL[0])
    plan = tuple(suite for suite in evidence.SERIAL[:-1] if suite in selected)
    if not plan or len(plan) != len(selected):
        return None
    # Only collapse a mixed change into a route containing every requested behavior.
    if len(routes) <= 1:
        return Unit(plan, next(iter(routes), "FastSmoke"))
    if "Full" in routes:
        return Unit(plan, "Full")
    if routes & {"Combined", "Coordinator"}:
        return Unit(plan, "Combined")
    if routes <= {"Worker", "Catalog", "Domain"}:
        return Unit(plan, "Domain" if "Domain" in routes else "Catalog")
    if routes == {"Worker", "Recovery"}:
        return Unit(plan, "Recovery")
    return Unit(plan, "Assessment")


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
