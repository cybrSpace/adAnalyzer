# AD Analyzer

AD Analyzer collects and evaluates Active Directory, Group Policy, and Windows host evidence. Start with the smallest scope that can answer your question. Keep the result together with its source, observation time, and coverage.

## Choose a route

Extract the package to a trusted local directory and start a fresh PowerShell process there. Keep `ADEnvironment.psd1`, `bin/`, `lib/`, and `profiles/` together. Windows PowerShell 5.1, PowerShell 7.6 LTS, and PowerShell 7.7 are covered by the Windows regression matrix. The shipped workflow pins PowerShell 7.6.10 and 7.7.0 for the two Core lanes. The Windows manifest loads the packaged directory provider. Installed RSAT, GroupPolicy, and GPMC are unnecessary.

| Task | Entry point | What it does |
| --- | --- | --- |
| Plan or collect a typed account assessment | Windows manifest, `New-ADAnalyzer -ProfilePath`, then `.Assessment` | Plan shows the selected check and bounded request. Scan explicitly acquires and evaluates. |
| View an exact approved artifact on Windows | `bin/Start-ADAnalyzer.ps1 -Operation recorded-report` | Displays the stored decision and evidence limits or returns one report object with `-PassThru`. |
| Open, report, or explicitly reevaluate a cold artifact | Class loader, `bin/ADAnalyzer.ps1` | Uses a caller-approved local stream. Runs on supported PowerShell on Windows and the portable offline route on macOS. |
| Use the general assessment and reporting workflow | Windows manifest, `Get-ADAnalyzerAssessment` and `Export-ADAnalyzerAssessment` | Collects the requested scope and exports JSON, HTML, or CSV when requested. |
| Inspect copied Group Policy files | Class loader or Windows manifest, `Read-ADAnalyzerGpo` | Parses a local copy and reports recognized settings and unparsed inventory. |
| Review a proposed remediation | Windows manifest, `New-ADAnalyzerRemediationPlan` | Produces a plan for review. Apply and Undo are distinct, guarded operations. |

The bundled provider supports directory reads on Windows. Live directory acquisition requires an authorized reader, a reachable AD Web Services endpoint, and access to the requested directory objects. GPO collection also needs read access to SYSVOL. The Class loader supports offline operations without importing the provider. Start another process when changing package versions so already loaded types do not carry over.

## View an approved recorded report

Obtain the exact file path, artifact ID, version, and SHA-256 through your independent approval process. Use that approved digest rather than deriving approval from the file you are about to open. Select a stable ordinary file in a trusted directory tree on a local fixed Windows drive. The launcher rejects network paths, links and reparse points, device paths, and path aliases outside its exact local path contract.

With the four approved values already assigned in your process, run:

```powershell
$artifactSelection = @{
    ArtifactPath    = $approvedArtifactPath
    ArtifactId      = $approvedArtifactId
    ArtifactVersion = $approvedArtifactVersion
    ArtifactSha256  = $approvedArtifactSha256
}
& ./bin/Start-ADAnalyzer.ps1 -Operation recorded-report @artifactSelection
$LASTEXITCODE
```

The display includes `Execution: Recorded`, the recorded `Outcome`, `Coverage`, `Uncertainty`, and `NextSafeObservation`. When invoking the script inside PowerShell, use `-PassThru` for the report object. A separate `-File` process emits text on stdout. Exit `0` means the recorded report was admitted and rendered. Exit `1` means the script refused the request or encountered an error. A recorded Finding or Limited decision can render successfully. For a recorded Unknown with Limited coverage, the report explains a recognized missing fact, unverified reader view, incomplete capture, or unavailable rule while retaining the issued decision.

`recorded-report` is a script operation. It accepts the artifact selection and optional `PassThru`. It makes no directory reads, reevaluates no rule, and publishes no files. It owns and disposes its read-only handle. The exported `Start-ADAnalyzer` function retains its existing operations.

## Plan a bounded account assessment

Create a restricted PowerShell data file containing the intended typed assessment profile. Use approved values for the exact directory authority, naming context, server, reader identity and view, scope ID, and search base. This profile is distinct from the general rule profiles used by `Import-ADAnalyzerProfile`. Start with Plan and inspect the request before using a credential. This example is for planning only. Replace the example values with the configuration approved for your scope.

```powershell
@{
    ProfileId          = 'account-review'
    CheckId            = 'expiry-review'
    DirectoryAuthority = 'example.invalid'
    NamingContext      = 'DC=example,DC=invalid'
    SourceId           = 'dc1.example.invalid'
    Server             = 'dc1.example.invalid'
    ReaderViewId       = 'reviewed-users-reader'
    ReaderIdentity     = 'reader@example.invalid'
    ScopeId            = 'reviewed-users'
    SearchBase         = 'OU=Reviewed Users,DC=example,DC=invalid'
}
```

Save that data as `scoped-profile.psd1`. To select a supported named check, set its `RuleId` and the approved `SubjectGuid`. Omit `SubjectGuid` for the default Password never expires population. The password-expiry profile alone accepts the optional Boolean `AllowPasswordNeverExpires`. Use an absolute local path to a restricted, nonempty profile file with stable, non-link ancestors. On Windows choose a fixed local drive.

```powershell
$env:ADPS_LoadDefaultDrive = '0'
Import-Module ./ADEnvironment.psd1
$profilePath = Join-Path $PWD.Path 'scoped-profile.psd1'
$analyzer = New-ADAnalyzer -ProfilePath $profilePath
$plan = $analyzer.Assessment.Plan()
$plan
```

Plan itself performs no directory I/O. Manifest import loads the bundled provider. To plan without loading it, use the portable Class loader by dot-sourcing `./bin/ADAnalyzer.ps1` in a fresh process, then call the same typed factory and Plan. The default Password never expires rule covers a one-level user scope. For named disabled-state, nondelegable, or next-logon password-change checks, the profile selects exactly one nonempty `SubjectGuid`. The plan exposes the selected scope and request bounds.

Only when you intend the approved read, pass the selected reader credential explicitly:

```powershell
$scan = $analyzer.Assessment.Scan($plan, $approvedReaderCredential)
$scan.Status
$scan.Results
```

For a separate acquisition and evaluation, use the same reviewed plan:

```powershell
$evidence = $analyzer.Assessment.Collect($plan, $approvedReaderCredential)
$assessment = $analyzer.Assessment.Evaluate($plan, $evidence)
$assessment.Status
$assessment.Results
```

Evaluate reuses the immutable captured observation and makes no directory reads. Missing decisive facts, denied reads, or unproved coverage can leave a decision Unknown. A Limited assessment may still contain a qualified positive finding. The default native mapper gives Limited coverage when reader visibility or terminal paging is unproved. The opt-in named rule `ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING` requests one additional account field. Qualified pending evidence describes the selected account at that observation and gives no reset-completion guarantee. Synthetic coverage against the packaged routes establishes behavior for the exercised inputs.

### Run a scan on the packaged worker

Set `ADPS_LoadDefaultDrive=0` before importing the Windows manifest. Use `New-ADAnalyzer -UseScanWorker -WorkerProfile $profile` and create a Plan from that analyzer. The worker accepts a native hashtable or ordered dictionary containing the scoped profile fields. It accepts at most 12 fields with keys up to 32 characters and scalar strings up to 4,096 characters.

`Scan(plan, credential)` emits provider diagnostics as they arrive, waits for cleanup, and returns the typed result with the caller's Plan. PowerShell Stop ends the foreground wait while the worker retains ownership of any outstanding read and cleanup. To start a worker operation without waiting, call `Start(plan, credential)`. Use `Status(operation)` to see the phase, the number of directory handoffs, and the state of owned cleanup. `GetAvailableResult(operation)` returns the published typed result or null immediately. `GetResult(operation)` waits for the terminal outcome, including cleanup.

The process admits one worker scan at a time. Cancellation prevents subsequent application-controlled reads. A result already published stays available during cleanup and the slot remains charged until cleanup settles. `Shutdown(operation, timeout)` requests cancellation if the work is still active and waits up to the supplied `TimeSpan` between zero and 30 seconds. Check `Settled` even after shutdown returns. Dispose the operation handle after settlement. The worker keeps the bounded source and explicit credential selection. The native evidence limits described above still apply.

## Prepare, open, and compare cold evidence

Use `[ADAnalyzer.Assessment.Documents]::Prepare($scan, $approvedSubjectGuid, $artifactId, $artifactVersion)` on an issued Password never expires or named disabled-state evaluation. It returns bounded in-memory bytes and their SHA-256. It neither performs a new read nor publishes a file. The ordinary cold content omits reader identity and fresh-recheck linkage.

In a fresh process, obtain an independently approved read-only seekable local `FileStream` positioned at zero, and use the exact approved path, SHA-256, ID, and version:

```powershell
. ./bin/ADAnalyzer.ps1
$selection = @{
    InputStream     = $approvedStream
    SourcePath      = $approvedArtifactPath
    Sha256          = $approvedArtifactSha256
    ArtifactId      = $approvedArtifactId
    ArtifactVersion = $approvedArtifactVersion
}
try {
    $opened = Open-ADAnalyzerAccountEvidence @selection
    [ADAnalyzer.Assessment.Reports]::ForOpened($opened)
}
finally {
    $approvedStream.Dispose()
}
```

The input is a concrete local read-only seekable `FileStream` with at most 64 KiB of UTF-8 JSON. The caller retains ownership of the borrowed handle and disposes it when finished. The original bytes and recorded decision stay available through the admitted record, including an approved UTF-8 BOM if one was present. To request offline reevaluation explicitly, supply a fresh approved handle and the independently approved decision context:

```powershell
$decision = @{
    ApprovedProfile          = $approvedProfileData
    ApprovedRuleVersion      = $approvedRuleVersion
    ApprovedSubject          = $approvedSubjectGuid
    ApprovedObservation      = $approvedObservation
    ApprovedReaderView        = $approvedReaderView
    ApprovedTerminalCoverage = $approvedTerminalCoverage
}
$selection.InputStream = $freshApprovedStream
try {
    $recomputed = Open-ADAnalyzerAccountEvidence @selection @decision
    [ADAnalyzer.Assessment.Reports]::ForOpened($recomputed)
}
finally {
    $freshApprovedStream.Dispose()
}
```

The supported versions are `1` for Password never expires and `disabled-state-v1` for named disabled-state. An unavailable or unqualified fact remains Unknown. Reporting uses the issued decision already on the result.

Typed Compare takes two separately admitted originals, an independently approved shared context, and the approved timestamp for each.

```powershell
$reference = $referenceOpened.Evidence
$candidate = $candidateOpened.Evidence
$comparison = $reference.Compare(
    $candidate, $approvedProfile, $approvedRuleVersion, $approvedSubjectGuid,
    $approvedReferenceObservation, $approvedCandidateObservation,
    $bothReaderViewsQualified, $bothTerminalCoveragesQualified
)
$comparison
```

Here `$reference` and `$candidate` are the two admitted evidence records, and `$approvedProfile` is the independently approved typed profile. It requires a newer candidate and comparable subject, source, rule, and evidence. `Limited` signals insufficient facts or coverage. `Incomparable` signals a conflict or a mismatch such as a non-newer observation, a different rule, or an incompatible subject or source. The password-expiry comparison can report changes to the enabled and password-expiry flags. The named disabled-state comparison uses the issued enabled flag, reports `EnabledChanged`, and leaves `PasswordNeverExpiresChanged` unset.

The older `Compare-ADAnalyzerAssessment` workflow compares general assessment snapshots by their recorded identities and scope. A missing row does not establish remediation. `Complete` describes assessment completion, while individual findings describe observed compliance.

## Controlled original-to-recheck workflow

For Password never expires, `Assessment.PlanForOriginal(subjectGuid)` selects whose original can be issued from the existing bounded population. The later recheck targets the exact selected GUID. The production collector accepts origin evidence only when the selected finding is backed by a qualified receipt from the same dispatch. A selected finding can qualify when an unrelated row keeps the overall assessment Limited.

After ordinary `Documents.Prepare`, the keyed `Documents.PrepareOrigin(scan, content, readerBindingKey)` projects the minimal provenance needed to verify that exact artifact later. It returns bytes in memory. The caller independently approves the original and origin selections and provides a protected local directory and a separately provisioned 32-byte reader-binding key. The package makes no protected publication.

Use `Assessment.PlanOriginRecheck(selection)` to plan. On Windows, `Assessment.ScanOriginRecheck(plan, currentApproval, readerBindingKey, credential, maximumEvidenceAge)` verifies current approval and captures the exact approved pair before any fresh directory read. It closes both local handles and retains the immutable proof through the operation. Select two ordinary files in the same stable, approved directory on one local fixed drive, protected from untrusted changes to its ancestors. The caller process owns local file access. The selected AD credential applies to the fresh directory read. `Reports.ForOriginRecheck(result)` shows the issued linked or incomplete outcome and any qualified fresh identifiers. A stale or mismatched observation does not establish clearance.

An exact selection mismatch is refused before fresh directory reads. If the exact original is admissible but its decision facts or effective reader binding are unverified, the recorded result is preserved and linkage stays incomplete. There is no automatic fallback. Pass a sixth argument of `$true` to `ScanOriginRecheck` to request a separately qualified fresh observation from the same approved collection. Use `GetStandaloneObservation()` on the result or report. It returns null when approval expires or fresh evidence is missing, too old or unqualified. For example, a fresh observation can establish that the selected account is now disabled while the linked result remains incomplete. This option does not initiate another collection or establish clearance.

The controlled packaged fixtures qualify this path using the actual Windows admission boundary and synthetic directory replies. The bundled native directory mapper still lacks the reader and terminal evidence needed to qualify this link. Key custody, native qualification, protected Save and durable recovery retain their own operating requirements.

## General reporting and operator safety

The general assessment routes retain their existing profiles, raw collection and output options, and legacy launcher modes. Use distinct destinations for new reports and saved inputs. For a general assessment snapshot, use a new destination and `CreateOnly` to refuse collisions:

```powershell
$destination = Join-Path $PWD.Path 'review.json'
Export-ADAnalyzerAssessment -Assessment $snapshot -Path $destination -Format Json -CreateOnly
```

Add `-WhatIf` to check the proposed output without publishing. Recognized secret-bearing preference and evidence projections use Boolean presence. Unreadable or insufficient observations cannot establish absence or compliance.

The package GPO reader accepts copied policy folders for offline parsing. Use a local copy you are authorized to inspect:

```powershell
$policy = Read-ADAnalyzerGpo -Path $copiedPolicyRoot
$policy.Files
$policy.UnparsedFiles
```

Parsed settings describe configured policy. Scope, link applicability, and effective policy need their own evidence. During live collection the reader uses the selected server and checks directory and SYSVOL version agreement when available. When the default collected `GPT.INI` read observes malformed or repeated version metadata, it cannot establish agreement or credential absence, including when the directory version is unavailable. Known mismatches retain their diagnostic. Confirmed credential presence and offline parsing retain their behavior.

The prerequisites command reports platform and package availability. Network checks require an explicit `-Online` request. The script's legacy `assess` and `report` modes collect. `plan` and `remediate` collect before producing a plan and can write it to an explicit output path. Neither applies an AD change. Legacy script exit `1` marks failure. Exit `2` covers a Partial result or failing or unreadable prerequisite checks. With `-FailOnFindings`, exit `3` indicates an unsuppressed Fail or Invalid finding after the earlier checks. The module function returns or throws without exiting its caller.

Review a plan, its exact targets, and its proposed effects before any Apply. Apply requires an approved plan and journal destination. Undo uses guarded journal evidence. Both retain their own approval, scope, and postcondition checks. Preserve the reservation and journal after an uncertain operation. Reconcile the outcome before retrying or starting Undo. Report generation, evidence preparation, and Preview do not authorize effects. Protected artifact Save and durable recovery retain separate qualification.

## Verification and reference

The standard Windows workflow verifies the selected runtime and package without RSAT. Its synthetic fixtures exercise the Class and manifest routes, directory and policy projections, offline artifacts, and the recorded launcher in a fresh process. Verify a proposed package's exact revision in its own run. Native reader visibility, live SYSVOL provenance, and effectful operations require independently qualified evidence.

Detailed reference for the verified predecessor remains available for [constructors](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#constructor-api), [profiles](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#profiles-and-assessment-coverage), [baseline imports](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#baseline-imports), [fresh recheck](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#explicit-fresh-recheck-of-one-approved-finding), [reservations](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#account-remediation-reservations), and [validation](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#validation).

The [pinned historical hardening playbook](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md) remains the A82 trace baseline. The trace retains 18 topics and 155 entries, including six change-control exclusions and 17 in-scope topics. Presence of a topic in the historical playbook does not establish shipped evaluation coverage.
