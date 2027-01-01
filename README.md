# AD Analyzer

AD Analyzer evaluates evidence about Active Directory objects, Group Policy and Windows hosts. An approved profile defines the scope and rules. The report shows the findings for each affected object and explains where evidence is missing.

Start with the offline example below. If you already have a report, [reopen it by scan ID](#read-a-shared-report) or [view an approved local artifact](#view-an-approved-recorded-report). Both display recorded results without a new scan.

## Try an offline example

Extract the trusted package to a local directory. Keep `ADEnvironment.psd1`, `bin/`, `lib/` and `profiles/` together. Start a fresh PowerShell session in that directory. The Windows test matrix covers Windows PowerShell 5.1, PowerShell 7.6.10 LTS and PowerShell 7.7.0.

This example uses the Class loader, one packaged rule and three synthetic observations. It needs no directory connection, credentials, RSAT or broker. Paste the whole block into that session. The report stays in memory.

```powershell
. ./bin/ADAnalyzer.ps1
$part = Import-PowerShellDataFile -LiteralPath './profiles/Catalog-ResultantPolicy-01.psd1'
$catalogProfile = @{
    ProfileId = 'example'
    ScopeId = 'example.invalid'
    ReaderViewId = 'reviewed'
    Families = @('User')
    Rules = @($part.Rules | Where-Object id -CEQ 'account.expiry.flag')
}
$assessment = (New-ADAnalyzer -CatalogProfile $catalogProfile).Assessment
$plan = $assessment.Plan()
$examples = foreach ($name in 'demo-one', 'demo-two', 'demo-three') {
    $facts = @{ enabled = $true }
    if ($name -cne 'demo-three') {
        $facts.passwordNeverExpires = ($name -ceq 'demo-one')
    }
    @{
        Family = 'User'
        SubjectId = $name
        EvidenceId = "evidence-$name"
        ScopeId = 'example.invalid'
        ReaderViewId = 'reviewed'
        Qualified = $true
        Facts = $facts
    }
}
$result = $assessment.Scan($plan, [object[]]$examples)
$report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
$report.Evaluation | Format-List Status, PopulationCoverage
$report.FindingsByObject
$report.Evaluation.Decisions | Format-Table SubjectId, CheckId, Outcome, Reason, EvidenceId -Wrap
$report.InspectObject('User', 'demo-two').Decisions
```

### Read the first report

| Object | Expected outcome | Why |
| --- | --- | --- |
| `demo-one` | `Finding` | The enabled account has the flag set. This is the only object in `FindingsByObject`. |
| `demo-two` | `ScopedNonfinding` | The flag is explicitly clear. The last command shows the check and evidence reference even though the object has no finding. |
| `demo-three` | `Unknown` | The observation omits the flag. No decisive reference can be issued for this check. |

Both `Status` and `PopulationCoverage` show `Limited`. The decisions for `demo-one` and `demo-two` still stand. Investigate the two gaps separately.

* **Unknown check.** The missing flag gives `demo-three` the reason `InsufficientEvidence`. For a real assessment, check whether the approved reader can see that field. A missing flag cannot prove that it was clear.
* **Limited population coverage.** The three observations have no independent roster. To tell whether an account was missed, [compare observed identities with an approved reference](#check-population-coverage) for the same scope, reader view and collection period.

### Choose your next task

| I want to… | Start here |
| --- | --- |
| Use an approved domain profile | [Scan the catalog](#scan-all-object-classes-and-review-findings-by-object) or [create a domain profile](#create-an-independent-domain-profile) |
| Review an assessment on the synthetic Windows host | [Start a foreground scan](#run-a-shared-foreground-scan-on-the-synthetic-host), [save it](#save-a-shared-report) or [launch in the background](#start-a-shared-scan-in-the-background) |
| Understand a gap | [Check the population](#check-population-coverage), [check missing rule contexts](#check-for-missing-rule-contexts) and [review the playbook limits](#playbook-coverage) |
| Work with existing evidence | [Read, compare or explicitly reevaluate](#prepare-open-and-compare-cold-evidence) |
| Recover interrupted work | If a shared launch is uncertain, keep the `RecoveryId` and [ask the broker operator to check its status](#confirm-the-start-and-handle-interruptions). Do not resubmit. For a private scan, [check the checkpoint](#resume-a-bounded-checkpoint-scan). |
| Check package requirements | [Choose the loader](#choose-a-route) and [review installation requirements](#install-a-pinned-windows-package) |

The examples below describe separate workflows. Read the prerequisites for your selected route before running a block. Keep reports, identifiers and evidence private.

## Scan all object classes and review findings by object

Use one approved profile per domain. Its selected families, enabled checks and settings apply automatically to every applicable object the reader returns. The host supplies the reader and its authority separately. The profile contains no list of expected subjects.

**Before running this example**, load the package in a fresh shell. Replace the sample profile ID `baseline`, scope `example.invalid` and reader view `unit` with the approved selection. Confirm authorization for all enabled families. Supply the approved normalized page reader as `$readPage`. Calling `ScanReport()` invokes that reader. The package makes no implicit directory connection.

This example supplies no independent roster, so population coverage stays `Limited`. For an offline exercise, use the [supplied observations](#evaluate-a-catalog-of-supplied-observations) and [synthetic page reader](#read-the-selected-families-in-pages) together. That reader handles only User and Computer requests.

```powershell
$catalogProfile = New-ADAnalyzerDomainProfile -ProfileId 'baseline' -ScopeId 'example.invalid' -ReaderViewId 'unit'
$assessment = (New-ADAnalyzer -CatalogProfile $catalogProfile -PageSource $readPage).Assessment
$report = $assessment.ScanReport()
$report.Evaluation | Format-List Status, PopulationCoverage
$report.FindingsByObject | Format-Table Family, SubjectId, @{Name='Checks'; Expression={ $_.Findings.CheckId -join ', ' }} -Wrap
```

Read `Status` and `PopulationCoverage` first. Then inspect the report at the level you need.

| Question | Where to look |
| --- | --- |
| How many outcomes were issued? | `$report.Totals` |
| Which objects have findings? | `FindingsByObject` groups the original findings with severity, guidance and evidence IDs. |
| What happened to an object with no findings? | `InspectObject` with the exact family and subject ID returns all issued decisions for that pair. Missing detail leaves the question unanswered. |
| Which checks need more evidence? | Check `Evaluation.Decisions` for unknowns, `Evaluation.BlockedChecks` for missing approvals and `Evaluation.DimensionGaps` for missing positions. |

An empty findings list cannot establish compliance when coverage is limited. A supported exclusion appears as `NotApplicable`. An active exception leaves the original finding visible.

The default profile spans 52 families. Of 268 templates, 264 are enabled by default. Of those, 248 are decision rules and 16 produce diagnostics, review information or other observations. Three templates remain on hold and the backup role needs explicit selection. The [domain profile](#create-an-independent-domain-profile) can narrow the selection. Supplying the domain's managed rotation interval adds managed-account checks. Existing readers and explicit templates keep their own scope.

### Review groups

A group needs its own qualified `Group` observation. A reference in a user's membership path cannot supply that observation. Filter the issued report to review group findings.

```powershell
$report.FindingsByObject | Where-Object Family -CEQ 'Group' | ForEach-Object {
    $_.Findings | Select-Object SubjectId, CheckId, Severity, EvidenceId, Guidance
}
```

The profile covers missing and unapproved owners, empty groups, nesting, built-in operator membership and foreign members of privileged groups. General empty and nested checks exclude built-in groups.

The reader must provide observed member and parent counts, including explicit zeros. Missing or unreadable counts leave the affected check unknown. When requested, `sid` and `groupSid` must identify the same group. Owner approval and privileged SIDs come from the domain’s separate approved inventory.

## Tactical Hardening Playbook

The [coverage guide](#playbook-coverage) traces 18 source topics and 155 entries. Excluding Change Control and its six entries leaves 17 topics and 149 entries for assessment. The package ships 171 playbook templates. A check can address several entries. Inspect the Plan to see what was selected and the report to see which checks ran. The [five A82 stages](#a82-evidence-stages) distinguish source traceability, implementation, saved evidence, action approval and release qualification.

1. **Confirm scope.** Use an [approved recorded report](#view-an-approved-recorded-report) or inspect an [inert Plan](#plan-a-bounded-account-assessment). Keep the source, reader view, subject, rule, time and coverage together. A wider assessment, host collection or ACL collection needs its own reviewed scope and permissions.
2. **Read the underlying decisions.** A scoped result applies only to the subject and evidence shown. General assessments have separate check statuses. Review collection errors and individual results even when the aggregate says `Complete`.
3. **Keep follow-up separate.** A recorded answer, a new standalone observation and a [qualified linked recheck](#controlled-original-to-recheck-workflow) make different claims. A read-only report, plan or Preview grants no authority to make changes. Changes require the responsible owner's approval, recovery process and comparable follow-up evidence.

## Choose a route

The Class loader supports offline work without importing the provider. The Windows manifest loads the bundled provider. It requires no installed RSAT, GroupPolicy or GPMC. For the Windows versions and package layout, see [first use](#try-an-offline-example).

| Task | Entry point | What it does |
| --- | --- | --- |
| [Plan a bounded account assessment](#plan-a-bounded-account-assessment) | Windows manifest, `New-ADAnalyzer -ProfilePath`, then `.Assessment` | Plan shows the selected check and bounded request. Scan explicitly acquires and evaluates. |
| [Run a shared scan or read a saved report](#run-a-shared-foreground-scan-on-the-synthetic-host) | Windows, `bin/Invoke-ADAnalyzerForeground.ps1 -Shared` | Requires a running synthetic broker, an approved profile and current operator access. |
| [Run the owner-only foreground pilot](#run-the-owner-only-foreground-pilot) | Windows, `bin/Invoke-ADAnalyzerForeground.ps1` | Runs the registered synthetic profile and displays the issued results. |
| [Plan a worker scan](#run-a-scan-on-the-packaged-worker) | Windows manifest, `New-ADAnalyzer -UseScanWorker -WorkerProfile` | Issues an inert Plan for the worker. Start or Scan explicitly admits the approved read. |
| [View an approved artifact on Windows](#view-an-approved-recorded-report) | `bin/Start-ADAnalyzer.ps1 -Operation recorded-report` | Displays the stored decision and evidence limits or returns one report object with `-PassThru`. |
| [Open or reevaluate a cold artifact](#prepare-open-and-compare-cold-evidence) | Class loader, `bin/ADAnalyzer.ps1` | Uses a caller-approved local stream. Runs on supported PowerShell on Windows and the portable offline route on macOS. |
| [Use general reporting](#general-reporting-and-operator-safety) | Windows manifest, `Get-ADAnalyzerAssessment` and `Export-ADAnalyzerAssessment` | Collects the requested scope and exports JSON, HTML, or CSV when requested. |
| Inspect copied Group Policy files | Class loader or Windows manifest, `Read-ADAnalyzerGpo` | Parses a local copy and reports recognized settings and unparsed inventory. |
| Review a proposed remediation | Windows manifest, `New-ADAnalyzerRemediationPlan` | Produces a plan for review. Apply and Undo are distinct, guarded operations. |

**Changing package versions.** Let outstanding scans settle before replacing files. Start a fresh PowerShell process in the selected package. The factory and scan worker refuse a loaded assessment engine from a different generation.

**Provider boundary.** Directory acquisition on Windows requires an authorized reader, access to the selected objects and a reachable AD Web Services endpoint. GPO collection also needs SYSVOL read access. The offline example needs neither.

## Install a pinned Windows package

The standalone Windows installer supports `CurrentUser` in LocalAppData and `AllUsers` in Program Files. AllUsers requires an elevated administrator process to install. Its package files are available to ordinary users for reading and execution. Keep the independently authenticated installer script and bootstrap DLL outside the installed generation.

Build the bootstrap DLL from the approved installer sources with `installer/New-InstallerBootstrap.ps1 -OutputLibrary` and a new path. Run the builder with the PowerShell engine that will use the bootstrap. Build the normal payload ZIP from the same approved Git tree. Obtain independent approval for the installer script, exact bootstrap DLL SHA-256, inventory signer certificate SHA-256, and canonical inventory SHA-256. The signed inventory starts with `ADANALYZER-PACKAGE/1` and `release=<module version>`, followed by ordinal path-sorted rows of uppercase SHA-256, decimal length, and relative path separated by tabs. Use UTF-8 without a BOM and LF line endings. Keep fixture signing keys out of release artifacts.

Set the approved input values in your process before installing. Choose a new generation GUID for an upgrade or repair. A generation already installed under that GUID is preserved.

```powershell
$selection = @{
    Scope                  = 'CurrentUser'
    BootstrapLibrary       = $approvedBootstrapPath
    BootstrapLibrarySha256 = $approvedBootstrapSha256
    SignedInventory        = $approvedInventoryPath
    InventorySignerSha256  = $approvedSignerSha256
    InventorySha256        = $approvedInventorySha256
    Generation             = $approvedGenerationId
}
& ./installer/Install-ADAnalyzer.ps1 @selection -PackageArchive $approvedPackagePath
```

Retain the emitted staged witness outside the installation if you may need to verify an interrupted publication. Use the same independently approved inputs and pass that witness's `RootIdentity` and `DirectoryIdentity` to `-VerifyPublished`. Verification checks the exact generation without changing it. When using the installer class directly, retain the stage witness and inspect `CleanupFailure` after disposal if the stage remains. Disposal records cleanup failures separately so a caller’s original error remains available. An unresolved stage still requires ownership verification before cleanup.

To verify provider first use, start a fresh Windows PowerShell process with `ADPS_LoadDefaultDrive=0`. Pass the independently approved provider SHA-256 explicitly. The verifier checks the staged bytes, loads the exact manifest, and reports the implementing assembly for the bundled commands without invoking those commands.

```powershell
$env:ADPS_LoadDefaultDrive = '0'
& ./installer/Install-ADAnalyzer.ps1 @selection -VerifyProvider -ConfiguredProviderSha256 $approvedProviderSha256
```

To bind the assembly check to the physical installation you previously approved, pass both witness identities to the same command. The verifier holds that exact root and generation during metadata inspection. An identical copy at a different identity is refused before provider import.

```powershell
& ./installer/Install-ADAnalyzer.ps1 @selection -VerifyProvider `
    -ConfiguredProviderSha256 $approvedProviderSha256 `
    -RootIdentity $approvedWitness.RootIdentity -DirectoryIdentity $approvedWitness.DirectoryIdentity
```

Windows fixtures use disposable signatures and private locations for both installation layouts. They check the two selected provider commands in the caller and a fresh worker under the broker’s held package. A separate test uses two physical copies of the same signed inventory, refuses a damaged copy and explicitly reopens the original. Automatic rollback, production signing and live AD or SYSVOL behavior remain separate qualifications.

**Verification ends with the inspection.** The verifier releases its handles on return. A later import needs its own approval and proof of package identity.

## View an approved recorded report

Use this Windows route for a standalone artifact. For a broker report, [use the confirmed scan ID](#read-a-shared-report).

Obtain the exact path, artifact ID, version and SHA-256 independently of the file. Select a stable ordinary file in a trusted directory tree on a fixed local Windows drive. The launcher rejects network paths, links, reparse points, device paths and aliases outside its exact local path contract.

Assign all four approved values in the current process before opening the report.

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

Check `Execution: Recorded`, `Outcome`, `Coverage`, `Uncertainty` and `NextSafeObservation`. A recorded `Unknown` can explain the evidence gap. For a next-logon result it can point to a fresh comparable observation.

| Script exit | Interpretation |
| --- | --- |
| 0 | The report was admitted and rendered. It can contain a finding or Limited coverage. |
| 1 | The request was refused or rendering failed. |

The `recorded-report` script operation accepts the artifact selection and optional `-PassThru` for an object inside PowerShell. A separate `-File` process emits text on stdout. The script closes its read-only handle and performs no directory reads, reevaluation or publication. The exported `Start-ADAnalyzer` function keeps its existing operations.

## Plan a bounded account assessment

This Plan example uses a restricted PowerShell data file for a single typed check. General profiles loaded by `Import-ADAnalyzerProfile` use a different format. The example values are synthetic. The exact directory authority, naming context, server, reader identity and view, scope ID and search base require independent approval before use.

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

Save that data as `scoped-profile.psd1`. Use an absolute local path to a restricted, nonempty profile file with stable, non-link ancestors. On Windows choose a fixed local drive.

The typed profile runs one case-sensitive `RuleId`. Omit it for the default. Add the matching fields to a fresh copy of the profile when choosing a different rule.

| RuleId | Selection | Evidence evaluated |
| --- | --- | --- |
| `ACCOUNT.PASSWORD_NEVER_EXPIRES` | Default scoped population, also selectable explicitly | Configured password-expiry flag. This rule alone accepts the optional Boolean `AllowPasswordNeverExpires`. |
| `ACCOUNT.PASSWORD_NOT_REQUIRED` | Scoped opt-in | Configured account flag. |
| `ACCOUNT.REVERSIBLE_STORAGE_FLAG` | Scoped opt-in | Configured account flag. It cannot show whether a credential was actually stored reversibly. |
| `KERBEROS.DES_ONLY` | Scoped opt-in | Configured account flag. It cannot show negotiated encryption. |
| `KERBEROS.PREAUTH_NOT_REQUIRED` | Scoped opt-in | Configured account flag. It cannot show authentication behavior. |
| `ACCOUNT.DISABLED_STATE` | Exact-user opt-in | Enabled or disabled state of the selected account. |
| `COMPUTER.DISABLED_STATE` | Exact-computer opt-in with separate directory read approval | Configured disable bit for one selected computer. The native transport is held. |
| `ACCOUNT.NONDELEGABLE_REQUIRED` | Exact-user opt-in | The selected user's nondelegable flag. It cannot establish effective delegation or backup assignment. |
| `ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING` | Exact-user opt-in | The selected user's pending next-logon password-change state. It cannot establish reset completion. |

Default and scoped opt-in profiles reject the `SubjectGuid` key even when it is set to `$null`. Exact-user and exact-computer profiles require a nonempty GUID, supplied as a typed GUID in a dictionary or as a canonical hyphenated string without braces. Omitted, null, empty, all-zero, or malformed selections are refused before planning a read.

A scoped opt-in adds one field to a copy of the profile.

```powershell
@{
    RuleId = 'ACCOUNT.PASSWORD_NOT_REQUIRED'
}
```

An exact-user opt-in adds both fields. The sample GUID stands for the independently approved subject.

```powershell
@{
    RuleId      = 'ACCOUNT.DISABLED_STATE'
    SubjectGuid = '01234567-89ab-4def-8080-28292a5cff00'
}
```

In a fresh Windows PowerShell process, the manifest can show the Plan without reading directory data.

```powershell
$env:ADPS_LoadDefaultDrive = '0'
Import-Module ./ADEnvironment.psd1
$profilePath = Join-Path $PWD.Path 'scoped-profile.psd1'
$analyzer = New-ADAnalyzer -ProfilePath $profilePath
$plan = $analyzer.Assessment.Plan()
$plan
```

Plan itself performs no directory I/O. Manifest import loads the bundled provider. To plan without loading it, use the portable Class loader by dot-sourcing `./bin/ADAnalyzer.ps1` in a fresh process, then call the same typed factory and Plan. The user request covers one OU level and one bounded page of up to four rows. Exact-user selection adds the approved GUID to that request. Inspect `$plan.Profile.RuleId`, `$plan.UserRequest`, and `$plan.EvidenceBoundary` to confirm the actual check and request.

The following block requires an explicitly approved read and the selected reader credential.

```powershell
$scan = $analyzer.Assessment.Scan($plan, $approvedReaderCredential)
$scan.Status
$scan.Results
```

Use the same reviewed Plan to separate collection from evaluation.

```powershell
$evidence = $analyzer.Assessment.Collect($plan, $approvedReaderCredential)
$assessment = $analyzer.Assessment.Evaluate($plan, $evidence)
$assessment.Status
$assessment.Results
```

Evaluate reuses the immutable captured observation and makes no directory reads. Missing decisive facts, denied reads, or unproved coverage can leave a decision Unknown. A Limited assessment may still contain a qualified positive finding. The default native mapper gives Limited coverage when reader visibility or terminal paging is unproved. The opt-in named rule `ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING` requests one additional account field. Qualified pending evidence describes the selected account at that observation and gives no reset-completion guarantee. Synthetic coverage against the packaged routes establishes behavior for the exercised inputs.

For a scoped Password never expires scan, a qualified provider may identify a known account missing from a terminal response. The worker keeps the assessment Limited and returns only observed rows. A clear result applies only to the observed account named in that row. Check `$scan.GetPopulationGuidance()` for the missing-account follow-up. No guidance does not establish complete coverage. The native mapper still requires separate visibility qualification.

### Inspect a bounded multi-check Domain plan

Select the domain, reader, object families and checks. Scan follows each family’s continuation until the provider returns a terminal page. You can reuse the same Plan as the population grows or shrinks. This example uses synthetic identity values and only calls Plan.

```powershell
$domainProfile = @{
    ProfileId          = 'domain-account-review'
    Scope              = 'Domain'
    DirectoryAuthority = 'example.invalid'
    NamingContext      = 'DC=example,DC=invalid'
    SourceId           = 'dc1.example.invalid'
    Server             = 'dc1.example.invalid'
    ReaderViewId       = 'reviewed-domain-reader'
    ReaderIdentity     = 'reader@example.invalid'
    ScopeId            = 'reviewed-domain'
    SearchBase         = 'DC=example,DC=invalid'
    ObjectFamilies     = @('Users')
    Checks             = @(
        @{
            CheckId = 'expiry-review'
            RuleId  = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
        }
        @{
            CheckId = 'required-review'
            RuleId  = 'ACCOUNT.PASSWORD_NOT_REQUIRED'
        }
    )
}
$domainAssessment = (New-ADAnalyzer -DirectoryProfile $domainProfile).Assessment
$domainPlan = $domainAssessment.Plan()
$domainPlan.GetDomainSettings().Checks
$domainPlan.GetDomainSettings().UsesAutomaticPaging()
$domainPlan.UserRequest
```

Use `ObjectFamilies` to specify collection order. Each selected account family needs at least one supported check.

| Family | Selection and evidence |
| --- | --- |
| `Users` | The two checks above share the same observations. Explicit Users selection also supports `ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING`. Only this check adds `pwdLastSet`. A missing or invalid value leaves that decision Unknown without invalidating sibling checks. |
| `Computers` | Supports `COMPUTER.DISABLED_STATE`. |
| `Groups` | Inventory by default. A subtree profile can also select the supported Group checks. |
| `GPOs` | Inventory by default. A GPO-only inventory uses `ObjectFamilies = @("GPOs")` and `Checks = @()`. |

For an inventory-only selection, use an empty `Checks` array. Inspect `$domainPlan.GetDomainRequests()` for the ordered requests. Each family has its own continuation and evidence. A short or empty page may still have a successor. After a scan, `$scan.GetDomainEvaluation().Collection.GetFamilyEvidence()` identifies admitted observations, terminal replies and limits.

The Windows coordinator binds the original family order and requests for ordinary and scheduled replay. Interactive Users and Groups and scheduled Computers and GPOs can use independent profiles. Each result covers its own scope and reader observation. Packaged tests use synthetic replies. Native Domain paging and SYSVOL acquisition require separate qualification.

**Declare policy in the profile.** For a versioned profile, use the same format for every entry in `Checks`. Start with the Domain example above. This copy keeps the original shorthand profile available for the examples below. The operator chooses the approved profile and scope once. Scan applies each enabled check to every applicable account it discovers, including later pages.

```powershell
$review = $domainProfile.Clone()
$review.Checks = @(
    @{
        CheckId           = 'account.expiry.flag'
        RuleId            = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
        DefinitionVersion = 1
        Enabled           = $true
        Family            = 'Users'
        AppliesTo         = 'Enabled'
        Operator          = 'Allow'
        Expected          = $false
        Unit              = 'Boolean'
        Severity          = 'Review'
        Guidance          = 'Review the account state with its owner. No automatic changes.'
    }
)
$reviewPlan = (New-ADAnalyzer -DirectoryProfile $review).Assessment.Plan()
$reviewPlan.GetDomainSettings().GetDeclaredChecks()
```

A set flag on an enabled user produces a finding under this rule. Setting `Expected` to `$true` allows that flag. Neither choice changes the account. The declared list includes disabled checks. Only enabled entries contribute evidence requests and decisions. Approval covers the full ordered declaration. Existing shorthand appears as version 0 with its effective values. For these non-catalog definitions, use one to three entries with explicit families and an active rule for each selected account family.

| Rule | Family | AppliesTo | Operator | Unit | Expected |
|---|---|---|---|---|---|
| `ACCOUNT.PASSWORD_NEVER_EXPIRES` | Users | Enabled | Allow | Boolean | `$false` or `$true` |
| `ACCOUNT.PASSWORD_NOT_REQUIRED` | Users | Enabled | Equals | Boolean | `$true` for the flag |
| `ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING` | Users | Enabled | Equals | Boolean | `$true` for pending |
| `COMPUTER.DISABLED_STATE` | Computers | All | Equals | Boolean | `$false` for Enabled |
| `ACCOUNT.PROHIBITED_GROUP_MEMBERSHIP` | Users with Groups selected | All | Contains | Guid | Group GUID in dashed text form |

Use Review, Low, Medium, High or Critical for severity and up to 512 characters of non-sensitive guidance. A malformed or unsupported declaration fails before collection. A profile grants no directory access or remediation authority. Stored account flags and effective password policy require separate evidence.

**Automatic paging.** Omit `MaximumPages` and `MaximumRows`. The default `PageSize` is 128 and permits smaller positive values. `UsesAutomaticPaging()` returns true. Both total limits read as zero when omitted. Explicit zero is invalid. The reader needs no population estimate or count query.

When a family stops early, inspect `GetFamilyEvidence()`. Earlier admitted batches remain available with Limited coverage.

| Reason | Boundary |
| --- | --- |
| `PageFieldLimitExceeded` | Before parsing an account page, a distinguished name or category exceeds 4,096 characters or an account has more than 16 classes. |
| `PageProgressUnavailable` | The reader returns 32 consecutive empty nonterminal replies. |
| `EvidenceBudgetExhausted` | The next whole page would exceed the shared 512 MiB evidence estimate for retained text, continuations, batches, rows and decisions. Actual process memory varies. |

Completion describes the observed pages and reader view. A changing directory can prevent a point-in-time population claim.

**Explicit limits.** To require a fixed ceiling, supply `PageSize` and `MaximumPages` (up to 32). With `MaximumRows` supplied, the page ceiling can be up to 1,024. The row ceiling is 100,000 for a single family. Multiple explicit families can request more within their page envelope. The collector reserves one initial page request per remaining family. A page exceeding the remaining row budget is refused as a whole. These limits stay bound to the approved Plan and scheduled occurrence.

**Check one group.** To identify users who belong to a group excluded by your policy, select Users and Groups together. Replace the example GUID with the approved in-domain group identifier. This example keeps the first password check and adds a second check on the same users.

```powershell
$domainProfile.ObjectFamilies = @('Users', 'Groups')
$domainProfile.Checks = @(
    $domainProfile.Checks[0]
    @{
        CheckId = 'membership-review'
        RuleId = 'ACCOUNT.PROHIBITED_GROUP_MEMBERSHIP'
        GroupGuid = '00000000-0000-0000-0000-000000000512'
    }
)
$membershipPlan = (New-ADAnalyzer -DirectoryProfile $domainProfile).Assessment.Plan()
$membershipPlan.GetDomainRequests()
```

This typed check requires a provider that resolves parent groups to GUIDs. Only the synthetic provider has been exercised. The internal paging adapter refuses this selection before reading. Use `CaptureMembershipLinks` on the active page request to bind a returned subject and its SID to at most 32 resolved parent links. Supply the primary group ID for users. A verified direct, primary or nested path supports a finding even if another edge is unavailable. Missing or ambiguous identity, incomplete paths, an unresolved primary group or partial coverage can leave the result Unknown. The result describes the selected directory scope. It does not establish effective permissions.

**Optional scan limits.** Add `Limits` to the Domain profile before calling the factory. For example, the following settings allow one identity lookup and up to seven page requests in total. An empty page and each continuation still cost one request.

```powershell
$domainProfile.Limits = @{
    MaximumProviderAttempts = 8
    DeadlineMilliseconds = 30000
    MaximumAllocationBytes = 67108864
}
$limitedAssessment = (New-ADAnalyzer -DirectoryProfile $domainProfile).Assessment
$limitedPlan = $limitedAssessment.Plan()
$limitedPlan.GetDomainSettings().GetLimits()
```

Select one or more positive integer limits. Omit `Limits` for the existing paging behavior. The allocation limit can be at most 512 MiB. It bounds the collector's estimate for full requested pages, decoding, retained evidence, indexes, decisions and report projections. Actual process memory varies. A smaller page size can make a first request fit. For a budgeted scan inspect `$scan.GetDomainEvaluation().Collection.GetBudgetUsage()` for provider attempts, retained bytes and peak scratch and total reservations.

Deadline checks begin with the scan or collection operation and include worker preparation. An outstanding call can return late. The collector refuses that page, keeps ownership through settlement and stops further reads. Work already reserved for accepted batches can finish. On exhaustion inspect family coverage and report guidance before using partial results. Standalone evaluation reuses the sealed evidence without fresh calls.

Use distinct check IDs. To compare two password-expiry settings on the same observations, select `ACCOUNT.PASSWORD_NEVER_EXPIRES` twice, with a different ID for each check. Set `AllowPasswordNeverExpires` to `$false` (the default) on one and `$true` on the other. With complete evidence for an enabled user whose flag is set, the first reports a finding and the second reports `AllowedByProfile`. Repeating the same effective setting is rejected. The shorthand format supports up to three checks with explicit families. The separate named-account route still requires a subject GUID for next-logon checks.

The active request checks row limits before copying a reply. The two User checks share account-control values. Computer decisions use admitted Computers only.

| Issued view | Contents and limits |
| --- | --- |
| `$scan.GetDomainEvaluation().Collection` | Accepted pages and coverage. |
| `$scan.GetDomainEvaluation().Checks` | Decisions by check. |
| `[ADAnalyzer.Assessment.Reports]::ForDomainScan($scan)` | The issued evaluation, with no new collection or evaluation. |
| `GetGroups()` on the Domain report | Verified unambiguous group GUIDs and distinguished names in collection order. Check family coverage. Inventory alone cannot establish membership. |
| `GetGpos()` on the Domain report | Verified directory object GUIDs, policy GUIDs and distinguished names from the selected domain’s policy container. Inventory reads no policy files and cannot establish links or effective policy. |

The bundled `Get-ADUser` binding cannot attest this bounded paging contract. Native Domain paging and durable recovery require separate qualification.

The package includes an internal LDAP paging adapter. The synthetic fixture compiles it with a raw provider and uses the packaged scan worker. There is no production connection setting. A successful page alone leaves reader visibility unverified.

**Assess Groups directly.** A subtree Domain profile can select Groups alone or alongside Users and Computers. Include the Group catalog checks in the profile and set the independent population authority. The six checks cover missing owners, approved owners, empty groups, nesting, built-in operator membership and foreign members of privileged groups. A Group used only to resolve membership does not automatically become an assessed object.

Supply approved owner IDs and privileged SIDs separately through the worker’s `-ApprovedInventory` parameter or the direct `Profile.FromDomainProfile` factory. Pin `InventorySourceId` and `InventoryVersion` in the profile. Missing or expired approvals limit the dependent answers. Missing member data cannot establish that a group is empty. The typed provider must confirm the completeness of each count. This packaged route has synthetic provider coverage. Native Group acquisition requires separate qualification.

Inspect the Group’s checks in the per-object report, including Groups without findings. Inventory-only results remain separate. A conflict in an owner link or SID leaves the affected answers uncertain while independent checks can still report findings.

**Independent population inventory.** For a subtree Domain profile with explicit Users, Computers or Groups and only supported catalog checks, set `PopulationAuthorityId` to the independent inventory authority configured for that source. The host must supply a trusted inventory reader. Without one, coverage stays Limited. Each family needs its own request-bound snapshot for the same source, scope, reader view and collection period. The scanner compares stable identities after paging. Equal counts alone cannot establish coverage. Inspect `GetPopulation()` on each family and `GetCoverage()` on each check separately from individual findings. An Unknown decision still needs investigation even when every expected object was observed.

**Memory during a mixed scan.** The scanner reserves space for the next whole page before it reads it. Inventory references and temporary indexes are only needed during collection. The scanner budgets for the larger of that work and later evaluation. It retains enough space for admitted evidence and identity disputes throughout. A refused page leaves earlier observations available and the scan Limited. The allocation limit controls estimated working storage. It does not constrain actual process memory or the size of an array created by a report consumer.

**Findings by object.** For an issued subtree scan with both Users and Computers and an independent inventory binding, reuse the result returned by the owning worker’s `GetResult($operation)` as `$scan` for both the summary and findings. These commands read issued answers without another directory request or rule evaluation.

<!-- mixed-account-summary -->
```powershell
$report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($scan)
$summary = $report.GetSummary()
$summary
$report.GetFindingsByObject()
```

Use only the summary, object views and observation advice when presenting these results to authorized readers. The original scan, report wrapper, evaluation and raw guidance can contain identifiers withheld from these views. Keep them private. Protect the visible findings and identifiers too.

Read evaluation status and population coverage separately.

| Summary field | Meaning |
| --- | --- |
| `$summary.Families` and `$summary.Checks` | Missed identities and check positions. A blank expected count means unknown. Zero means the approved population was empty. |
| `Unknown` | Includes uncertain answers for withheld identities. |
| `WithheldObjects` | Counts positions by family. One disputed identity across two families counts twice. A visible object can still appear when missing from the approved roster. |
| `FindingsBySeverity` | Counts findings only. |
| `Affected` | Previews up to five visible objects with findings or uncertainty. |

**Choose what to check next.** Reuse the same report for the mixed account scan or a population-bound assessment of Groups. Check that the reader may still see these objects and checks before displaying the advice.

<!-- mixed-account-advice -->
```powershell
$report.GetObservationAdvice()
```

Read the evaluation and collection IDs with the advice. Each visible Unknown decision counts once. Two configured checks on the same object can need similar evidence. Their reasons alone cannot establish that one observation would resolve both. Check coverage separately even when the visible count is zero.

Ranked lists Critical, High, Medium, Low and Review in that order. Unrated keeps other labels such as Warning and Defect. The report has no follow-up cost estimates. Ties use family, object GUID, check ID and version. Each section shows up to three whole suggestions and its exact visible count. The display is limited to 4 KiB in UTF-8. In labels and IDs, `~` followed by four hexadecimal digits encodes one escaped UTF-16 unit. Use the object view below for the original text and the full list. The advice starts no work. Obtain separate approval before a new Plan and Scan.

For bulk inspection, stream `$report.GetObjects()` once. It includes visible objects with no findings. Repeated single-object lookups each search from the start of the report. To inspect a single object, set `$objectGuid` to its directory GUID and reuse the report.

<!-- mixed-account-detail -->
```powershell
$object = $report.GetObject($objectGuid)
$object
if ($null -ne $object) { $object.Checks }
```

Each object's `CollectionId`, `BatchOrdinal`, `RowIndex` and `ObservedAt` identify its admitted evidence. Batch ordinals start at one. The row index starts at zero across the collection. A blank `ObservationId` means no individual observation reference was issued. Missing, unverified or disputed identities return no detail. Read each check's `Operator`, `Expected`, `Outcome` and `Reason` together. Follow `Guidance` for a finding or `NextSafeObservation` for an uncertain answer or coverage gap.

**Controlled OU population scan.** With the synthetic provider, use the Domain profile above with an explicit Users selection, an approved OU immediately below or nested in the naming context, and the Password never expires check. The example requires the Windows manifest worker. It only creates a Plan.

```powershell
$population = $domainProfile.Clone()
$population.SearchScope = 'OneLevel'
$population.SearchBase = 'OU=Reviewed Users,' + $population.NamingContext
$population.ObjectFamilies = @('Users')
$population.Checks = @(
    @{
        CheckId = 'expiry'
        RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
    }
)
$assessment = (New-ADAnalyzer -WorkerProfile $population -UseScanWorker).Assessment
$populationPlan = $assessment.Plan()
```

The provider must qualify the reader, subject and fields for each request. Use a consistent independent roster for coverage. The roster stays outside query filters.

| Observation | Report |
| --- | --- |
| Terminal response omitted or substituted an identity | `Limited` with `PopulationRosterMismatch`. Reconcile the population before using totals. |
| Missing or inconsistent roster proof | `PopulationCoverageUnverified`. |
| Visible enabled user with an explicitly clear bit | `ScopedNonfinding` with `PasswordNeverExpiresClear`. A set bit normally produces a finding. |
| Denied later page | Keep decisive earlier results and the family reason. Aggregate coverage stays `Limited`. |

`GetObservationId()` identifies a decisive observation within its batch. Missing, ambiguous or unverified evidence supplies no decisive reference. An omitted account has no issued result.

**Controlled population recheck (synthetic Windows worker).** This path uses the same bounded OU scan and the configured Password never expires check. The test provider supplies independent visibility and view provenance. Use the issued finding and its observation in `Documents.PreparePopulation` and the keyed `Documents.PrepareOrigin`. Protect both outputs. Independent approval must identify the exact local files and digests, version, configured check, evaluation, finding, subject, observation interval and validity. The package never supplies its own approval.

`PlanPopulationRecheck` performs no directory reads. `ScanPopulationRecheck` admits the approved pair before requesting the ordinary population. `Reports.ForPopulationRecheck` shows the recorded result, the fresh assessment if available and the linked outcome. Only a later comparable observation of the same enabled subject supports `Persists` or `VerifiedAbsentWithinCheckedScope`. An unrelated page failure keeps population coverage Limited. A missing subject, an earlier or overlapping observation, or insufficient origin or reader proof leaves the link `Incomplete`. Review the reason and original scope before authorizing a new observation. A standalone observation requires separate approval and an explicit request on that same read. Revocation blocks new sends and new result disclosure. This controlled route offers no automatic fallback, Resume, publication or remediation.

With a qualified typed page provider, `$domainAssessment.Collect($domainPlan, $approvedReaderCredential)` returns `DirectoryEvidence`. Its `ReaderViewVerified` property describes the admitted batches, and `TerminalPage` indicates that all selected families admitted a terminal reply. Coverage can still be `Limited`, for example when a later page request fails or an explicit family contains repeated object identities. Previously verified batches keep their reader-view evidence.

To see why a Domain result is limited and what evidence would help, inspect the report's guidance.

```powershell
$report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($scan)
$report.GetGuidance() | Format-List CheckId, RowOrdinal, ObjectGuid, Reason, NextSafeObservation
```

A collection-wide entry leaves `CheckId` and `RowOrdinal` empty. Later entries describe Unknown decisions in configured check and observed row order. The evaluation issues this guidance. The report displays it and leaves follow-up to the operator.

### Evaluate a catalog of supplied observations

This second offline example uses the whole worked policy file. Load the Class script or manifest and set `$PackageRoot` to the unpacked directory. The profile selects Users and Computers. Here it receives just one synthetic User observation.

```powershell
$part = Import-PowerShellDataFile -LiteralPath (
    Join-Path $PackageRoot 'profiles/Catalog-ResultantPolicy-01.psd1'
)
$catalogProfile = @{
    ProfileId = 'example-v1'
    ScopeId = 'example.invalid'
    ReaderViewId = 'reviewed'
    Families = @('User', 'Computer')
    Rules = $part.Rules
}
$assessment = (New-ADAnalyzer -CatalogProfile $catalogProfile).Assessment
$plan = $assessment.Plan()
$observation = @{
    Family = 'User'
    SubjectId = 'example-user'
    EvidenceId = 'example-observation'
    ScopeId = 'example.invalid'
    ReaderViewId = 'reviewed'
    Qualified = $true
    Facts = @{
        enabled = $true
        passwordNeverExpires = $true
    }
}
$result = $assessment.Scan($plan, @($observation))
$report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
$report.Totals
$report.Evaluation.PopulationCoverage
$report.CountFindingsBySeverity()
$detail = $report.InspectObject('User', 'example-user')
$detail.Decisions | Format-Table CheckId, Outcome, Reason, EvidenceId -Wrap
```

Expect a password-expiry finding and incomplete policy evidence. The example supplies neither resultant policy nor a Computer observation. Supplied rows alone leave `PopulationCoverage` Limited.

Inspect the exact family and subject ID to see all issued decisions for the pair. `ActiveExceptions` links annotations to findings, which still count toward severity totals. Severity labels come from the profile. `DimensionGaps` identifies missing positions.

`InventoryOnly` identifies a qualified observation for a family with no active checks. A null detail gives no answer. Neither establishes compliance. `FamilyPopulation` describes the whole family when available. Read `Evaluation.Decisions` once for a bulk review. Each individual lookup searches the issued report again without another scan.

For explicit phases, use `$evidence = $assessment.Collect($plan, @($observation))` and pass the captured evidence to `$assessment.Evaluate($plan, $evidence)` on the same owner. This in-memory path performs no discovery, publication, remediation or automatic recheck.

**Custom selections.** `profiles/Catalog-ADEnvironment.json` groups 86 checks by object family. The 171 playbook and 11 worked policy templates remain in their own `Catalog-*.psd1` files. Some overlap. Use a unique configured check ID for each declaration. Supply approved parameters and bindings before planning. Unresolved rule bindings stop planning. Keep the three held templates disabled. The separate backup role requires explicit selection.

#### Run one local catalog

For a standalone assessment, save this example as one UTF-8 JSON file. In a fresh shell load the packaged Class or Command route above and set `$catalogPath` to the file's absolute local path. This synthetic rule flags an enabled user after 45 days of inactivity. It assumes qualified activity evidence. This example uses its own check ID. The packaged inactivity rule has additional scope and account-age checks.

```json
{
  "catalog": "ADEnvironment",
  "version": 1,
  "families": [{
    "family": "User",
    "guidance": "Confirm the observation with the account owner.",
    "checks": [{
      "id": "example.account.review",
      "requires": ["enabled", "lastLogonDate", "assessmentTime"],
      "applies": {"field": "enabled", "op": "eq", "value": true},
      "when": {"field": "days.lastlogon", "op": "gte", "value": {"parameter": "Policy.UserInactivityDays"}},
      "options": {"Policy.UserInactivityDays": 45}
    }]
  }]
}
```

```powershell
$definition = New-ADAnalyzerDomainProfile -ProfileId 'review' -ScopeId 'example.invalid' -ReaderViewId 'audit' -CatalogPath $catalogPath
$review = (New-ADAnalyzer -CatalogProfile $definition).Assessment
$plan = $review.Plan()
$row = @{
    Family = 'User'
    SubjectId = 'sample'
    EvidenceId = 'observed'
    ScopeId = 'example.invalid'
    ReaderViewId = 'audit'
    Qualified = $true
    Facts = @{ enabled = $true; 'days.lastlogon' = 45 }
}
$report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($review.Scan($plan, @($row)))
$report.InspectObject('User', 'sample').Decisions | Select-Object CheckId, Outcome
```

Expect one `example.account.review` finding. The file selects its families and checks directly. No other catalog is searched. Use `options` for explicit policy targets in place of a template's `parameters`, which use the domain starter defaults. If a starter rule would ignore an explicit option or needs an input the file omits, loading fails. Keep credentials, grants and inventory approvals separate. Omitted `enabled`, `kind` and `severity` mean `true`, `decision` and `Defect`. Keep explicit applicability and outcome predicates. A check inherits its family's guidance and position fields unless it supplies its own. The reader accepts one local file up to 1 MiB and 4,096 checks. Missing evidence cannot prove compliance.

**Evidence.** Before marking an observation qualified, its importer must establish source, subject, field visibility, observation interval and applicable policy. Use stable setting or assignment positions in `Dimensions` for rules that declare `each`. Missing evidence stays unknown. Never include credentials or secret values.

**Domain worker limits.** The [bounded Domain route](#inspect-a-bounded-multi-check-domain-plan) supports reviewed checks for Users, Computers and Groups. It accepts more than three supported catalog checks, including distinct expiry settings on the same observations. The three-entry limit applies to the earlier non-catalog format.

With more than three declarations the collector reserves space for each active check in the requested family before every page. The default estimated ceiling is 512 MiB and a smaller explicit limit takes precedence. On `AllocationBudgetExhausted`, check family coverage and retain earlier admitted results. Unsupported selections are refused before acquisition. Other catalog rules require a qualified source for their facts. This example cannot qualify a native provider or establish effective policy.

Inspect `Evaluation.DimensionGaps` alongside observed decisions. For example, two selected audit subcategories with Success and Failure require four positions per observed controller. Three distinct approved positions leave one missing and set `Evaluation.Status` to `Limited`. The report keeps the three observed decisions and their original totals. A returned position with unreadable facts still gets its own `Unknown` decision.

The check counts its configured audit flags and subcategories, channels, protocols, variants, exact rights, tier properties and required group bindings within each observed context. It combines admitted pages and counts each approved position once. It never creates another subject, group, role, window or setting from a missing observation. The same coverage check applies to supplied observations.

#### Read the selected families in pages

Reuse `$catalogProfile` and `$observation` from [the supplied observations example](#evaluate-a-catalog-of-supplied-observations). This synthetic reader supplies a second user on a later page. The host binds the reader separately from the data profile. The Plan contains no account list.

```powershell
$readPage = {
    param($request)
    if ($request.Family -ceq 'Computer') {
        return $request.Complete(@())
    }
    if ($request.Family -cne 'User') {
        return $request.Denied()
    }
    if ($null -eq $request.ContinuationToken) {
        return $request.ContinueWith(@($observation), 'second')
    }
    if ($request.ContinuationToken -cne 'second') {
        throw 'Unexpected continuation.'
    }
    $peer = $observation.Clone()
    $peer.SubjectId = 'example-peer'
    $peer.EvidenceId = 'peer-observation'
    $peer.Facts = @{
        enabled = $true
        passwordNeverExpires = $false
    }
    return $request.Complete(@($peer))
}.GetNewClosure()
$paged = (New-ADAnalyzer -CatalogProfile $catalogProfile -PageSource $readPage).Assessment
$intent = $paged.Plan()
$scan = $paged.Scan($intent)
$summary = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($scan)
$summary.Totals
$summary.Evaluation.Evidence.FamilyStatus
```

Expect three page calls and 20 User decisions. One account has an expiry finding and the other an explicit clear. The other 18 decisions lack policy evidence.

For split execution use `$evidence = $paged.Collect($intent)` followed by `$paged.Evaluate($intent, $evidence)`. Only collection calls the reader. Each fresh scan starts on the first page. Keep executable code outside profiles. The independently approved reader must honor scope, reader view, family, required facts and cancellation.

**Page limits.** Each request accepts up to 256 rows. A short page can have a continuation. Scan uses one collection ID and requires no population estimate.

| Profile setting | Behavior |
| --- | --- |
| Omit `MaximumPageAttempts` | Follow continuations to each family's terminal reply. `UsesAutomaticPaging()` is true. The issued plan shows zero for the omitted setting. |
| Specify `MaximumPageAttempts` | Use a positive 32-bit integer allowing at least one request per selected family. Explicit zero is invalid. A family stopped by this limit reports `PageAttemptLimitExceeded`. |

Both modes enforce cancellation, configured deadlines, repeated-cursor, consecutive-empty-page and memory limits. Without an independent roster, each family's cursor history has its own bound using the same effective byte limit as retained rows. A page that would overflow a public observation counter is refused with `ObservationCountExceeded`. Scan reconciles duplicates and policy conflicts before evaluation. Memory use grows with retained evidence and ordered results.

**Memory.** At the start of a paged collection, the scanner reserves up to one quarter of available headroom for its estimate. Windows checks available physical and commit memory. Modern .NET also checks the runtime allowance less managed heap usage. The lower available figure governs.

| Input | Estimated ceiling |
| --- | --- |
| Paged catalog with available memory information on a 64-bit host | The Plan ceiling defaults to 2,147,483,647 bytes. Set a smaller positive `MaximumRetainedBytes` to reduce it. |
| Direct array, 32-bit host or unavailable memory information | Up to 512 MiB, or the smaller configured limit |

Inspect `$scan.Evidence.RetainedByteLimit` and `$scan.Evidence.EstimatedBytes` for the effective budget and charges. These estimates exclude some host and transient allocations. When a whole page cannot fit, `FamilyStatus` reports `AllocationBudgetExhausted` and earlier admitted pages remain available. Also check for denials, incomplete continuations and exhausted attempts. A terminal page alone cannot establish complete population visibility. `Evaluation.Status` describes evaluation of admitted data. Check `PopulationCoverage` separately.

With independent population evidence, `EstimatedCollectionPeakBytes` tracks the collection reserve and `EstimatedResultBytes` tracks retained rows and result space. The higher estimate must fit. The collection peak includes a copied page even if the reader times out or returns the wrong receipt. Rejected rows do not enter the report. The independent identity index is needed during collection and released before flat decisions are built. Retaining a callback receipt does not retain its index or page.

For paged catalogs, an optional positive integer `CollectionDeadlineMilliseconds` in the catalog definition limits admission during each Scan or Collect. It starts with collection, before any reference call. The reference and page adapters can use the same remaining allowance through `$request.RemainingMilliseconds`. When time runs out, `DeadlineExceeded` identifies incomplete families. Earlier accepted rows remain available. The limit cannot interrupt a blocking adapter or bound the subsequent evaluation and reporting time.

Use `-PageCancellationToken` for cooperative cancellation. A synchronous reader must honor the token while it owns a call. This in-process interface does not start a managed worker, schedule a scan, retry a failed read, save state or authorize native access.

#### Check for missing rule contexts

One service can appear once for each combination of role, protocol and variant. Seeing the service proves nothing about a missing role. For example, two approved roles with three selected variants each require six results. Returning the first role twice or replacing the second with another role leaves three missing.

For checks with these additional dimensions, the trusted host can list the enabled configured check IDs in `PositionChecks` on the corresponding population binding. This identifies the checks covered by the reference. The profile still chooses rules and settings. The independent supplier includes the complete `PositionContexts` array when sealing the roster. Each entry binds a roster `SubjectId`, configured `CheckId`, integer `DefinitionVersion` 1 and a `Context` map containing only dimensions the profile does not already select. Use an explicit empty array only when the authority confirms there are no contexts. Never build this list from returned observations.

Inspect `Evaluation.PositionCoverage` by configured ID. Replays do not fill gaps. Check the reason and the expected, observed, matched, missing, unexpected and replayed counts alongside the family status. A missing or unusable reference leaves the expected count unknown for the affected check. Obtain a current reference for the same scope and reader before claiming coverage. Hidden subjects contribute to counts without gaining invented results. A complete set of positions can still include unknown decisions.

If inventory approval expires after planning, the affected check stays unknown. When approval has already expired at entry to reference validation, stale context values for that exact blocked check cannot invalidate an independently qualified peer. The Plan shows the initial field list. Each page request, including a continuation, drops fields needed only by checks whose inventory approval has expired. Fields still needed by an independent check remain available to that check. A later replay cannot revive an approval observed to have expired during collection. The reader must independently authorize each field before reading it.

An unlisted check has no independent position proof. For such checks the existing dimension gaps describe only contexts that were observed. Neither zero gaps nor a complete population proves that every applicable rule context was present.

#### Check population coverage

Answer three questions separately.

1. **Which identities were observed?** `PopulationCoverage` compares qualified encounters with the independent roster. An omitted object receives no invented result.
2. **Which rule positions were present?** [Position coverage](#check-for-missing-rule-contexts) can expose a gap even for an observed object.
3. **Which answers are supported?** `Status` describes the evaluation of admitted data. A complete population can still contain unknown decisions and findings. Earlier findings survive a later page denial.

For normalized input, a trusted host may bind an independent reference with `-PopulationBindings` and `-PopulationSource` alongside `-PageSource`. The binding maps each selected family to an approved `SourceId` and a separate `AuthorityId`. Before the first page read, the independent supplier seals its own snapshot for each bound family using the current collection ID, exact profile, family, scope, reader view, source, authority, cohort, validity interval and unique subject IDs. The page reader uses `ContinueFrom` and `CompleteFrom` with the source and cohort it observed. Keep the reference outside the reader, Plan and search filters.

For the [full profile](#scan-all-object-classes-and-review-findings-by-object), `$report.Evaluation.Plan.ActiveChecksFor('Group')` lists enabled checks, including those awaiting approval. An empty list means inventory only. A verified empty population can still have enabled checks. A dependency or exclusion marker cannot satisfy the Group family's own coverage requirement.

Inspect the reason and counts for each family in `$scan.Evidence.Population`.

| Measure | Meaning |
| --- | --- |
| `AdmittedRows` | Direct observations, including repeated positions. |
| `RepeatedRows` | Repeats, including contradictory ones. |
| `Observed` | Distinct identities with at least one qualified encounter. Unqualified rows alone cannot satisfy the reference. |
| `IdentityConflicts` | Disputes limit coverage and leave the disputed position unknown. |
| `Expected`, `Matched`, `Missing` and `Unexpected` | Compare identities to separate omission from replacement. Without a trusted reference these counts are unavailable. |

When the denominator is unknown, verify the reader, source, snapshot and scope. Supplied arrays and page callbacks without independent evidence stay Limited. Two callbacks alone cannot establish independence or visibility. Native directory coverage remains separately qualified.

#### Run the paged catalog in a managed worker

A trusted application can call `CatalogAnalyzer.CreateManagedWorker` with a profile, a managed page reader, an independent managed population reader and a binding for every selected family. Each reader must be a separate instance of a public sealed class with a public synchronous method matching its delegate. Use the existing paged interface for PowerShell script blocks. The application is responsible for approving the readers and their evidence sources.

Use the returned analyzer’s `Assessment` to create a Plan and call `Start` with that exact Plan. Keep the returned operation for `Status`, `Cancel` and `GetResult` on the same owner. Render the issued result with `Reports.ForCatalogScan`. Check population coverage separately from individual verdicts. Missing policy or membership authority leaves dependent checks Unknown. A membership assertion alone cannot qualify a Group or Default assignment. A page outside the approved source, observation period or collection cohort cannot supply the missing proof.

Use `Start(plan)` for serial evaluation. For a large catalog, the trusted host can request two evaluation tasks with `Start(plan, true)`. Both read the same sealed evidence. Collection and publication stay ordered. The worker uses serial evaluation when the extra 2 MiB reservation does not fit. Inspect `EvaluationScratchBytes` and `OverlappingBatches` on the result to distinguish a reservation from actual concurrency.

The worker uses the same process slot as the packaged scan worker. Cancellation stops further requests. A reader already in progress and its cancellation callbacks must finish before the slot can be reused. Check settlement before starting another scan. This interface supplies neither a directory connection nor a host-wide service.

#### Bind effective account policy to each page

If the trusted reader supplies policy assignments, set `PolicyAuthority` on the catalog profile before creating the analyzer. Its three required identifiers are `ForestId`, `DomainId` and `SourceId`. Use the paged route. The operator chooses the profile once. The reader supplies the applicable evidence for each subject. Do not put a subject list or individual assignments in the profile.

For each eligible row, the reader returns a `Policy` map with those identifiers, the request’s `CollectionId` and `RequestId`, the row’s `Family`, `SubjectId`, `EvidenceId`, `ScopeId` and `ReaderViewId`, and the observed interval in `ObservedFrom` and `ObservedThrough` as `DateTimeOffset` values inside the request. Explicitly attest `Visible`, `Eligible`, `CandidatesComplete`, `MembershipComplete` and `DefaultProven` as applicable. Each entry in `Candidates` supplies `Kind`, a nonempty GUID `PolicyId`, positive integer `Version` and `Precedence`, `Visible` and a `Values` map keyed by the requested normalized policy fields.

Supply one qualified `Constructed` result or a complete set of candidates. Direct assignments take priority over group assignments. Group resolution and domain default require closed membership. Ties require a matching independent `TieWinner` GUID. A default requires explicit proof. For an exact tier property, bind `parameters.exactTierProperty` and the row dimension to the same normalized property name. Bind a required fine-grained policy ID as a GUID in hyphenated form.

Inspect each decision’s `Policy` reference alongside its outcome. A missing, stale or incompatible association leaves dependent results unknown. Conflicting values from the same policy version invalidate the affected fields across admitted pages, even on repeated rows and losing candidates. A disputed rank makes a selection that depends on that ranking uncertain. Raw account flags remain separate. The trusted reader supplies normalized observations on the authorized pages. No extra policy lookup occurs. Native assignment, visibility and time qualification remain separate.

A proven domain default with a distinct identity cannot satisfy a required fine-grained assignment or supply that policy’s properties. On the direct paged route, the service assignment check flags this gap only for a confirmed manual service account that requires the assignment. Missing classification or insufficient policy evidence leaves the result unknown. The managed worker can use a qualified direct assignment or constructed result for `ServiceIdentity`. It currently verifies membership graphs only for `User`, so a service account’s default or group assignment stays unverified there.

#### Assess membership from authorized dependencies

Set `MembershipAuthority` to the same three source identifiers when the page reader supplies membership links. For privileged membership checks, set the same nonempty effective `Policy.PrivilegedSids` list on every enabled privilege rule. Include the approved built-in and domain identities where applicable. A threshold alone does not require a privileged set.

The `Membership` map uses the same request, subject, reader, time and visibility checks as policy evidence. Supply `PrimaryComplete`, `PrimaryId` (a GUID or explicit null), direct `Ranges` and dependency `Nodes`. Each group supplies `Id`, `Sid`, `Visible` and parent `Ranges`. Each range supplies `Start`, `Ids` and `Terminal`. A terminal empty range explicitly closes an empty list. The bounds are 4,096 groups, 8,192 ranges and 16,384 edges per observation.

Count only reachable, unambiguous groups. Across admitted pages, conflicting identifiers invalidate dependent paths. An independent path can still establish a role. A role depending entirely on a disputed group stays unknown. A negative result requires closure. Dependency groups remain outside assessed subjects unless independently selected. Missing proof triggers no extra lookup.

A non-null primary link counts toward the edge limit even if it also appears in a range. Count all supplied links for each visited group and the subject, including malformed or trailing segments. Only a contiguous range can establish additional membership. If the total exceeds the allowance, treat the membership evidence as unverified and keep independent checks available. When a request asks for both membership and policy, a group assignment or domain default requires both a complete membership graph and the policy reader’s `MembershipComplete` attestation. A qualified direct assignment or constructed result remains usable independently.

#### Create an independent domain profile

After loading the Class script or importing the packaged manifest, set `$PackageRoot` to the unpacked directory. This example uses one synthetic observation. Expect one finding and `Limited` population coverage.

```powershell
$catalogFile = Join-Path $PackageRoot 'profiles/Catalog-ResultantPolicy-01.psd1'
$catalog = Import-PowerShellDataFile -LiteralPath $catalogFile
$catalogProfile = New-ADAnalyzerDomainProfile -ProfileId 'contoso' -ScopeId 'contoso.invalid' -ReaderViewId 'audit' -Templates @(
    $catalog.Rules | Where-Object id -CEQ 'account.expiry.flag'
)
$assessment = (New-ADAnalyzer -CatalogProfile $catalogProfile).Assessment
$plan = $assessment.Plan()
$observation = @{
    Family = 'User'
    SubjectId = 'employee-1'
    EvidenceId = 'sample-1'
    ScopeId = 'contoso.invalid'
    ReaderViewId = 'audit'
    Qualified = $true
    Facts = @{
        acctType = 'personal'
        enabled = $true
        passwordNeverExpires = $true
    }
}
$result = $assessment.Scan($plan, @($observation))
[ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
```

Omit `-Templates` to load the packaged catalog, or supply your approved selection once. The C# equivalent after type loading is `[ADAnalyzer.Assessment.DomainProfile]::Create($id, $scope, $view, $templates)`. The starter deep-copies the rules. Edit the returned definition for that domain, then pass it to `New-ADAnalyzer -CatalogProfile` for each assessment. Each analyzer freezes its own copy. Existing profiles keep their previous values. The profile has no subject roster. Use the paged reader above for discovery.

New profiles start with a 15-character minimum, 24-password history, complexity, 1–90 days for password age and a check for never-expire exemptions. Lockout targets accept 1–6 attempts, a timed lockout of at least 30 minutes and a reset window of at least 30 minutes. Administrator-only unlock fails the timed requirement. Reliable inactivity is flagged from day 90 for enabled users and computers. Human administrators start with the human defaults. Manual service identities use 25 characters and a 365-day maximum. These are policy targets. Never supply a password.

Supply verified classification in `acctType` (`personal` for humans), `manualServiceIdentity` or `managedServiceIdentity`. Use Boolean service flags. Missing, malformed or contradictory classification evidence leaves dependent checks unknown. Supply elapsed password age in whole days. Equivalent 32-bit and 64-bit day counts give the same expiry warning. Bind `PolicyAuthority` and use the page contract above for effective settings. Inspect each decision's `SubjectId`, `Policy` and `EvidenceId`. A stored setting can fail while a user receives a stronger policy. The domain profile cannot establish effective policy from an unbound scalar.

Supply a user's `adminCount` as a nonnegative Int32 or an equivalent in-range Int64. Both widths identify the same value on replay. The privileged-membership check and stale-marker check still need their own evidence. The marker alone cannot establish current protection.

For the Domain quota check, supply `machineAccountQuota` as a nonnegative Int32 or an equivalent in-range Int64. The check compares it with the profile's exact `expectedQuota`. Missing or invalid values leave the answer unknown. Verify delegated join rights separately.

Keep approvals outside the profile. The trusted caller verifies the inventory independently before use. Set `DomainPolicy.DomainId` (initially the scope), `DomainPolicy.InventorySourceId` and positive integer `DomainPolicy.InventoryVersion`. Pass the separate map with `-ApprovedInventory`, or use `DomainProfile.WithInventory` as input to the C# catalog analyzer. The inventory must match `SourceId`, `Version`, `DomainId` and `ScopeId`, carry `Approved = $true`, an `ApprovalId` and a future `ExpiresUtc` as a DateTimeOffset. Its `Checks` map uses configured check IDs. Each entry supplies only the required external `Parameters` and `Bindings`, including approved identity and destination lists. A declaration or observed object cannot approve its own list. Missing, expired or mismatched approvals leave affected checks unknown. Inspect `Evaluation.BlockedChecks` on the report even when no subject was returned. If a required role mapping expires before evaluation or replay, the affected check also stays unknown. Independent checks continue.

Set `DomainPolicy.Roles` before creating the analyzer. Each role names a family, one selector and the configured checks it changes. Reusing the observation above, this explicit naming convention replaces its 90-day threshold with 45 days for matching accounts.

```powershell
$templates = [ADAnalyzer.Assessment.DomainProfile]::ReadTemplates((Join-Path $PackageRoot 'profiles/Catalog-ADEnvironment.json'))
$definition = New-ADAnalyzerDomainProfile -ProfileId 'roles' -ScopeId 'contoso.invalid' -ReaderViewId 'audit' -Templates @(
    $templates | Where-Object id -CEQ 'user.inactivity.logon'
)
$definition.DomainPolicy.Roles = @(
    @{
        Id = 'Support'
        Family = 'User'
        Selector = @{ NamePrefix = 'SUP-' }
        Overrides = @(
            @{ CheckId = 'user.inactivity.logon'; Parameter = 'Policy.UserInactivityDays'; Value = 45 }
        )
    }
)
$account = $observation.Clone()
$account.Facts = @{
    enabled = $true
    wellKnownSid = $false
    acctType = 'personal'
    'role.name' = 'SUP-example'
    'days.whenCreated' = 180
    'days.lastlogon' = 45
    'range.lastlogon' = 'known'
}
$service = (New-ADAnalyzer -CatalogProfile $definition).Assessment
$service.Scan($service.Plan(), @($account)).Decisions
```

There are no implicit prefixes. A qualified page supplies `role.name` for that selector or `role.attribute.department` for `@{ Attribute = 'department'; Equals = 'Support' }`. Supply a verified single value with the configured type. Strings use ordinal comparison ignoring case. An unknown selector produces a reason naming the role and missing evidence. The class default still applies to confirmed nonmatches.

For `@{ Ou = $true }` or `@{ Group = $true }`, map the role ID to the corresponding `Ou` or `Group` GUID in the independently approved inventory's `Roles`. Use the immediate parent `role.ouId`. With `MembershipAuthority`, user groups come from the sealed membership graph. Other families that require that graph remain unverified. Without this authority, the normalized input contract expects independently qualified `role.groupIds` and `role.groupsComplete`. Presence can be established on a partial list. Absence requires closure. The three user privilege checks require the graph and the approved SID set. For the foreign-member group check, supply the observed `groupSid` instead of a privileged flag.

Overrides apply to editable comparison targets, with a numeric bound or Boolean requirement. To require membership use `@{ CheckId = 'support.member'; Membership = 'Require'; Target = 'SupportGroup' }` and map `SupportGroup` to a group GUID in the same inventory. Use `Prohibit` for the inverse. All compatible matches apply. A 12- and a 14-character minimum together require at least 14. Contradictory requirements that could overlap reject the definition before acquisition, including opposing membership duties pointing to the same group. Correct the profile and create a new analyzer.

#### Managed credentials, OS support and exceptions

When selected in a new domain profile, the three service expiry warnings, service password age and both never-expire checks also apply to enabled managed service accounts. The warnings use the service password age setting. A verified rotation interval and approved readers do not suppress an explicit never-expire finding. Each configured check keeps its own result.

Run the independent domain profile example first to load the packaged types. The domain chooses the managed rotation interval. To add both managed checks, supply the required number of days to the domain profile constructor. This synthetic example uses 30 days. In C#, append the declarations from `DomainProfile.ManagedAccountChecks(30)` before calling `Create`.

```powershell
$computerCatalog = [ADAnalyzer.Assessment.DomainProfile]::ReadTemplates((Join-Path $PackageRoot 'profiles/Catalog-ADEnvironment.json'))
$managed = New-ADAnalyzerDomainProfile -ProfileId 'services' -ScopeId 'contoso.invalid' -ReaderViewId 'audit' -ManagedRotationDays 30 -Templates @(
    $computerCatalog | Where-Object id -CEQ 'computer.os.lifecycle'
)
$managed.DomainPolicy.InventorySourceId = 'domain-approvals'
$managed.DomainPolicy.InventoryVersion = 1
$inventory = @{
    Approved = $true
    ApprovalId = 'fixture-approval'
    SourceId = 'domain-approvals'
    DomainId = 'contoso.invalid'
    ScopeId = 'contoso.invalid'
    Version = 1
    ExpiresUtc = [DateTimeOffset]::UtcNow.AddDays(1)
    ManagedAccounts = @{ 'svc-1' = @('S-1-5-32-544') }
}
$api = (New-ADAnalyzer -CatalogProfile $managed -ApprovedInventory $inventory).Assessment
$sample = @{
    Family = 'User'
    ScopeId = 'contoso.invalid'
    ReaderViewId = 'audit'
    SubjectId = 'svc-1'
    EvidenceId = 'fixture-1'
    Qualified = $true
    Facts = @{
        managedServiceIdentity = $true
        managedRotationDays = 30
        managedReaderSids = @('S-1-5-32-544')
        managedReadersComplete = $true
    }
}
$api.Scan($api.Plan(), @($sample)).Decisions
```

The sample returns two scoped nonfindings. The computer lifecycle check remains blocked because the sample supplies no lifecycle catalog. The reader supplies the effective reader SIDs and evidence of complete visibility. A partial set or missing account approval cannot establish conformance. The interval checks configuration only. Never collect managed passwords.

For enabled computers, supply `operatingSystem.empty`, `operatingSystem.productId`, `operatingSystem.edition` and `operatingSystem.build`. Set the rule's `catalogVersion` to the approved version. The inventory's `Lifecycle` map contains `CatalogVersion` and `Entries` with unique `EntryId`, exact `ProductId`, `Edition`, `Build`, inclusive `StartUtc` and exclusive `EndUtc`. An unlisted build remains unknown. A confirmed end of support produces a finding.

Inspect `Evaluation.ActiveExceptions` alongside the original findings. An item links to the exact issued `Finding`. The approved inventory's optional `Exceptions` entries require `RuleId`, `DefinitionVersion`, configured `CheckId`, `Family`, `SubjectId`, matching `DomainId` and `ScopeId`, `Owner`, `Reason`, `Approved = $true`, `ApprovalId` and `ExpiresUtc`. Include the exact `Dimensions` map for a projected setting. For OS support use `Lifecycle.Extensions` with `CatalogVersion` and `EntryId` in place of rule ID, definition version, family and dimensions. Use DateTimeOffset values for time boundaries. Approvals expire no later than the inventory itself. If observations of the same computer point to different unsupported builds, the finding stays visible without an extension. Missing or ambiguous approvals never suppress findings. Keep owner and reason text appropriate for the report audience.

### Run a scan on the packaged worker

In the Windows manifest route, set `ADPS_LoadDefaultDrive=0` before import. Pass a native hashtable or ordered dictionary as `-WorkerProfile`. A single-check worker profile accepts at most 12 scalar fields, keys up to 32 characters, and strings up to 4,096 characters. This example reads the approved local profile file from the preceding Plan example as data and creates a worker-issued Plan.

```powershell
$env:ADPS_LoadDefaultDrive = '0'
Import-Module ./ADEnvironment.psd1
$workerProfile = Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath ('FileSystem::' + $profilePath)
$worker = (New-ADAnalyzer -UseScanWorker -WorkerProfile $workerProfile).Assessment
$workerPlan = $worker.Plan()
$workerPlan.UserRequest
```

The worker parameter set uses `-WorkerProfile`. Use `-ProfilePath` or `-DirectoryProfile` for the ordinary factory. On the portable Class route, use the [ordinary Plan](#plan-a-bounded-account-assessment).

Once the bounded read is approved, `$worker.Scan($workerPlan, $approvedReaderCredential)` emits provider diagnostics while the worker runs, then waits for cleanup and returns the typed result with the original Plan. The foreground information stream carries typed worker records, and the caller's information preference controls console display. PowerShell Stop ends the foreground wait. The worker retains ownership until any outstanding read and owned cleanup settle.

For background execution, use `$worker.Start($workerPlan, $approvedReaderCredential)` and retain the returned operation. On the same analyzer, `Status(operation)` reports the phase, directory handoffs, result availability, and cleanup state. `GetAvailableResult(operation)` returns the published typed result or null immediately. `GetResult(operation)` waits for the terminal outcome. `Cancel(operation)` prevents subsequent application-controlled reads when accepted. An in-flight provider call can still finish, and a published result remains available during cleanup.

The process admits one worker scan at a time. The slot remains charged until resource settlement, including while cleanup is held or pending. From the owning caller, `Shutdown(operation, timeout)` requests cancellation when work is still active and waits up to the supplied `TimeSpan` from zero through 30 seconds. Check `Settled` after it returns. Dispose the operation only after settlement. A worker callback cannot wait on or dispose its own operation. An available result describes the observed evidence even if cleanup remains unsettled.

### Coordinate scans on a shared Windows host

For a provisioned synthetic client, go straight to [foreground scans](#run-a-shared-foreground-scan-on-the-synthetic-host), [saved reports](#read-a-shared-report) or the [owner-only pilot](#run-the-owner-only-foreground-pilot). This section describes the trusted broker host.

#### Register the coordinator

Run the coordinator from a trusted operator process under a dedicated Windows identity. An administrator provisions the fixed local NTFS path returned by `[ADAnalyzer.Assessment.ScanCoordinator]::StoragePath` with a protected owner-only ACL granting full control to that identity. Keep this directory and use the same coordinator identity across operational restarts. The journal contains operation identity and status only. Provider credentials and checkpoint evidence stay with their existing owners.

In the coordinator process, set `ADPS_LoadDefaultDrive` to `0` before importing the manifest. Build a packaged worker with an independently approved profile and reader, and independently select each permitted Windows operator SID and route ID. Initialize the new protected directory once, then start the listener.

```powershell
$env:ADPS_LoadDefaultDrive = '0'
Import-Module $manifest
$assessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $approvedProfile).Assessment
$plan = $assessment.Plan()
[ADAnalyzer.Assessment.ScanCoordinator]::InitializeStorage()
$coordinator = [ADAnalyzer.Assessment.ScanCoordinator]::new()
$coordinator.RegisterScan($approvedRouteId, $approvedOperatorSid, $assessment, $plan, $approvedReaderCredential)
$coordinator.StartListening()
```

Keep the trusted process running while users work. Register every approved route before starting the listener. A checkpoint route uses `RegisterCheckpoint(route, operatorSid, assessment, plan, checkpointRequestId, storage, resume, credential)`. It binds the exact protected store and original checkpoint request owned by the coordinator identity. Use a new coordinator request ID for each separately approved step. An explicit Resume route uses the same original checkpoint request ID and store. A checkpoint with a settled step can wait for a later Resume without holding machine capacity.

From an approved operator process, load the Class entry and independently select the coordinator's Windows SID. This client needs no directory credential.

```powershell
. (Join-Path $packageRoot 'bin/ADAnalyzer.ps1')
Initialize-ADAnalyzerAssessmentTypes
$client = [ADAnalyzer.Assessment.ScanCoordinatorClient]::new($approvedCoordinatorSid)
$progress = $client.Start($approvedRouteId, $approvedRequestId)
$progress = $client.Status($approvedRequestId)
$progress = $client.Cancel($approvedRequestId)
```

Only one coordinated scan or checkpoint step can run at a time across Windows operators and stores. A competing start receives Busy before opening a store or invoking a provider. Cancel and client exit preserve that charge until the worker confirms settlement and the coordinator records it durably. Repeating the same request reads its reserved or terminal state. A broker restart keeps unresolved work charged and makes no new dispatch for it. Ordinary and scheduling-enabled journals retain up to 16,384 terminal receipts and refuse new work when full. Preserve an unresolved journal for investigation. Broker-owned output can be read through `GetScanResult` or `GetCheckpointProgress` for the latest settled operation. Dispose the coordinator only after its locally owned work settles.

#### Choose the journal mode

For a **new manual-only journal**, the broker can call `InitializeIssuedStorage()` in place of `InitializeStorage()`. This choice requires fresh storage. It cannot convert an existing journal or accept scheduled work. Preserve existing stores, including unresolved reservations, under their original owner.

With that journal, call `StartNew(routeId, recordId)` on the client. The callback must retain the offered request ID before returning. Throw from the callback if recording fails. Only confirmation on that same authenticated connection can start the scan. If the reply is lost, use `Status` with the retained ID. Never resubmit a scan on the strength of `Unknown`. An ID can have been retired. The original `Start` method can look up a retained request in this mode but cannot create one.

The journal keeps the current batch and the preceding completed batch of 8,192 receipts. A new request at a full boundary returns `Busy` without an ID while the broker makes room. The broker keeps its lease and accepts no scan during cleanup. Receipt queries may return `Unavailable`. After cleanup, explicitly submit new work. If cleanup fails, preserve the journal, resolve the storage problem and reopen with the same identity. Recovery finishes the recorded transition without repeating a scan. This process does not remove saved reports.

**Restricted manual scans.** A trusted host can use `ScanCoordinator.InitializeRestrictedStorage()` for a fresh journal and `ScanCoordinator.CreateRestricted` for the approved profile revision. Register each route for its original operator. The host must supply a responsive managed reader that independently checks the approved scope and revision and returns the current, complete direct membership of local Administrators. The package does not provide that service.

For a private `Cancel`, the broker waits up to five seconds for each authorization check, including the separate check before disclosing the reply. A stalled check counts toward the broker's limit of five concurrent cancellation checks until the reader returns. Other private operations can still occupy a listener until their reader returns. If `Cancel` times out or disclosure is denied, use `Status` with the original request ID to see whether cancellation took effect. If shutdown times out, keep the coordinator and retry disposal after the reader returns.

Use `StartNew` and retain the offered ID as above. The broker rechecks permission before worker reads begin, on controls and before disclosing a reply. A denied reply can follow a successful start. After access is restored, use `Status` with the original ID. Never submit a replacement to recover a missing reply. Keep the restricted journal with its matching broker. It cannot convert prior journals, share another operator's records, resume private checkpoints or run scheduled work.

For an approved catalog route, the restricted broker can call `RegisterCatalog` before listening. Supply the operator SID, definition, page and population readers and approved bindings. Registration freezes the inputs without reading the population. A new approval revision is required when the profile or scope changes, even if someone later restores the same settings.

#### Manage shared profiles and approvals

**Shared catalog controls for a trusted fixture host.** Use a separate restricted coordinator with one `RegisterSharedCatalog` route. Give it a route ID, a bounded list of eligible Windows client SIDs, a distinct approved directory reader SID, the definition, both readers and the approved bindings. The list sets pipe access only. The host must independently approve the profile revision, scope, reader and registration intent and supply a fresh complete direct roster for `S-1-5-32-544`. Keep the owner-only route if that authority is unavailable. Changing the client list requires a listener restart. Removing approval takes effect on the next authorization check.

Before registration, build `CatalogApproval` from the trusted host's separately approved broker SID, route ID, revision, reader SID, profile definition and source bindings. In the `CreateRestricted` callback, select the current approval and call its `Bind` method with the issued request and a fresh direct roster. Return no grant when approval is unavailable. Use `GetApprovedIntent` only to inspect the registration. Copying that value into the approval would let a registration confirm itself.

For editable profiles, prepare the ordered revisions with `CatalogApproval.Prepare`. Give restored content a new revision ID. Keep the approved definitions across restarts and initialize an empty broker-private history once with `InitializeProfileEdits`. The trusted host must also keep the current selection independently of that directory. Losing the last edit can otherwise leave an older copy that still looks valid.

Before listening, register the selected revision and call `EnableProfileEdits(store, editions, authority)` on every startup. The two-argument call cannot authorize an editable profile. Supply a `ProfileAuthority` with two methods on the same managed host. The read method returns the independently approved current selection. The advance method must atomically verify the expected predecessor and the approved next selection using `MatchesSelection`, durably record the change and confirm only the winning edit. Never derive either answer from local history or the client's request. The synthetic host demonstrates this contract. A production authority with independent storage still needs qualification.

Confirmation is automatic at startup, admission and dispatch. If the host cannot confirm the exact profile, revision, broker, route, reader and settings, the broker blocks new work. An authorized client calls `SelectProfileRevision` with the route ID, expected revision and proposed next revision. Authorize `EditCurrent` and `EditNext` independently against the approved definitions and current membership. After an edit, let existing work settle, restart on the confirmed revision and launch a fresh command.

If confirmation fails or a reply is lost, preserve both records. Use `ReadSelectedProfileRevision` only to inspect local history. Compare it with the independent approval and resolve any disagreement with the approving administrator before restarting. Never retry an edit automatically or switch to a fixed profile to bypass a refusal.

A currently approved peer can use `StatusWithCleanup`, `Cancel` and `ReadSummary` for this shared route. The original operator remains on the receipt. An expired authorization wait denies that request. Each shared lookup has a one-second limit and continues to count against the five concurrent lookups until it returns. At most three lookups can require independent profile confirmation at once. This leaves two slots available for other requests, including status and cancellation, if the profile authority stalls. Controls still require a responsive operator roster. If shutdown times out, retain the coordinator and retry disposal after the reader recovers. This controlled route uses synthetic membership evidence. It grants no access to raw storage or private Resume and does not qualify native group lookup, elevation behavior or a managed installation. The owner-only foreground pilot stays separate.

The listener admits one shared registration and up to 64 distinct operator SIDs. Recheck direct membership on each request. To add an operator or switch profiles, drain active work, finish disposing the listener, then register the authorized profile and complete roster on the same host store. A 65th entry prevents registration.

#### Check earlier requests

For a settled request from an earlier revision of the same profile, `Status` and `StatusWithCleanup` can return the terminal state while the receipt is retained. This requires current authorization and fresh `ReceiptStatus` and `ReceiptDisclose` grants bound to the original approval in the protected history. A different profile cannot read that receipt. This lookup does not restore a report, restart a scan or authorize cancellation.

Use matching client and broker packages. A catalog page or population read can be outstanding while the raw directory attempt count is zero. The trusted broker can inspect the exact request with `GetCatalogProgress` and `GetCatalogResult` while it is active or the most recently settled operation. A failed cancellation notification is visible in the broker's progress. A retained receipt after restart does not restore a result.

The registered owner can use `ReadSummary(routeId, requestId)` on a matching client to recover counts after a later scan replaces the full result. Check both `EvaluationStatus` and `PopulationCoverage`. All observed checks may have answers even when expected objects were missing. A summary can appear before the broker records completion. Use `StatusWithCleanup` to check settlement.

The broker keeps these counts in memory within the same two request batches. They can be unavailable during turnover, after retirement or restart, or when approval is missing. A missing summary does not mean there were no findings. Recheck the original ID and never restart a scan automatically. Saved reports have their own retention policy.

**Keep a report in broker memory.** On the synthetic Windows host, the trusted broker can call `EnableCatalogCapture(routeId, maximumBytes)` for one registered catalog before listening. Only allow `Capture` and `Disclose` for an authorized issuer. The broker records the completed evaluation, including Limited coverage, before releasing the scan slot. Capture alone writes no report file.

Use `GetCatalogCapture(routeId, revision, requestId)` before a later operation settles. A missing capture can mean the operation produced no final answer or another operation has replaced it. Check the scan and capture separately. Only `Captured` supplies a report. `CaptureRefused`, `CaptureLimitExceeded` and `CaptureFailed` leave the assessment outcome intact. Never repeat the scan automatically.

The broker can retain the returned report and call `Read()` to inspect the original check positions, reasons, references and gaps. Dispose the XML reader after use. Reading does not refresh facts or reevaluate rules. Keep this object inside the trusted broker. It can outlive the latest-result slot. The in-memory pilot reserves the requested buffer, up to 16 MiB per capture. Retaining earlier reports increases memory use. Broker restart loses these reports.

#### Confirm cleanup and settlement

To inspect live worker cleanup, the request owner can call `$client.StatusWithCleanup($approvedRequestId)`. Its `CleanupState` can be `NotStarted`, `Running`, `Pending` or `Complete`. Its `ReadOutstanding` flag stays true from an admitted worker read until its callback returns or throws, including while cancellation is pending. A blank value means there is no live observation. The flag describes the local callback only. It cannot confirm that a remote system has stopped. A worker with pending cleanup can still have a result. Even after cleanup completes, wait for `Settled` to confirm durable completion. A client on an older broker may receive `Denied` for this request. Never start another scan to recover a missing status.

Coordinator disposal waits up to six seconds for the coordination lock and shutdown work together. After a timeout, preserve the coordinator and its storage. Resolve the delay, then retry disposal on the same instance. A timeout does not confirm release of the slot or the storage lease.

If the journal fails during an active scan, the owner can still check progress or request cancellation while the coordinator holds the original worker. `Unresolved` means the host cannot confirm durable settlement. Check `CancellationRequested` to see whether the worker received the request. A true `ResultAvailable` means the broker has a local result, even if the journal could not record completion. Neither flag frees the slot. After a broker restart, an unresolved reservation without a worker has no current attempt count. Preserve the journal and investigate before starting another scan.

While the coordinator records a finished scan, the owner can still call Status, Cancel or Start with the same request. The result stays available to the broker. Cancellation cannot withdraw an issued result. Wait for a settled status before disposal. Another start receives `Busy`. Other receipt lookups may temporarily return `Unavailable` or, for scheduled requests, `Unresolved`. Check the original request again after settlement.

A slow lookup of an older receipt or one client holding an incomplete request leaves other connections available for the active owner. Use `Status` or `Cancel` with the original request ID. The broker can read an issued result without waiting for that lookup. If the journal is busy, unrelated lookups can return `Unavailable` and competing starts can return `Busy` or `Unavailable`. Four simultaneous connections can occupy the listener until an operation completes or times out. A connection timeout leaves the outcome uncertain. Check the original ID before attempting any new work.

The supported managed configuration directs operators through the coordinator and keeps provider credentials with the broker. Existing direct, standalone and legacy routes have their own supported behavior. Native AD and physical SYSVOL settlement, service installation and production credentials require separate qualification.

#### Track a scheduled occurrence

An already running coordinator also offers a broker-owned entry for one scheduled scan occurrence. The trusted broker supplies an independently approved ordinary scan route, stable occurrence GUID, and nominal UTC due time. Reissue the same selection after a lost response or broker restart. Each occurrence has one fixed deadline four hours after its due time.

Enable scheduling once on the approved journal before using that entry. Settle and stop the current coordinator before calling `[ADAnalyzer.Assessment.ScanCoordinator]::EnableScheduledStorage()` under its originating Windows identity. The same call resumes an interrupted transition after exclusive ownership and existing work are checked again. Ordinary storage does not enable scheduling. A transitioned journal requires the scheduling-aware broker generation, which continues to read earlier ordinary receipts. Preserve the protected journal during a package rollback.

```powershell
$occurrence = [ADAnalyzer.Assessment.ScheduledScanApproval]::new(
    $approvedRouteId, $approvedOccurrenceId, $approvedDueUtc
)
$queued = $coordinator.QueueScheduledScan($occurrence)
$status = $coordinator.GetScheduledScanStatus($occurrence)
$progress = $coordinator.AdvanceScheduledScan($occurrence)
```

Queue records the occurrence without starting provider work. Advance checks the same approved route and the time when it acquires the shared slot. It records that UTC admission before the worker starts. The four-hour limit applies to waiting for the slot. A scan that acquired it in time can continue through durable admission and settlement after the deadline. Advance or a later eligible ordinary Start records `Skipped` if the waiter expires before acquisition. An unresolved admitted occurrence stays charged through broker restart. Status reads the stored disposition without starting a scan or expiring a pending occurrence. The broker must keep a trusted UTC clock across restart. This API requires an explicit broker invocation and does not register a Windows task or service. Use one qualified broker generation for the protected journal.

The trusted broker can call `$coordinator.CancelScheduledScan($occurrence)` for an exact occurrence it is running. The cancellation request leaves the slot charged through worker cleanup and durable settlement. A pending occurrence keeps its original deadline, and a settled occurrence returns its recorded disposition.

### Run a shared foreground scan on the synthetic host

Use a fresh Windows shell in the unpacked client directory. The broker and client must use the same package. The fixture host registers one shared catalog, calls `EnableSharedForeground` for that route before listening and provisions the returned binding as `ADAnalyzer.foreground` beside `bin`. The host controls the profile, scope, reader and approval revision. Refresh the binding on upgrade. Never derive it from an untrusted profile.

Choose the command for your shell and desired output. Each command requests a scan.

```text
powershell.exe -NoProfile -NonInteractive -File ".\bin\Invoke-ADAnalyzerForeground.ps1" -Shared -Verbose -Profile synthetic
pwsh.exe -NoProfile -NonInteractive -File ".\bin\Invoke-ADAnalyzerForeground.ps1" -Shared -Verbose -Profile synthetic -Detail -FailOn Review
```

With `-Shared -Detail`, match the profile revision and collection ID to the scan. Population counts distinguish expected objects from the ones observed. A decision names its check, outcome and evidence. An `InventoryRow` records one position in a family with no enabled checks. Several positions can belong to the same object and share an evidence reference. For dimensional observations, `InventoryPosition` gives the one-based row number within this collection's inventory output. Use it only within that collection. Inventory rows carry no verdict. A disputed, unqualified or unbound position withholds its subject and evidence reference.

#### Confirm the start and handle interruptions

The broker checks approval and requires a fresh acknowledgment from the connected client before reserving the scan.

| What you see | What to do |
| --- | --- |
| `RecoveryId` | Keep the offered ID. Only a matching `ScanId` confirms launch. If the client loses confirmation after accepting the offer, it attempts one status check. For any uncertainty, ask the broker operator to check `StatusWithCleanup` with the original ID. Do not resubmit. |
| Busy or exit 4 | One waiter can attach. The default wait is 30 minutes (1,800 seconds). `-WaitSeconds 0` returns Busy immediately if occupied. |
| Revision changed while waiting | Review the new profile and run a fresh command after the refusal. Even restored contents under a new approval revision require a new command. |
| `Cancelled before confirmation.` and exit 5 | The client withdrew before confirming the start. |
| Cancellation before decisions were issued | Exit 5 follows settlement. All selected families remain unassessed even if a page arrived. In `-Detail` each `Unassessed` line gives a family and active check count. Zero means inventory only. |
| Ctrl+C during detail output or a closed output consumer | Display stops with exit 1. The issued result survives. Ctrl+C takes effect at the next line boundary, so a stalled write must return first. Check the original ID. |

Closing an attached foreground terminal requests cancellation. Losing approval ends that operator's access. An approved peer can still monitor and cancel the exact scan. See [foreground exit codes and thresholds](#run-the-owner-only-foreground-pilot). The synthetic host uses two disposable Windows clients. Managed membership, production installation and private recovery require separate qualification.

#### Save a shared report

On a synthetic Windows host where the broker has approved a private report store for this profile, add `-Save` to a shared command. Without this option the command leaves no saved report. The owner-only pilot cannot save a shared report.

```powershell
pwsh.exe -NoProfile -NonInteractive -File ".\bin\Invoke-ADAnalyzerForeground.ps1" -Shared -Profile synthetic -Detail -Save
```

Match the ID on `Save=Published` to the confirmed scan ID. Keep it even on failure. A published report can have Limited coverage (exit 2). A failed save takes precedence over coverage and severity (exit 1). A display error can also cause exit 1 after publication.

For a missing or uncertain receipt, the trusted broker can call `ReconcileReport(requestId)`. Check both the publication outcome and the current file state. `Published/OriginalBytes` confirms the original content. A missing, changed or unverified file cannot support that claim. Reconciliation can repair settlement metadata and does not start a scan or grant report access.

**Broker setup.** Choose a private directory owned by the broker, separate from the journal at `ScanCoordinator.StoragePath`. Compare `InspectReportStore` with the independently approved store identity. After registering the shared route and before listening, call `EnableReportStore` with the store, approved identity, stable profile partition ID, approval and two positive byte limits. Keep the partition ID across revisions. Separate profiles need separate IDs even if their names match.

Both limits must have room for a new report. A refusal preserves earlier reports.

* The host limit counts saved catalog bytes across the store. Leave separate space for recovery metadata and Windows.
* The profile limit counts that partition across revisions and cannot exceed the host limit.
* Cancellation before any issued decision leaves no report to publish.

Shared Save uses the existing report format when the report fits in the capture buffer. Above 16 MiB, or a smaller configured capture limit, the broker streams XML and an object index into one protected file. The whole file, including the index, counts toward both disk limits. An in-memory capture can return `CaptureLimitExceeded` while the separate Save succeeds. This workflow is for the synthetic Windows host. Production storage requires separate qualification.

Retention starts at scan completion and defaults to 30 days. The host can set a positive whole-day override with `retentionDays` on `EnableReportStore`. Changing the period affects new reports only. At expiry the broker stops disclosure. It attempts to remove expired reports from the active partition at startup, hourly and when an expired reader closes. Active scans, profile changes and held files can delay removal. Stored reports still count toward both limits. The broker preserves unresolved records and reports without verified expiry or settlement. Reconcile the original request while its terminal journal receipt is available.

#### Start a shared scan in the background

On a host that approves background operation, include both `-Background` and `-Save` with `-Shared`. Keep the terminal open until the command exits. The same slot wait applies. Only foreground launches accept `-Detail` and `-FailOn`.

```text
pwsh.exe -NoProfile -NonInteractive -File ".\bin\Invoke-ADAnalyzerForeground.ps1" -Shared -Profile synthetic -Background -Save
```

Exit 0 with a matching `ScanId` confirms launch. The broker continues after the terminal closes. Check status and cleanup by that ID before reading the report. A scan can fail or be cancelled after launch, and a successful scan can still fail to save. The broker keeps the slot until settlement.

If only `RecoveryId` appears, follow the [lost-reply procedure](#confirm-the-start-and-handle-interruptions). An approved peer can check or cancel running work.

### Read a shared report

In a fresh Windows shell, use the registered profile and the exact confirmed scan ID. Replace the example ID with yours. Use `-Report` separately from launch, wait and save options.

```text
pwsh.exe -NoProfile -NonInteractive -File ".\bin\Invoke-ADAnalyzerForeground.ps1" -Shared -Profile synthetic -Report 12345678-1234-4321-9876-123456789abc
```

To inspect one object, supply both `-Family` and `-Subject`. Use the original identifiers with exact spelling and case. This example selects user `u1`.

```text
pwsh.exe -NoProfile -NonInteractive -File ".\bin\Invoke-ADAnalyzerForeground.ps1" -Shared -Profile synthetic -Report 12345678-1234-4321-9876-123456789abc -Family User -Subject u1
```

Use a separate command for each read. The broker checks access before and during transfer. After a profile edit it also requires approval for the original revision. When the slot is available, an unknown family and subject pair returns exit 1 without disclosing the report.

If another reader holds the slot, a second approved reader receives `Saved report reader busy.` on stderr and exit 4. The broker allows three seconds after receiving the header and identifying the caller, including the current access check. This limit excludes client startup and connection time. It is separate from the scan admission wait. If it cannot confirm access or respond in time, the read is unavailable. A busy reply does not confirm that the report or object exists. It never starts a scan or retries. Request the same ID again after the first reader finishes.

**Confirm transfer.** Require exit 0 and a final `ReportTransfer=Complete` line with the same request ID. On exit 1 the report was unavailable or transfer stopped. Discard incomplete output. Check the registration and permissions before requesting that ID again.

**Read coverage separately.** The header describes the whole catalog. Original coverage can still be Limited. The selected object and child rows keep their original index numbers. For indexed reports, the broker verifies the digest of the entire pinned file before selecting rows from that file. Large reports can take time to open. Both commands display recorded answers with no new scan or rule evaluation.

### Run the owner-only foreground pilot

Use a fresh Windows shell with the unpacked client and a running synthetic broker. The disposable host registers one approved catalog for one Windows account. The command cannot provision the host. It accepts no server, credentials, inventory, report destination or live directory options.

From the client root in PowerShell or cmd.exe, use the executable for the installed engine. In the hosted fixture the profile is `synthetic`.

```text
pwsh.exe -NoProfile -NonInteractive -File ".\bin\Invoke-ADAnalyzerForeground.ps1" -Profile synthetic
powershell.exe -NoProfile -NonInteractive -File ".\bin\Invoke-ADAnalyzerForeground.ps1" -Profile synthetic -Detail -FailOn Review
```

The first command prints coverage, evaluation status, severity counts and up to ten affected objects in issue order. The second includes all issued checks, evidence references, reasons, gaps and active exception annotations. A missing reference appears as `~missing`. Escaped characters use `~` followed by four hexadecimal digits. Treat terminal output as private.

Use `-Verbose` to see when the foreground client has loaded and whether it encountered an access denial or invalid data. A loaded client still needs authorization.

The broker allows one active scan and one attached waiter. The default slot wait is 1,800 seconds. Set `-WaitSeconds 0` for an immediate decision. A profile or approval change requires a fresh selection. The command prints the offered request ID before confirming the start. Keep that ID. For a lost reply, use the original owner's `StatusWithCleanup` with that ID. Never assume the work failed to start.

Ctrl+C requests cancellation. Losing the foreground client also requests cancellation. Work retains its slot through cleanup and durable settlement. A cancelled run before evaluation has no verified decisions to display. An already issued result cannot be withdrawn. The pilot does not save reports, run in the background, grant group access or resume private checkpoints.

#### Interpret foreground exit codes

| Exit | Meaning |
| --- | --- |
| 0 | Complete, including findings by default |
| 1 | Refusal, error, unresolved settlement or an unranked finding with a requested threshold |
| 2 | Limited population or evaluation, including inventory-only results |
| 3 | Complete and at least one finding met `-FailOn` |
| 4 | Busy or slot wait expired |
| 5 | Cancelled |

The pilot ranks `Review`, `Low`, `Medium`, `High` and `Critical` in ascending order. Annotated findings remain visible and count toward the threshold. Limited coverage takes priority. For the fixture's one complete Review finding the examples return 0 and 3 respectively.

**Fixture host setup.** Use a fresh restricted journal under a separate Windows account. Call `RegisterCatalog` with the authorized synthetic page and inventory readers. Before listening, call `EnableForegroundPilot(routeId)` once. Provision its exact bytes as `ADAnalyzer.pilot` beside the client's `bin` directory in a host-controlled location the operator can read but cannot edit. Refresh the binding after broker restart. Only the registered route owner can use it and current independent approval is required. This opt-in adds two listener instances. See `Test-ForegroundPilot` in `tests/PackagedScanCoordinatorFixture.ps1` for the disposable setup. The package does not install a service or qualify current Windows group membership.

### Check two settings for one approved account

Use the explicit account-pair route when one approved account read should check disabled state and next-logon password change together. Supply two exact named-user profiles for the same GUID, source, OU, reader and reader view. Set their RuleId values to ACCOUNT.DISABLED_STATE and ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING. An independent read approval supplies both exact profiles, its validity window and the maximum read duration.

```powershell
$arguments = @{
    DisabledProfile = $approvedDisabledProfile
    NextLogonProfile = $approvedNextLogonProfile
    DirectoryReadApproval = $approvedAccountPairRead
}
$pair = New-ADAnalyzerAccountReadPair @arguments
$pairPlan = $pair.Plan()
$decisions = $pair.Scan($pairPlan, $approvedReaderCredential)
```

Plan is inert. Scan admits the approved source identity lookup and at most one account page. Each rule receives the same observed capture and issues its own decision and evidence identity. Limited visibility and missing decisive data stay visible in the affected result. This route shares capacity with the scan worker in the process. The native approved reader still requires separate qualification.

The Disabled and NextLogon results can each be prepared as their own evidence artifact. Select the exact ID, version and digest when opening a recorded result. The next-logon report displays the recorded decision and its uncertainty.

### Prepare a same-host checkpoint

The Windows worker can admit a durable checkpoint for a selected Plan and logical request ID. Supply an existing dedicated local NTFS directory provisioned for the originating Windows identity. Keep the directory under that operator's custody. The packaged worker opens and verifies the directory when asked to admit a checkpoint.

```powershell
$checkpointStorage = [ADAnalyzer.Assessment.CheckpointProfile]::new($approvedCheckpointDirectory)
$receipt = $worker.Checkpoint($workerPlan, $approvedRequestId, $checkpointStorage)
$receipt.RunId
```

Save the request ID from the approved operation so you can retrieve the same receipt in a fresh process with the same Windows identity, checkpoint directory, and Plan settings. A different intent under that request ID is refused. The receipt records an undispatched admission. The checkpoint does not contain credentials or directory results.

### Resume a bounded checkpoint scan

Use the Windows manifest worker with an exact named disabled-state account profile. Supply a second distinct account profile for the same selected source, OU and reader. Obtain a separate current read approval for each profile. PlanCheckpoint freezes the ordered requests without reading the directory or checkpoint store.

```powershell
$manifest = Join-Path $packageRoot 'ADEnvironment.psd1'
$env:ADPS_LoadDefaultDrive = '0'
Import-Module $manifest
$worker = (New-ADAnalyzer -UseScanWorker -WorkerProfile $firstAccountProfile).Assessment
$plan = $worker.PlanCheckpoint($firstReadApproval, $secondAccountProfile, $secondReadApproval)
$storage = [ADAnalyzer.Assessment.CheckpointProfile]::new($approvedCheckpointDirectory)

$first = $worker.StartCheckpoint($plan, $approvedRequestId, $storage, $approvedReaderCredential)
$firstProgress = $worker.GetCheckpointResult($first)
$first.Dispose()
```

A successful first step has one committed subject result and one pending subject. Keep the selected directory, profiles and request ID. In a fresh process under the originating Windows identity, recreate the worker and exact plan, use a current approval for the pending subject, and select the same protected local store. ReadCheckpoint inspects committed progress without dispatching a directory request.

```powershell
$recorded = $worker.ReadCheckpoint($plan, $approvedRequestId, $storage)
$second = $worker.Resume($plan, $approvedRequestId, $storage, $approvedReaderCredential)
$result = $worker.GetCheckpointResult($second)
$second.Dispose()
```

CheckpointStatus and CancelCheckpoint act on the process-local worker operation. LastCommittedProgress returns the latest published checkpoint from that operation while it is running. A worker that has not settled can still hold its slot. The approved store refuses another run while it owns unfinished work. An interrupted handoff with no committed result remains unresolved and is not automatically sent again. A recovered result keeps its original evidence binding and may carry Limited coverage. Native provider visibility and capacity are qualified separately.

A finished checkpoint reaches its access and retirement cutoff 30 UTC days after its confirmed finish. The application refuses new preparation and readback of a fully authenticated settled checkpoint at that cutoff. Recovery readback remains available when the run retains its claim or the retention record cannot be confirmed. Access checks depend on the Windows host's UTC clock. They do not modify the store or revoke copies already issued.

A later eligible Start or Resume in the same protected store checks a bounded batch of retirement receipts. A protected cursor resumes after the last examined receipt and wraps through the store. A maintenance pass reads directory names once and limits how many receipts it authenticates and retires. The store verifies any active claim against its admission and preserves that run. An unverified active claim pauses maintenance. Idle stores retain bytes until an eligible operation returns. An interrupted cleanup keeps its receipt and continues on a later maintenance opportunity. The store preserves unfinished runs and existing journals without a qualified retirement receipt. Inspection and worker status are read-only.

To report one retained disabled-state observation from a finished checkpoint, independently select the request, run, subject and recorded evaluation IDs. Use the original Windows identity, exact local store and recreated worker Plan.

```powershell
$prepared = $worker.PrepareCheckpointEvidence(
    $plan, $approvedRequestId, $storage, $approvedRunId, $approvedSubjectGuid,
    $approvedEvaluationId, $artifactId, $artifactVersion
)
```

Preparation checks the protected completion while holding the store and returns the original recorded decision as in-memory report bytes. It performs no directory acquisition or publication. A selected row without verified reader visibility remains Unknown and Limited. The route requires a recordable account observation and refuses an unfinished run or a store with an outstanding claim. Obtain separate Save approval for the exact returned digest and destination before publishing. A later recorded report requires its independently approved artifact selection.

### Recover two approved password expiry checks

For the Windows checkpoint worker, use the same `ACCOUNT.PASSWORD_NEVER_EXPIRES` profile for both accounts. Supply two independently approved subject GUIDs and one approved observation cohort. Keep the subject order, profile, source, reader and cohort unchanged on restart. Each approval definition contains the profile, its read window and the maximum read duration.

```powershell
$worker = (New-ADAnalyzer -UseScanWorker -WorkerProfile $expiryProfile).Assessment
$first = [ADAnalyzer.Assessment.DirectoryReadApproval]::ForCheckpoint(
    $firstDefinition, $firstSubject, $cohort)
$second = [ADAnalyzer.Assessment.DirectoryReadApproval]::ForCheckpoint(
    $secondDefinition, $secondSubject, $cohort)
$plan = $worker.PlanCheckpoint($first, $expiryProfile, $second)
```

Use the same StartCheckpoint, ReadCheckpoint and explicit Resume steps above. A fresh read approval for unfinished work does not change the earlier observation. The ordinary expiry Plan still selects a population. This checkpoint binds exactly two subjects and uses a separate record format. Keep a compatible reader available for unfinished work.

Read the recorded result from `$recorded.Completed[0].Result` after the first step. Calling `$recorded.Completed[0].Evaluate()` explicitly evaluates the committed expiry facts again without a directory read. Missing facts prevent reevaluation. A successful directory call alone cannot prove visibility. The native reader leaves those results Limited and Unknown without independent visibility evidence. A checkpoint receipt is not a saved report.

### Resume a bounded Users and Computers assessment on Windows

Use the packaged Command worker with an approved private checkpoint directory, the initiating Windows identity and an independently approved inventory for each family. This controlled route commits one terminal Users page. After an explicit restart, the Computers roster can arrive across several pages. A denied later page leaves earlier verified results visible with Limited coverage. It accepts automatic subtree paging with account-control checks only. Each roster must fit the page and the protected record. Membership, password timestamps, whole-run time limits and attempt caps are outside this route.

Call `StartDomainCheckpoint(plan, requestId, storage, credential)` on the worker and inspect the settled result. A committed Users batch leaves Computers pending and coverage Limited. To continue in a new process, recreate the worker with the same profile, issue its Plan and call `ResumeDomainCheckpoint(plan, requestId, storage, credential)` with the original request ID and store. Both steps verify the source and both inventories. Resume requires matching rosters, reader and cohort, and overlapping approvals covering the observations. It reads only pending Computers and evaluates both families together. Each continuation requires current approval and a valid claim on the original store. An interrupted page read stays unresolved. The worker will not replay its cursor or start another request on that store. Per-attempt read totals include renewed approvals. The resumed collection also counts the retained Users page.

For a deliberate stop between Computer pages, call the same Resume method with the fifth argument `[ADAnalyzer.Assessment.DomainCheckpointRead]::FirstComputerPage`. If the first Computer page is terminal, the scan finishes normally. A qualified nonterminal page returns Limited with `CheckpointRestartPending`. The checkpoint keeps that prefix for history only. After this worker settles, start a fresh session with the same identity and approved inputs. Use the fifth argument `[ADAnalyzer.Assessment.DomainCheckpointRead]::RestartComputers` to request the one permitted replacement. It rechecks the source and both inventories, reuses the approved Users evidence, and reads Computers from the beginning under a fresh collection ID. The previous Computer page cannot supply missing rows. A repeated old continuation stops acquisition. Never retry an unresolved read. Keep this version available to finish paused work because older builds cannot interpret the additional checkpoint state.

Use the final coverage and reasons before relying on any finding. A denied Computers page leaves the earlier evidence available in the Limited result. An unresolved handoff prevents automatic replay. A finished checkpoint cannot be started again under the same retained request ID. This is a private recovery workflow. It does not save a report.

### Plan the separately approved directory reader

The foreground authorized reader accepts one exact `ACCOUNT.DISABLED_STATE` user or `COMPUTER.DISABLED_STATE` computer profile. Supply an independent approval that matches the profile, source, reader view, scope, and selected subject. Use the computer's approved OU and GUID for both the selected and approved computer profiles. `-DirectoryReadApproval` belongs to the ordinary `-DirectoryProfile` and `-ProfilePath` parameter sets. A factory call selects either this foreground reader or the worker. The same packaged manifest and safe startup settings apply.

Direct C# callers use `Analyzer.CreateAuthorizedReader` for the computer rule. The same approval requirement applies to both the direct and packaged Scan. An independently qualified typed observation can be evaluated without new directory acquisition.

Supply the approval as a native hashtable or ordered dictionary with exactly the four entries shown below. Its `Profile` is a separately approved native hashtable or ordered dictionary. That nested profile accepts at most 12 fields, keys up to 32 characters, and strings up to 4,096 characters. The two approval times are `DateTimeOffset` values, and the approved `TimeSpan` must be positive and at most 30 seconds. Use those approved inputs to inspect the inert Plan.

```powershell
$directoryReadApproval = @{
    Profile         = $approvedReadProfile
    ValidFrom       = $approvedValidFrom
    ValidThrough    = $approvedValidThrough
    MaximumDuration = $approvedMaximumDuration
}
$reader = (New-ADAnalyzer -DirectoryProfile $selectedProfile -DirectoryReadApproval $directoryReadApproval).Assessment
$readPlan = $reader.Plan()
$readPlan.UserRequest
```

The request selects one subject and at most one account row. The qualified synthetic path reads at most one identity reply and requires the expected server and naming context before an account read. The account reply must identify the approved GUID and an immediate child of the approved search base before its account facts are captured. The computer rule uses `ReadScopedComputerPage` on `Plan.UserRequest` and evaluates the configured disable bit only for the selected computer. Definite results require qualified reader visibility and terminal coverage. This approval applies only to its exact foreground `Scan`. Native dispatch stays disabled for this opt-in. A current approval and selected credential can produce `Limited` with `DirectoryReadTransportUnqualified` before any native acquisition. Synthetic replies establish the tested adapter and intent behavior. Native visibility, terminal coverage, and the provider's ability to enforce a physical timeout require separate qualification. The application's approval window and duration govern application-controlled reads.

## Prepare, open, and compare cold evidence

Use `[ADAnalyzer.Assessment.Documents]::Prepare($scan, $approvedSubjectGuid, $artifactId, $artifactVersion)` on an issued Password never expires, named disabled-state, or named next-logon password-change evaluation. It returns bounded in-memory bytes and their SHA-256. It neither performs a new read nor publishes a file. The ordinary cold content omits reader identity and fresh-recheck linkage.

The `next-logon-recorded-v1` format preserves the issued decision for the selected account without retaining the password timestamp. It supports cold opening and recorded reporting. If current status is needed, explicitly request a comparable next-logon observation. Offline reevaluation, comparison, and linked fresh recheck remain outside this format's scope.

Use a fresh process and the independently approved path, SHA-256, ID and version. The following example borrows a read-only seekable local `FileStream` positioned at zero.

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

The caller owns the borrowed handle and disposes it after use. The concrete local `FileStream` accepts up to 64 KiB of UTF-8 JSON. The admitted record preserves the original bytes, including an approved UTF-8 BOM if present, and the recorded decision. Explicit offline reevaluation requires a fresh approved handle and an independently approved decision context.

For reevaluation and comparison, supply Boolean values (`$true` or `$false`) for reader and coverage approvals. Text such as `'false'`, numbers and nulls are rejected before reading the selected files. A Boolean `$false` withholds the corresponding approval.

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

The versions supported for explicit offline reevaluation are `1` for Password never expires and `disabled-state-v1` for named disabled-state. An unavailable or unqualified fact remains Unknown. Reporting uses the issued decision already on the result.

To reevaluate several already admitted account originals together, create an `ADAnalyzer.Assessment.AccountSelection` for each one. Pass the admitted evidence, typed approved profile, approved local rule version, subject GUID, observation time, reader qualification and terminal coverage in that order. Use Boolean values for the last two arguments. Text, numbers and null are rejected. Pass the selections to `[ADAnalyzer.Assessment.AccountBatch]::Evaluate($selections)`. Each artifact ID and version pair must be distinct. The method uses the admitted bytes without reopening any file.

Check `Execution` first. If a required implementation is unavailable, `UnsupportedImplementation` returns no positions. A known missing decisive fact needs no rule. That position stays `Unknown` with execution `NotEvaluated`, no new evaluation ID and Limited coverage. For a completed batch, inspect `Coverage`, `Findings` and `Unknown`, then pass each item in `Positions` to `[ADAnalyzer.Assessment.Reports]::ForOpened($position)`. The original observations keep their own times and scope. The batch cannot establish population coverage or reevaluate a shared broker report.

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

Here `$reference` and `$candidate` are separately admitted records. `$approvedProfile` is the independently approved typed profile. Compare requires a newer candidate and comparable subject, source, rule and evidence.

| Result or field | Interpretation |
| --- | --- |
| `Limited` | Facts or coverage are insufficient. |
| `Incomparable` | A conflict or mismatch prevents comparison. Examples include a candidate that is no newer, a different rule or an incompatible subject or source. |
| Password expiry | The comparison can report changes to enabled state and the password-expiry flag. |
| Named disabled state | The issued enabled flag drives `EnabledChanged`. `PasswordNeverExpiresChanged` remains unset. |

On Windows you can instead compare two exact approved local account files in a fresh Class session. Obtain both paths, byte lengths, digests, IDs, versions and observation times independently of the files you are about to read. Each input must be an ordinary file on a fixed local drive, at most 64 KiB. The caller must also supply the approved profile and decision context. The comparison accepts no credentials.

```powershell
. ./bin/ADAnalyzer.ps1
Initialize-ADAnalyzerAssessmentTypes
$original = [ADAnalyzer.Assessment.LocalAccountOriginal]::new(
    $referencePath, $referenceLength, $referenceSha256, $referenceId, $referenceVersion, $referenceTime)
$later = [ADAnalyzer.Assessment.LocalAccountOriginal]::new(
    $candidatePath, $candidateLength, $candidateSha256, $candidateId, $candidateVersion, $candidateTime)
$comparer = [ADAnalyzer.Assessment.LocalAccountComparer]::new()
$comparer.Compare($original, $later, $approvedProfile, $approvedRuleVersion, $approvedSubjectGuid,
    $bothReaderViewsQualified, $bothTerminalCoveragesQualified)
```

Each comparer admits one pair at a time. Invalid or inaccessible inputs raise an error without returning either record. The comparer closes both files before returning a decision. It uses recorded facts only and performs no fresh scan or rule evaluation.

The older `Compare-ADAnalyzerAssessment` workflow compares general assessment snapshots by their recorded identities and scope. A missing row does not establish remediation. `Complete` describes assessment completion, while individual findings describe observed compliance.

### Save an approved local artifact

On Windows, use a dedicated, already provisioned owner-only NTFS directory. Independently approve a new destination, the exact artifact ID, version and digest returned by `Prepare`, a stable request ID, the originating Windows SID and an approval deadline. Save creates one new file and refuses replacement.

```powershell
$saveApproval = [ADAnalyzer.Assessment.ArtifactSaveApproval]::new(
    $approvedRequestId, $approvedArtifactId, $approvedArtifactVersion, $approvedArtifactSha256,
    $approvedOutputPath, $approvedWindowsSid, $saveApprovalDeadline
)
$receipt = [ADAnalyzer.Assessment.Documents]::Save($preparedEvidence, $saveApproval)
$receipt
```

After an interruption, use `[ADAnalyzer.Assessment.Documents]::InspectSave($saveApproval)` with the same independent selection and originating identity. Only an attributable `Published` receipt establishes confirmed publication. With current approval, resubmitting the exact settled Save can release its retained claim without rewriting the artifact. If the prior approval expired, obtain a fresh deadline for the same request and artifact selection. Preserve unresolved records for recovery. Matching bytes at the destination can also come from another writer. Save does not publish the separate origin proof.

## Controlled original-to-recheck workflow

For Password never expires, `Assessment.PlanForOriginal(subjectGuid)` selects whose original can be issued from the existing bounded population. The later recheck targets the exact selected GUID. The production collector accepts origin evidence only when the selected finding is backed by a qualified receipt from the same dispatch. A selected finding can qualify when an unrelated row keeps the overall assessment Limited.

After ordinary `Documents.Prepare`, the keyed `Documents.PrepareOrigin(scan, content, readerBindingKey)` projects the minimal provenance needed to verify that exact artifact later. It returns bytes in memory. The caller independently approves the original and origin selections and provides a protected local directory and a separately provisioned 32-byte reader-binding key. The package makes no protected publication.

Use `Assessment.PlanOriginRecheck(selection)` to plan. If you already admitted the original with `Documents.Read`, use `Assessment.PlanRecheck(original, findingSelection, approvedOrigin)` to bind that same local source and exact finding to the independent origin approval. This overload returns an origin plan, even when a coverage gap elsewhere left the original assessment Limited. Planning alone cannot establish linkage. The two-argument form still requires a complete legacy record with embedded provenance.

On Windows, `Assessment.ScanOriginRecheck(plan, currentApproval, readerBindingKey, credential, maximumEvidenceAge)` verifies current approval and captures the exact approved pair before any fresh directory read. It closes both local handles and retains the immutable proof through the operation. Select two ordinary files in the same stable, approved directory on one local fixed drive, protected from untrusted changes to its ancestors. The caller process owns local file access. The selected AD credential applies to the fresh directory read. `Reports.ForOriginRecheck(result)` shows the issued linked or incomplete outcome and any qualified fresh identifiers. A stale or mismatched observation does not establish clearance.

An exact selection mismatch is refused before fresh directory reads. If the exact original is admissible but its decision facts or effective reader binding are unverified, the recorded result is preserved and linkage stays incomplete. There is no automatic fallback. Pass a sixth argument of `$true` to `ScanOriginRecheck` to request a separately qualified fresh observation from the same approved collection. Use `GetStandaloneObservation()` on the result or report. It returns null when approval expires or fresh evidence is missing, too old or unqualified. For example, a fresh observation can establish that the selected account is now disabled while the linked result remains incomplete. This option does not initiate another collection or establish clearance.

The controlled packaged fixtures qualify this path using the actual Windows admission boundary and synthetic directory replies. The bundled native directory mapper still lacks the reader and terminal evidence needed to qualify this link. Key custody, native qualification, protected Save and durable recovery retain their own operating requirements.

## General reporting and operator safety

The general assessment routes retain their existing profiles, raw collection and output options, and legacy launcher modes. Use distinct destinations for new reports and saved inputs. For a general assessment snapshot, use a new destination and `CreateOnly` to refuse collisions.

```powershell
$destination = Join-Path $PWD.Path 'review.json'
Export-ADAnalyzerAssessment -Assessment $snapshot -Path $destination -Format Json -CreateOnly
```

Add `-WhatIf` to check the proposed output without publishing. Recognized secret-bearing preference and evidence projections use Boolean presence. Unreadable or insufficient observations cannot establish absence or compliance.

The package GPO reader accepts copied policy folders for offline parsing. Use a local copy you are authorized to inspect.

```powershell
$policy = Read-ADAnalyzerGpo -Path $copiedPolicyRoot
$policy.Files
$policy.UnparsedFiles
```

Parsed settings describe configured policy. Scope, link applicability, and effective policy need their own evidence. During live collection the reader uses the selected server and checks directory and SYSVOL version agreement when available. When the default collected `GPT.INI` read observes malformed or repeated version metadata, it cannot establish agreement or credential absence, including when the directory version is unavailable. Known mismatches retain their diagnostic. Confirmed credential presence and offline parsing retain their behavior.

If a collected GPO report cannot be read, the general assessment shows an unreadable `GPO.READ` check and retains the affected GPO identity. The legacy Group Policy view shows an unreadable finding and a warning. Those diagnostics use a bounded reason, keeping provider exception detail out of the warning and exported findings. Ask the policy owner to verify the approved report source and the selected reader's access before interpreting the gap.

On Windows, check one independently approved local copied Preferences XML file for stored credential presence. In a fresh process, disable the default directory drive before importing the manifest. Supply the exact path and the SHA-256 from the approved evidence record.

```powershell
$env:ADPS_LoadDefaultDrive = '0'
Import-Module ./ADEnvironment.psd1
Test-ADAnalyzerGpoPolicy -CopiedPreferencePath $approvedPath -ApprovedSha256 $approvedSha256
```

After loading `bin/ADAnalyzer.ps1`, use `[ADAnalyzerGpoPolicyEvaluator]::new().EvaluateApprovedCopiedFile($approvedPath, $approvedSha256)` for the same scoped decision. Use a separate owner-private folder on a fixed local NTFS volume. The folder and file must have protected permissions granting full control only to the current Windows identity. The file must be at most 1 MiB. The XML root is level 1 and no descendant node, including text or comments, may be deeper than level 64.

The receipt identifies the opened file on this host. `Present` requires a nonempty `cpassword` in the approved, parsed bytes. A recorded `cpasswordPresent="true"` indicator without a raw value returns `Unknown` with a reason. `AbsentInSelectedFile` applies only to the selected copy. No credential value is returned. Directory authority, SYSVOL version, policy-tree coverage, and effective policy need separate evidence.

To qualify absence against an independent record for that copy, pass `-CopyApproval $copyApproval` to the same command or supply the record as the third argument to `EvaluateApprovedCopiedFile`. Use the approved record as issued. Do not build it by inspecting the file under test.

```powershell
Test-ADAnalyzerGpoPolicy -CopiedPreferencePath $approvedPath -ApprovedSha256 $approvedSha256 -CopyApproval $copyApproval
```

The record is a hashtable with these nine fields.

| Fields | Independent evidence |
| --- | --- |
| `Path`, `Sha256`, `PhysicalFileId`, `ReaderSid` | Exact local path, approved digest, file identity in the receipt format above, and the Windows SID approved to read this private copy. A mismatch refuses the read. |
| `DirectoryVersion`, `CopyVersion` | Each is a single unconverted decimal UInt32 string from the corresponding approved observation. Use null when missing or duplicated. |
| `ValidFrom`, `ValidThrough` | DateTimeOffset values delimiting the approved interval for the local read. |
| `FullFileCoverage` | Boolean indicating whether the approved copy covers the complete selected file. |

`Provenance` reports the actual local read interval, version comparison and any qualification gap. An observed value remains `Present` even when versions disagree. A version gap, read outside the approved interval or incomplete coverage makes an otherwise negative result `Unknown`. This check trusts the supplied observations for that single copy. It does not query a directory or open an additional policy file.

### Distinguish legacy commands from recorded reporting

Legacy `assess` and `report` collect data. For stored decisions only, choose [recorded reporting](#view-an-approved-recorded-report). Legacy `plan` and `remediate` also collect before producing a plan. They can write that plan to an explicit path. Neither applies an AD change. The prerequisites command checks platform and package availability. Network checks require explicit `-Online`.

| Legacy script exit | Meaning |
| --- | --- |
| 1 | Failure |
| 2 | Partial result or failed or unreadable prerequisites |
| 3 | With `-FailOnFindings`, an unsuppressed Fail or Invalid finding after the earlier checks |

The module function returns or throws without exiting the caller.

Review a plan, its exact targets, and its proposed effects before any Apply. Apply requires an approved plan and journal destination. Undo uses guarded journal evidence. Both retain their own approval, scope, and postcondition checks. Preserve the reservation and journal after an uncertain operation. Reconcile the outcome before retrying or starting Undo. Report generation, evidence preparation, and Preview do not authorize effects. Protected artifact Save and durable recovery retain separate qualification.

For an in-memory plan, `ExplainPreview` checks the whole batch before showing proposals. It refuses targets excluded by object ID or organizational unit, missing or inconsistent account SIDs, and different objects sharing a SID or distinguished name on the reviewed server. Name and SID comparisons ignore case. Resolve conflicting targets and rebuild the reviewed plan before requesting another preview. A successful explanation does not establish current directory identity or grant permission to apply changes.

## Playbook coverage

The [pinned historical hardening playbook](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L8-L182) defines the A82 source inventory. Its 18 topics and 155 subordinate entries include six Change Control exclusions, leaving 17 topics in scope. Topic counts describe the source. Repeated entries can share one actual check. Inspect the selected profile and issued results to determine which checks ran.

Read each row according to the evidence source.

* **Typed** covers the bounded account route. The Class and manifest fixtures use synthetic replies.
* **General** covers the selected provider and profile or qualified supplied observations. Optional host and ACL inputs require explicit collection and appropriate permissions. A copied GPO supports local parsing and evaluation of stored settings.
* **External** identifies evidence that must come from the responsible owner. Some catalog rules can evaluate supplied facts without collecting them or qualifying the operational process.

Fixtures establish the predicates and partial paths they exercise. Native visibility, effective state and broader coverage remain separate.

| Pinned topic | Shipped read-only coverage | Responsible follow-up and evidence limit |
| --- | --- | --- |
| [AD Recycle Bin](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L17-L18) | **Partial.** General `DOMAIN.RECYCLE_BIN` reports optional-feature configuration from the observed inventory. The selected-forest template remains held. | The forest owner should verify unique feature identity, exact forest authority, enabled scope and coverage. The legacy observation cannot establish the selected-forest determination. |
| [DC system-state backup](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L19-L24) | **External.** Catalog checks accept supplied backup evidence. Operational backup and restore qualification remains external. | The backup owner should verify policy assignment, freshness, retention, coverage and a controlled restore for the selected DCs. |
| [Password complexity](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L25-L26) | **Partial.** General `PASSWORD.COMPLEXITY` evaluates observed resultant/default policy metadata. `GPO.Account.PasswordComplexity` describes the configured policy value where the relevant stored setting qualifies. | The policy owner should verify actual applicability and precedence before interpreting a subject-specific result. Neither observation inspects password contents. |
| [DSRM password rotation](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L27) | **External.** A catalog template can evaluate supplied rotation timing. Current per-DC history requires independent evidence. | The recovery owner should confirm approved per-DC rotation and recovery readiness in its authorized records. |
| [KRBTGT rotation](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L28-L29) | **External.** General `ACCOUNT.PASSWORD_AGE` can report eligible observed account age. Catalog templates accept supplied rotation-stage, replication and policy facts. They cannot verify the rotation process independently. | The directory owner should verify the actual managed identity, separately approved rotation history and replication evidence. |
| [Privileged account separation](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L30-L51) | **Partial.** General `ACCOUNT.CLASSIFICATION` and observed privileged membership help review scope. Approved ACL collection can feed `ACL.DELEGATED_CONTROL` and `ACL.REPLICATION_RIGHTS`. | The identity owner should verify role separation, membership paths, delegation and effective access. Classification and direct ACE observations have narrower scope. |
| [Built-in operator groups](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L52-L56) | **Partial.** General directory group and privileged-membership observations support inventory. Exact empty-group proof is planned. | The identity owner should validate each canonical group and complete membership visibility, including nested membership when applicable. |
| [Daily-use accounts in privileged groups](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L57-L63) | **Partial.** General `ACCOUNT.CLASSIFICATION` and membership evidence can support review. There is no complete packaged daily-use separation check. | The identity owner should bind approved account roles to observed memberships and record unresolved classifications. |
| [Built-in Administrator hardening](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L64-L74) | **Partial.** Typed `ACCOUNT.DISABLED_STATE` and `ACCOUNT.NONDELEGABLE_REQUIRED` are exact-user opt-ins after independent subject selection. | The directory owner should independently bind the canonical built-in account and verify the other applicable controls. A named-account verdict cannot identify that account on its own. |
| [Domain controller hardening](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L75-L124) | **Partial.** General host opt-in can evaluate configured `HOST.SERVICE`, `HOST.REGISTRY`, `HOST.AUDIT_POLICY`, `HOST.TLS_CERTIFICATE`, and `HOST.CERTIFICATE_REVOCATION` checks where observations and expectations qualify. | The DC and PKI owners should verify host identity, requested fields, actual service or policy state, and the scope of telemetry. Patching, PKI lifecycle, and migrations have external owners. The historical NTLM credential-rotation entry remains unresolved. |
| [Account hygiene and cleanup](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L125-L136) | **Partial.** Default typed `ACCOUNT.PASSWORD_NEVER_EXPIRES`. Exact-user `ACCOUNT.DISABLED_STATE` and `ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING` opt-ins. The exact `COMPUTER.DISABLED_STATE` computer route uses the separately approved foreground reader, with synthetic qualification and held native transport. General `ACCOUNT.INACTIVE`, `COMPUTER.INACTIVE`, `ACCOUNT.PASSWORD_AGE`, and `PASSWORD.LOCKOUT_THRESHOLD`, `PASSWORD.LOCKOUT_DURATION`, and `PASSWORD.LOCKOUT_RESET` cover observed metadata. | The identity owner should verify the selected subject, applicability and complete comparable evidence. Inactivity is approximate. Exact-subject resultant lockout, management thresholds and cleanup approval remain separate. |
| [Insecure account and directory attributes](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L137-L154) | **Partial.** The four scoped typed opt-ins cover password-not-required, reversible-storage, DES-only and preauthentication flags. General `ACCOUNT.PASSWORD_NOT_REQUIRED`, `ACCOUNT.REVERSIBLE_ENCRYPTION`, `KERBEROS.DES_ONLY`, `KERBEROS.PREAUTH_NOT_REQUIRED`, `DOMAIN.MACHINE_ACCOUNT_QUOTA`, and `SIDHISTORY.PRIVILEGED` cover supplied or collected attributes. | The directory owner should verify configured versus effective behavior, exact principal membership, and delegated join rights separately from the quota. |
| [Service-account and SPN exposure](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L155-L161) | **Partial.** General `SERVICE_ACCOUNT.MANAGED_IDENTITY`, `SPN.DUPLICATE`, `KERBEROS.ENCRYPTION_METADATA`, and `GMSA.RETRIEVAL_PRINCIPALS` evaluate observed metadata. | The service owner should verify ownership, required principals, dependencies and runtime compatibility before any proposed change. Encryption metadata cannot establish key strength or negotiated state. |
| [Group Policy validation](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L162-L167) | **Partial.** Copied policies support configured read-only `GPO.Preferences.CPassword` Boolean presence and other parsed policy checks. General collection adds `GPO.READ` and `GPO.VERSION_CONSISTENCY` where applicable. | The GPO owner should check actual artifact, reader visibility, unparsed inventory, links, and applicability. An unreadable policy or unqualified source leaves absence unverified. A legacy verdict with no version witness has no independent source qualification. |
| [Legacy protocols](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L168-L174) | **Partial.** General host opt-in `HOST.REGISTRY`, `HOST.SERVICE`, and `HOST.TLS_CERTIFICATE` can support configured observations where the profile and host evidence match. | The host owner should verify negotiated protocol availability and the traffic scope separately. Configured values and certificate observations cannot establish which protocols are used. |
| [Weak ciphers](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L175-L178) | **Partial.** Scoped typed `KERBEROS.DES_ONLY` opt-in and general `KERBEROS.ENCRYPTION_METADATA`, plus configured registry evidence where selected. | The protocol and service owners should independently verify actual negotiation and applicable policy. AD attributes and host registry values provide different observations. |
| [DNS](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L179-L182) | **External.** Directory source naming and host discovery cannot establish resolver configuration or correctness. Catalog rules can evaluate supplied DNS observations. Native resolver behavior remains unqualified. | The DNS owner should verify resolver settings, intended name servers and observed resolution from the selected host scope. |
| [Change Control](https://github.com/cybrSpace/adAnalyzer/blob/cc123114d76ca36566a47ba8b993871cb92a61ed/README.md#L10-L16) | **Excluded.** The topic and six entries remain traceable. | Use the organization's approval, change, and rollback process. The engine does not assess that process. |

### Confirm the enrolled object's identity before use

After loading the package, use this standalone, synthetic example to check an administrator-approved inventory identity. The trusted host supplies the single current record at each dispatch. In this example the independent source and observation are simulated in memory. In an integration, fetch the current administrator decision from its authoritative source inside the approval callback. Never copy the planned approval to answer a fresh request.

```powershell
$selection = @{
    Operation='AdminSDHolder.Identity'; DomainId='north.example.invalid'
    ScopeId='north'; SourceId='onboarding'; Version=3; AuthorityId='records'
    ReaderId='reviewer'; ReaderViewId='read-only'
}
$enrollment = $selection + @{
    Approved=$true; ApprovalId='approval-3'; ExpiresUtc=[DateTimeOffset]::UtcNow.AddMinutes(5)
    MaximumDuration=[TimeSpan]::FromSeconds(10); ObjectId=[guid]'6fad4e1d-5e16-4d6e-8801-b7fa768aeccc'
}
$hostRecord = $enrollment.Clone()
$observation = $selection + @{
    ObjectId=[guid]'6fad4e1d-5e16-4d6e-8801-b7fa768aeccc'; Visible=$true; Complete=$true
}
$review = New-ADAnalyzer -InventorySelection $selection -ApprovedInventory $enrollment -CurrentApproval {
    param($request)
    $hostRecord + @{RequestId=$request.RequestId; ObservedAt=[DateTimeOffset]::UtcNow}
} -RecordSource {
    param($request)
    $observation + @{RequestId=$request.RequestId; ObservedAt=[DateTimeOffset]::UtcNow}
}
$plan = $review.Plan()
$matched = $review.Scan($plan)
$hostRecord.Approved = $false
$withdrawn = $review.Scan($plan)
$matched, $withdrawn | Select-Object Status, Reason, ReadAttempts
```

The first result is `IdentityMatched` with one record read. The second is `Unknown / ApprovalNotCurrent` with zero reads. Plan performs no reads. A missing or pending enrollment needs administrator approval. A changed identity requires a new independent review. If the host cannot confirm the current record, verify its source and revision before retrying. Keep an unavailable or incomplete observation Unknown.

The callbacks are trusted, synchronous host code. Supply one record per request, honor cancellation and the remaining time, and avoid emitting sensitive output. The engine checks elapsed time on return. It cannot forcibly interrupt a blocked callback or detect a withdrawal hidden by the trusted host. The identity check performs no native lookup, changes no enrollment and gives no policy verdict.

For an automatic identity observation, add `DomainProfile.IdentityObservation(true)` to the domain profile templates. The trusted C# host passes the independent `InventoryReview` to the five-argument `CatalogAnalyzer.CreateManagedWorker` overload. Use separate managed sources for pages, population, current approval and the record. Plan performs no reads. The worker requires a complete Domain roster with one qualified row whose subject is the profile's domain ID. Other families remain independent.

A current match appears as `Observed` with the record request reference. A missing approval, a replacement or insufficient evidence leaves the result `Unknown`. Check the enrollment, reader and roster before retrying. A disabled rule makes no approval or record request. This option does not change the default templates or enable native collection. The ordinary PowerShell catalog factory and the broker do not supply these trusted callbacks.

### Check AdminSDHolder inheritance in one approved domain

After loading the package, try this standalone example. It simulates one authorized session, one base-object read and a later withdrawal. It never connects to a directory. An identity-only approval cannot authorize this operation.

```powershell
$scope = @{
    Operation='AdminSDHolder.DaclInheritance'; DomainId='north.example.invalid'
    DomainGuid=[Guid]'22506306-9e4b-4056-9994-632984197831'; DirectoryHost='dc1.north.example.invalid'
    ScopeId='north'; SourceId='directory'; Version=1; AuthorityId='records'
    ReaderId='reviewer'; ReaderViewId='read-only'
}
$approved = $scope + @{
    Approved=$true; ApprovalId='dacl-1'; ExpiresUtc=[DateTimeOffset]::UtcNow.AddMinutes(5)
    MaximumDuration=[TimeSpan]::FromSeconds(10); ObjectId=[Guid]'6fad4e1d-5e16-4d6e-8801-b7fa768aeccc'
}
$currentRecord = $approved.Clone()
$transport = {
    param($request)
    $binding = @{
        Authenticated=$true; RequestId=$request.RequestId; DirectoryHost='dc1.north.example.invalid'
        DomainGuid=[Guid]'22506306-9e4b-4056-9994-632984197831'; NamingContext='DC=north,DC=example,DC=invalid'
        SourceId='directory'; ReaderId='reviewer'; ReaderViewId='read-only'
    }
    [ADAnalyzer.Assessment.DaclSession]::new($binding, {
        param($query)
        @{
            RequestId=$query.RequestId; ObservedAt=[DateTimeOffset]::UtcNow; Visible=$true; Complete=$true
            DistinguishedName='CN=AdminSDHolder,CN=System,DC=north,DC=example,DC=invalid'
            ObjectGuid=([Guid]'6fad4e1d-5e16-4d6e-8801-b7fa768aeccc').ToByteArray()
            SecurityDescriptor=[byte[]](1,0,4,128,0,0,0,0,0,0,0,0,0,0,0,0,20,0,0,0,2,0,8,0,0,0,0,0)
        }
    }, {})
}
$review = New-ADAnalyzer -InventorySelection $scope -ApprovedInventory $approved -CurrentApproval {
    param($request)
    $currentRecord + @{RequestId=$request.RequestId; ObservedAt=[DateTimeOffset]::UtcNow}
} -RecordSource $transport
$intent = $review.Plan()
$first = $review.Scan($intent)
$currentRecord.Approved = $false
$second = $review.Scan($intent)
$first, $second | Select-Object Status, Reason, ReadAttempts, EvidenceId
```

Expect `ConditionPresent / InheritanceEnabled` with one read and an evidence ID, then `Unknown / ApprovalNotCurrent` with zero reads. Confirm a new administrator decision before retrying. A readable protected DACL yields `ConditionAbsent` for inheritance on this object only. An empty ACL can be readable. If the result is `DaclUnreadable`, verify that the approved reader can supply the complete DACL before drawing a conclusion.

The trusted transport must attest the bound host, selected domain and reader, honor the remaining budget and cancellation, and release its session. The reader requests only the GUID, distinguished name and DACL. It accepts a self-relative DACL-only descriptor with standard or object-specific allow and deny entries. Unsupported layouts remain Unknown. This synthetic check sits outside A82. Native directory access and evaluation of individual permissions remain separate.

#### Include the check in a managed profile

The managed host can add `DomainProfile.DaclInheritance(true)` to a profile that assesses the selected domain. Use the five-argument `CatalogAnalyzer.CreateManagedWorker` with the matching DACL review and independent page and population sources. Choose one enabled inventory operation per profile. The worker rejects an identity-only review for the DACL rule. Keep session delegates on the managed worker free of PowerShell callbacks.

Use the ordinary Plan and Start workflow and inspect the issued Domain decision. Standalone Collect cannot perform the managed read. A qualified result reports `Finding / InheritanceEnabled` or `ScopedNonfinding / DaclProtected` with the read reference. An unverified roster, missing approval or insufficient evidence leaves that decision Unknown. Other qualified decisions remain available. Disabling this rule skips its approval and record reads.

### A82 evidence stages

| Stage | Current evidence limit |
| --- | --- |
| Design Unit 3 · Source trace and independent cases | The pinned inventory, exclusion and expected cases establish traceability. They do not establish runtime coverage. |
| Design Unit 5 · Shipped direct and compatibility routes | The listed checks have different route scopes. Packaged synthetic results qualify the actual exercised predicates and adapter behavior. Held predicates and native evidence remain unresolved. |
| Design Unit 6 · Saved and offline routes | The specifically supported recorded, selected comparison or reevaluation routes and copied GPO reads have their own evidence. A collected rule does not automatically have a supported offline reevaluation. |
| Design Unit 7 · Independent action and provider evidence | Review-only results authorize no action. Any offered effect needs independent A77 evidence for its exact action and provider. |
| Design Unit 8 · Declared release profile | Verify current package, selected provider, scope, coverage and operator workflow together. Full A82 coverage and native release qualification remain open. |

## Verification and reference

The standard Windows workflow verifies the selected runtime and package without RSAT. Its synthetic fixtures exercise the Class and manifest routes, directory and policy projections, offline artifacts, and the recorded launcher in a fresh process. Verify a proposed package's exact revision in its own run. Native reader visibility, live SYSVOL provenance, and effectful operations require independently qualified evidence.

Report suspected vulnerabilities through your organization's established private security channel. Include the affected package revision, PowerShell version and a synthetic reproduction when possible. Keep credentials, directory identifiers and report contents out of public issues.

Edit the C# files directly in `bin/`. The package runs those same files. Start a fresh process after changing them. The loader rejects a different assessment version in an existing process.

| Responsibility | File in `bin/` |
|---|---|
| Assessment model, operations and worker | `AssessmentEngine.cs` |
| Profiles, check configuration and inventory approval | `AssessmentCatalog.cs` |
| Rule evaluation and catalog results | `AssessmentRules.cs` |
| Domain assessments | `DomainAssessment.cs` |
| Evidence and reader contracts | `AssessmentEvidence.cs` |
| Saved assessments, reports and rechecks | `AssessmentDocuments.cs` |
| Checkpoints, progress and retention | `AssessmentProgress.cs` |
| Host coordination, foreground operations and journal | `AssessmentCoordinator.cs` |

`AssessmentHost.ps1` compiles these eight sources with `CheckpointProfile.cs`, `LocalFileAdmission.cs` and `ForegroundClient.cs`. Standalone commands select their own helpers from `RuntimeSupport.cs`.

Detailed reference for the verified predecessor remains available for [constructors](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#constructor-api), [profiles](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#profiles-and-assessment-coverage), [baseline imports](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#baseline-imports), [fresh recheck](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#explicit-fresh-recheck-of-one-approved-finding), [reservations](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#account-remediation-reservations), and [validation](https://github.com/cybrSpace/adAnalyzer/blob/331eec289b5c0f07a0d37d09dec34b9e593070d1/README.md#validation).
