[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepositoryRoot,
    [string]$PairRoot,
    [string]$SetDigest, [int]$SetLength,
    [string]$ReturnedDigest, [int]$ReturnedLength,
    [string]$ClearDigest, [int]$ClearLength,
    [string]$GapDigest, [int]$GapLength,
    [ValidateSet('Class','Observer')][string]$PairMode
)

$ErrorActionPreference = 'Stop'

function Assert-AccountComparison([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Assert-BooleanApprovals([string]$Route, [scriptblock]$Action) {
    foreach ($bad in 'false', 'true', 0, 1, -1, $null, ([psobject]::AsPSObject('false'))) {
        foreach ($slot in 'reader', 'terminal', 'both') {
            $reader = $terminal = $true
            if ($slot -ne 'terminal') { $reader = $bad }
            if ($slot -ne 'reader') { $terminal = $bad }
            $refused = $false
            try { $null = & $Action $reader $terminal }
            catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -isnot [ArgumentException] -or $cause.Message -cne 'Supply Boolean reader and coverage approvals.') { throw }
                $refused = $true
            }
            Assert-AccountComparison $refused "$Route accepted a non-Boolean $slot approval."
        }
    }
}

function Get-AccountComparisonDigest([byte[]]$Bytes) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($algorithm.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $algorithm.Dispose()
    }
}

$script:ForbiddenComparisonAttempts = [Collections.Generic.List[string]]::new()
function Stop-AccountComparisonEffect {
    $script:ForbiddenComparisonAttempts.Add($MyInvocation.InvocationName)
    throw 'The comparison fixture observed a forbidden provider or path-resolution attempt.'
}

$guards = @(
    'Get-ADAnalyzerDirectoryCommand', 'Read-ADAnalyzerDirectoryIdentity', 'Read-ADAnalyzerUserPage',
    'Get-ADRootDSE', 'Get-ADUser', 'Get-ADObject', 'New-PSDrive', 'Get-CimInstance', 'Invoke-WebRequest',
    'Invoke-RestMethod', 'Import-Module', 'Get-Content', 'Test-Path', 'Resolve-Path',
    'Resolve-ADAnalyzerFilePath', 'Read-ADAnalyzerOperationDocument', 'Read-ADAnalyzerSavedComparisonReference'
)
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('cold account comparison ' + [guid]::NewGuid().ToString('D'))
[void][IO.Directory]::CreateDirectory($temporary)
try {
    foreach ($guard in $guards) {
        Set-Alias -Name $guard -Value Stop-AccountComparisonEffect -Scope Script -Force
        Assert-AccountComparison ((Get-Command -Name $guard).Definition -ceq 'Stop-AccountComparisonEffect') (
            "Unable to guard comparison fixture command $guard."
        )
    }
    try { Get-ADAnalyzerDirectoryCommand 'Get-ADUser' } catch { }
    try { Resolve-ADAnalyzerFilePath 'fixture-comparison-canary:refuse-resolution' } catch { }
    Assert-AccountComparison (($script:ForbiddenComparisonAttempts -join '|') -ceq
        'Get-ADAnalyzerDirectoryCommand|Resolve-ADAnalyzerFilePath') (
        'The comparison observer missed a forbidden attempt after its exception was caught.'
    )
    $script:ForbiddenComparisonAttempts.Clear()

    . (Join-Path $RepositoryRoot 'bin/ADAnalyzer.ps1')
    $read = Get-Command -Name Read-ADAnalyzerAccountEvidence -CommandType Function
    $expectedSource = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'bin/AssessmentHost.ps1'))
    Assert-AccountComparison ($read.ScriptBlock.File -ceq $expectedSource -and
        -not ('ADAnalyzer.Assessment.SavedAccountEvidence' -as [type])) (
        'The fixture could not admit two inputs through the fresh packaged Class loader.'
    )

    if ($PairRoot) {
        . (Join-Path $PSScriptRoot 'ComparePreparedAccountPairFixture.ps1')
        return
    }

    $subject = [guid]'11111111-1111-4111-8111-111111111111'
    $earlier = [datetimeoffset]'2030-01-02T10:00:04.0000000+00:00'
    $later = $earlier.AddMinutes(1)
    $definition = [ordered]@{
        schemaVersion = 1
        artifactId = 'comparison-fixture'
        artifactVersion = 'reference'
        ruleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
        ruleVersion = '1'
        profileId = 'comparison-profile'
        checkId = 'fixture-password-expiry'
        directoryAuthority = 'fixture.example.invalid'
        sourceId = 'fixture-source'
        server = 'dc.fixture.example.invalid'
        namingContext = 'DC=fixture,DC=example,DC=invalid'
        readerViewId = 'fixture-reader-view'
        scopeId = 'fixture-people'
        searchBase = 'OU=People,DC=fixture,DC=example,DC=invalid'
        allowPasswordNeverExpires = $false
        subjectGuid = $subject.ToString('D')
        observedAt = $earlier.ToString('o')
        eligible = $true
        enabled = $false
        flagSet = $true
        readerViewVerified = $true
        terminalCoverageVerified = $true
        recordedEvaluationId = 'original-evaluation'
        recordedOutcome = 'NotApplicable'
        recordedCoverage = 'Complete'
        recordedReason = 'AccountDisabled'
        provenanceIdentifier = 'fixture-comparison-canary:refuse-resolution'
    }

    function Read-ComparisonFixture {
        param(
            [string]$Name,
            [datetimeoffset]$Time,
            [hashtable]$Overrides,
            [switch]$RejectDigest,
            [switch]$OmitPasswordFlag,
            [switch]$DirectAdmission
        )

        $fields = [ordered]@{}
        foreach ($key in $definition.Keys) {
            $fields[$key] = $definition[$key]
        }
        $fields.artifactVersion = $Name
        $fields.observedAt = $Time.ToString('o')
        if ($null -ne $Overrides) {
            foreach ($key in $Overrides.Keys) {
                $fields[$key] = $Overrides[$key]
            }
        }
        if ($OmitPasswordFlag) {
            $fields.Remove('flagSet')
        }
        $file = Join-Path $temporary ($Name + '.json')
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $fields -Compress))
        $digest = Get-AccountComparisonDigest $bytes
        $approvalDigest = if ($RejectDigest) { '0' * 64 } else { $digest }
        [IO.File]::WriteAllBytes($file, $bytes)
        $stream = [IO.File]::OpenRead($file)
        try {
            # Fixture custody approves the two selections individually, before comparison is available.
            $arguments = @{
                InputStream = $stream
                SourcePath = $file
                Sha256 = $approvalDigest
                ArtifactId = $fields.artifactId
                ArtifactVersion = $fields.artifactVersion
            }
            if ($DirectAdmission) {
                $record = [ADAnalyzer.Assessment.Documents]::Read(
                    $stream, $file, $approvalDigest, $fields.artifactId, $fields.artifactVersion
                )
            }
            else {
                $record = & $read @arguments
            }
            Assert-AccountComparison ($stream.CanRead -and $stream.Position -eq $bytes.Length -and
                $record.Sha256 -ceq $digest) 'The independently approved original was not admitted exactly once.'
            return $record
        }
        finally {
            $stream.Dispose()
            [IO.File]::Delete($file)
        }
    }

    $reference = Read-ComparisonFixture 'reference' $earlier
    $referenceDecision = $reference.Recorded
    # The trusted caller supplies its own scope rather than copying values out of either original.
    $approvedProfileFields = @{
        ProfileId = 'comparison-profile'
        CheckId = 'fixture-password-expiry'
        DirectoryAuthority = 'fixture.example.invalid'
        NamingContext = 'DC=fixture,DC=example,DC=invalid'
        SourceId = 'fixture-source'
        Server = 'dc.fixture.example.invalid'
        ReaderViewId = 'fixture-reader-view'
        ReaderIdentity = 'fixture-reader'
        ScopeId = 'fixture-people'
        SearchBase = 'OU=People,DC=fixture,DC=example,DC=invalid'
    }
    $scope = [ADAnalyzer.Assessment.Profile]::new($approvedProfileFields)
    $probes = [ordered]@{
        SameFacts = @{
            Fields = @{
                recordedOutcome = 'Finding'
                recordedReason = 'OtherRecordedDecision'
                provenanceIdentifier = 'fixture-comparison-other-label'
            }
            Status = 'Unchanged'; Reason = 'DecisiveAccountFactsUnchanged'; Enabled = $false; Flag = $false
        }
        ClearFlag = @{
            Fields = @{ flagSet = $false }
            Status = 'Changed'; Reason = 'DecisiveAccountFactsChanged'; Enabled = $false; Flag = $true
        }
        Enabled = @{
            Fields = @{ enabled = $true }
            Status = 'Changed'; Reason = 'DecisiveAccountFactsChanged'; Enabled = $true; Flag = $false
        }
        MissingFlag = @{
            Fields = @{ flagSet = $null }
            Status = 'Limited'; Reason = 'DecisiveAccountFactUnavailable'
        }
        MissingSubjectQualification = @{
            Fields = @{ eligible = $null }
            Status = 'Limited'; Reason = 'SubjectEligibilityUnverified'
        }
        ReaderUnverified = @{
            Fields = @{ readerViewVerified = $false }
            Status = 'Limited'; Reason = 'ReaderViewUnverified'
        }
        ReaderApprovalMissing = @{
            DeclineReaderApproval = $true
            Status = 'Limited'; Reason = 'ReaderViewUnverified'
        }
        IncompleteCoverage = @{
            Fields = @{ terminalCoverageVerified = $false }
            Status = 'Limited'; Reason = 'PageIncomplete'
        }
        CoverageApprovalMissing = @{
            DeclineCoverageApproval = $true
            Status = 'Limited'; Reason = 'PageIncomplete'
        }
        ScopeApprovalMissing = @{
            DeclineScopeApproval = $true
            Status = 'Limited'; Reason = 'IndependentComparisonContextUnavailable'
        }
        DifferentSubject = @{
            Fields = @{ subjectGuid = '22222222-2222-4222-8222-222222222222' }
            Status = 'Incomparable'; Reason = 'ComparisonProvenanceMismatch'
        }
        DifferentSource = @{
            Fields = @{ sourceId = 'different-directory-source' }
            Status = 'Incomparable'; Reason = 'ComparisonProvenanceMismatch'
        }
        DifferentScope = @{
            Fields = @{ searchBase = 'OU=Other People,DC=fixture,DC=example,DC=invalid' }
            Status = 'Incomparable'; Reason = 'ComparisonProvenanceMismatch'
        }
        DifferentReader = @{
            Fields = @{ readerViewId = 'different-reader-view' }
            Status = 'Incomparable'; Reason = 'ComparisonProvenanceMismatch'
        }
        DifferentRuleVersion = @{
            Fields = @{ ruleVersion = 'future' }
            Status = 'Incomparable'; Reason = 'AccountRuleNotComparable'
        }
        DifferentApprovedTime = @{
            WrongApprovedTime = $true
            Status = 'Incomparable'; Reason = 'ComparisonProvenanceMismatch'
        }
        EqualInstantDifferentOffset = @{
            SameInstant = $true
            Status = 'Incomparable'; Reason = 'CandidateObservationNotNewer'
        }
        EarlierCandidate = @{
            Earlier = $true
            Status = 'Incomparable'; Reason = 'CandidateObservationNotNewer'
        }
        ConflictingVersion = @{
            Fields = @{ artifactVersion = 'reference' }
            Status = 'Incomparable'; Reason = 'ArtifactVersionConflict'
        }
    }

    foreach ($name in $probes.Keys) {
        $probe = $probes[$name]
        $observed = $later
        if ($probe.SameInstant) {
            $observed = $earlier.ToOffset([timespan]::FromHours(1))
        }
        elseif ($probe.Earlier) {
            $observed = $earlier.AddMinutes(-1)
        }
        $approvedTime = if ($probe.WrongApprovedTime) { $later.AddTicks(1) } else { $observed }
        $approvedScope = if (-not $probe.DeclineScopeApproval) { $scope }
        $candidate = Read-ComparisonFixture $name $observed $probe.Fields
        $candidateDecision = $candidate.Recorded
        Assert-AccountComparison ([IO.Directory]::GetFileSystemEntries($temporary).Length -eq 0) (
            'Comparison must start with both original file handles closed and no original paths to reopen.'
        )
        if ($name -ceq 'ClearFlag') {
            $pipelineView = [psobject]::AsPSObject($false) | Write-Output
            $declined = $reference.Compare($candidate, $scope, '1', $subject, $earlier, $later, $pipelineView, $true)
            Assert-AccountComparison ($declined.Reason -ceq 'ReaderViewUnverified') 'Pipelined Boolean refusal lost.'
            Assert-BooleanApprovals 'SavedAccountEvidence.Compare' {
                param($view, $coverage)
                $reference.Compare($candidate, $scope, '1', $subject, $earlier, $later, $view, $coverage)
            }
        }
        $result = $reference.Compare($candidate, $approvedScope, '1', $subject, $earlier, $approvedTime,
            -not $probe.DeclineReaderApproval, -not $probe.DeclineCoverageApproval)
        Assert-AccountComparison ($result -is [ADAnalyzer.Assessment.AccountEvidenceComparison] -and
            $result.Status -ceq $probe.Status -and $result.Reason -ceq $probe.Reason -and
            $result.EnabledChanged -eq $probe.Enabled -and $result.PasswordNeverExpiresChanged -eq $probe.Flag -and
            $result.ReferenceSha256 -ceq $reference.Sha256 -and $result.CandidateSha256 -ceq $candidate.Sha256 -and
            $result.ReferenceObservedAt.EqualsExact($earlier) -and $result.CandidateObservedAt.EqualsExact($observed)) (
            "Unexpected evidence-only comparison disposition for $name."
        )
        if ($null -ne $probe.Enabled) {
            Assert-AccountComparison ($result.ObjectGuid -eq $subject) (
                "Comparable evidence lost the stable subject for $name."
            )
        }
        else {
            Assert-AccountComparison ($null -eq $result.ObjectGuid -and $null -eq $result.EnabledChanged -and
                $null -eq $result.PasswordNeverExpiresChanged) "Insufficient evidence reported compared facts for $name."
        }
        Assert-AccountComparison ([object]::ReferenceEquals($reference.Recorded, $referenceDecision) -and
            [object]::ReferenceEquals($candidate.Recorded, $candidateDecision) -and
            (Get-AccountComparisonDigest $reference.GetOriginalBytes()) -ceq $reference.Sha256 -and
            (Get-AccountComparisonDigest $candidate.GetOriginalBytes()) -ceq $candidate.Sha256 -and
            [IO.Directory]::GetFileSystemEntries($temporary).Length -eq 0 -and
            $script:ForbiddenComparisonAttempts.Count -eq 0) (
            "Comparison changed a recorded decision, changed evidence, or attempted acquisition for $name."
        )
    }

    $namedRule = 'ACCOUNT.DISABLED_STATE'
    $namedVersion = 'disabled-state-v1'
    $otherSubject = [guid]'22222222-2222-4222-8222-222222222222'
    $namedFields = @{
        artifactId = 'named-comparison-fixture'
        ruleId = $namedRule
        ruleVersion = $namedVersion
        flagSet = $null
        recordedOutcome = 'Finding'
        recordedReason = 'AccountDisabledSet'
    }
    $namedProfileFields = $approvedProfileFields.Clone()
    $namedProfileFields.RuleId = $namedRule
    $namedProfileFields.SubjectGuid = $subject
    $namedScope = [ADAnalyzer.Assessment.Profile]::new($namedProfileFields)
    $namedProfileFields.SubjectGuid = $otherSubject
    $otherNamedScope = [ADAnalyzer.Assessment.Profile]::new($namedProfileFields)
    $disabledReference = Read-ComparisonFixture 'named-reference' $earlier $namedFields
    $namedProbes = [ordered]@{
        EnabledChange = @{
            Fields = @{
                enabled = $true
                recordedOutcome = 'ScopedNonfinding'
                recordedReason = 'AccountDisabledClear'
            }
            Status = 'Changed'
            Reason = 'DecisiveAccountFactsChanged'
            Enabled = $true
        }
        SameFactWithoutPasswordFlag = @{
            Fields = @{
                recordedOutcome = 'Unknown'
                recordedReason = 'SavedDecisionDiffers'
            }
            OmitPasswordFlag = $true
            DirectAdmission = $true
            Status = 'Unchanged'
            Reason = 'DecisiveAccountFactsUnchanged'
            Enabled = $false
        }
        WrongProfileSubject = @{
            WrongProfile = $true
            Status = 'Incomparable'
            Reason = 'ComparisonProvenanceMismatch'
        }
        WrongApprovedSubject = @{
            WrongSubject = $true
            Status = 'Incomparable'
            Reason = 'ComparisonProvenanceMismatch'
        }
        WrongCandidateSubject = @{
            Fields = @{ subjectGuid = $otherSubject.ToString('D') }
            Status = 'Incomparable'
            Reason = 'ComparisonProvenanceMismatch'
        }
        WrongSource = @{
            Fields = @{ sourceId = 'different-directory-source' }
            Status = 'Incomparable'
            Reason = 'ComparisonProvenanceMismatch'
        }
        WrongReaderView = @{
            Fields = @{ readerViewId = 'different-reader-view' }
            Status = 'Incomparable'
            Reason = 'ComparisonProvenanceMismatch'
        }
        WrongApprovedObservation = @{
            WrongTime = $true
            Status = 'Incomparable'
            Reason = 'ComparisonProvenanceMismatch'
        }
        SameObservation = @{
            SameTime = $true
            Status = 'Incomparable'
            Reason = 'CandidateObservationNotNewer'
        }
        UnknownReader = @{
            Fields = @{ readerViewVerified = $false }
            Status = 'Limited'
            Reason = 'ReaderViewUnverified'
        }
        DeclinedReader = @{
            DeclineReader = $true
            Status = 'Limited'
            Reason = 'ReaderViewUnverified'
        }
        Nonterminal = @{
            Fields = @{ terminalCoverageVerified = $false }
            Status = 'Limited'
            Reason = 'PageIncomplete'
        }
        DeclinedCoverage = @{
            DeclineCoverage = $true
            Status = 'Limited'
            Reason = 'PageIncomplete'
        }
        UnqualifiedSubject = @{
            Fields = @{ eligible = $null }
            Status = 'Limited'
            Reason = 'SubjectEligibilityUnverified'
        }
        MissingEnabled = @{
            Fields = @{ enabled = $null }
            Status = 'Limited'
            Reason = 'DecisiveAccountFactUnavailable'
        }
        ForeignFlagFalse = @{
            Fields = @{ flagSet = $false }
            Status = 'Limited'
            Reason = 'DecisiveAccountFactUnavailable'
        }
        ForeignFlagTrue = @{
            Fields = @{ flagSet = $true }
            Status = 'Limited'
            Reason = 'DecisiveAccountFactUnavailable'
        }
        WrongRuleVersion = @{
            Fields = @{ ruleVersion = '1' }
            Status = 'Incomparable'
            Reason = 'AccountRuleNotComparable'
        }
        WrongApprovedVersion = @{
            WrongVersion = $true
            Status = 'Incomparable'
            Reason = 'AccountRuleNotComparable'
        }
        CrossRule = @{
            Fields = @{
                ruleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
                ruleVersion = '1'
                flagSet = $true
            }
            Status = 'Incomparable'
            Reason = 'AccountRuleNotComparable'
        }
        ConflictingVersion = @{
            Fields = @{
                artifactVersion = 'named-reference'
                ruleVersion = '1'
                sourceId = 'different-directory-source'
            }
            Status = 'Incomparable'
            Reason = 'ArtifactVersionConflict'
        }
    }
    foreach ($name in $namedProbes.Keys) {
        $probe = $namedProbes[$name]
        $fields = $namedFields.Clone()
        if ($probe.Fields) {
            foreach ($field in $probe.Fields.Keys) {
                $fields[$field] = $probe.Fields[$field]
            }
        }
        $observed = if ($probe.SameTime) { $earlier } else { $later }
        $approvedTime = if ($probe.WrongTime) { $observed.AddTicks(1) } else { $observed }
        $approvedScope = if ($probe.WrongProfile) { $otherNamedScope } else { $namedScope }
        $approvedSubject = if ($probe.WrongSubject) { $otherSubject } else { $subject }
        $approvedVersion = if ($probe.WrongVersion) { '1' } else { $namedVersion }
        $selection = @{
            Name = "named-$name"
            Time = $observed
            Overrides = $fields
            OmitPasswordFlag = [bool]$probe.OmitPasswordFlag
            DirectAdmission = [bool]$probe.DirectAdmission
        }
        $candidate = Read-ComparisonFixture @selection
        $originalDecision = $disabledReference.Recorded
        $candidateDecision = $candidate.Recorded
        Assert-AccountComparison ([IO.Directory]::GetFileSystemEntries($temporary).Length -eq 0) (
            'Named comparison started before both approved files were closed and removed.'
        )
        $compared = $disabledReference.Compare(
            $candidate, $approvedScope, $approvedVersion, $approvedSubject, $earlier, $approvedTime,
            -not $probe.DeclineReader, -not $probe.DeclineCoverage
        )
        $expectedSubject = if ($null -ne $probe.Enabled) { $subject }
        Assert-AccountComparison ($compared -is [ADAnalyzer.Assessment.AccountEvidenceComparison] -and
            $compared.Status -ceq $probe.Status -and $compared.Reason -ceq $probe.Reason -and
            [object]::Equals($compared.ObjectGuid, $expectedSubject) -and
            [object]::Equals($compared.EnabledChanged, $probe.Enabled) -and $null -eq $compared.PasswordNeverExpiresChanged -and
            $compared.ReferenceSha256 -ceq $disabledReference.Sha256 -and $compared.CandidateSha256 -ceq $candidate.Sha256 -and
            $compared.ReferenceObservedAt.EqualsExact($earlier) -and $compared.CandidateObservedAt.EqualsExact($observed)) (
            "Unexpected named evidence comparison for $name. Expected $($probe.Status)/$($probe.Reason), received $($compared.Status)/$($compared.Reason)."
        )
        Assert-AccountComparison ([object]::ReferenceEquals($disabledReference.Recorded, $originalDecision) -and
            [object]::ReferenceEquals($candidate.Recorded, $candidateDecision) -and
            (Get-AccountComparisonDigest $disabledReference.GetOriginalBytes()) -ceq $disabledReference.Sha256 -and
            (Get-AccountComparisonDigest $candidate.GetOriginalBytes()) -ceq $candidate.Sha256 -and
            [IO.Directory]::GetFileSystemEntries($temporary).Length -eq 0 -and
            $script:ForbiddenComparisonAttempts.Count -eq 0) (
            "Named comparison changed a decision or artifact, or attempted acquisition for $name."
        )
    }

    $refusals = 0
    try {
        $unadmitted = Read-ComparisonFixture 'invalid-second' $later -RejectDigest
        $null = $reference.Compare($unadmitted, $scope, '1', $subject, $earlier, $later, $true, $true)
    }
    catch {
        if ($_.Exception.GetBaseException().Message -like '*approved bytes*') { $refusals++ }
    }
    try {
        $null = $reference.Compare($null, $scope, '1', $subject, $earlier, $later, $true, $true)
    }
    catch {
        $errorCause = $_.Exception.GetBaseException()
        if ($errorCause -is [ArgumentNullException] -and $errorCause.ParamName -ceq 'candidate') { $refusals++ }
    }
    Assert-AccountComparison ($refusals -eq 2 -and $script:ForbiddenComparisonAttempts.Count -eq 0 -and
        [IO.Directory]::GetFileSystemEntries($temporary).Length -eq 0 -and @(
            [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
                $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management'
            }
        ).Count -eq 0) 'Invalid second evidence escaped refusal or the cold route reached an unexpected effect.'
    Write-Host 'PASS unpacked fixture-backed account evidence-only comparison via Class'
    Write-Host ('PASS bounded disabled-state account comparison ' + $namedProbes.Count + ' cases')
}
finally {
    [IO.Directory]::Delete($temporary, $true)
}
