[CmdletBinding()]
param([Parameter(Mandatory)][string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'

function Assert-AccountComparison([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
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
            [switch]$RejectDigest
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
            $record = & $read @arguments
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
    $scope = [ADAnalyzer.Assessment.Profile]::new(@{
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
    })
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
}
finally {
    [IO.Directory]::Delete($temporary, $true)
}
