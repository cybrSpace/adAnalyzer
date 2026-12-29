# Run inside the existing packaged catalog process, before another factory initializes the types.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][ValidateSet('Class','Command')][string]$Loader
)
$ErrorActionPreference = 'Stop'
$factory = Get-Command New-ADAnalyzer -CommandType Function
if ($factory.ScriptBlock.File -ine (Join-Path $PackageRoot 'bin/AssessmentHost.ps1')) {
    throw 'Wrong inventory factory.'
}
$ledger = @{ Approvals=0; Reads=0; Ambient=0; Mode='normal'; LastGrant=$null; LastRow=$null }
function Deny-Ambient { $ledger.Ambient++; throw 'Unapproved call.' }
foreach ($name in 'Get-ADObject','Get-ADUser','Get-ADDomain','Get-ADRootDSE','Get-CimInstance',
    'Invoke-RestMethod','Invoke-WebRequest','Resolve-DnsName','Invoke-Command','New-PSDrive') {
    Set-Alias -Scope Local -Name $name -Value Deny-Ambient
}

# Never evaluate the Markdown. Compare it with the reviewed, executable example.
$example = {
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
}
$reviewed = ($example.ToString() -replace '(?m)^    ', '').Trim().Replace("`r`n","`n")
$guide = [IO.File]::ReadAllText((Join-Path $PackageRoot 'README.md')).Replace("`r`n","`n")
if (!$guide.Contains($reviewed)) { throw 'Review the inventory example and both expected outcomes.' }
$results = @(. $example)
if ($results.Count -ne 2 -or $results[0].Status -cne 'IdentityMatched' -or
    $results[0].ReadAttempts -ne 1 -or $results[1].Status -cne 'Unknown' -or
    $results[1].Reason -cne 'ApprovalNotCurrent' -or $results[1].ReadAttempts -ne 0) {
    throw 'The packaged inventory example changed.'
}

# Independent fixture state, including the grant revision and the observed object.
$original = [guid]'6fad4e1d-5e16-4d6e-8801-b7fa768aeccc'
$other = [guid]'167773bf-aa83-4374-b3b4-caa769847960'
$record = @{
    Operation='AdminSDHolder.Identity'; DomainId='north.example.invalid'; ScopeId='north'
    SourceId='onboarding'; Version=3; AuthorityId='records'; ReaderId='reviewer'; ReaderViewId='read-only'
    Approved=$true; ApprovalId='approval-3'; ExpiresUtc=$enrollment.ExpiresUtc
    MaximumDuration=[TimeSpan]::FromSeconds(10); ObjectId=$original
}
$current = $record.Clone()
$row = $observation.Clone()
$seen = [Collections.Generic.HashSet[guid]]::new()
function Assert-Request($Request) {
    if (!$seen.Add($Request.RequestId) -or $Request.RequestId -eq [guid]::Empty -or
        $Request.DomainId -cne 'north.example.invalid' -or $Request.ScopeId -cne 'north' -or
        $Request.Operation -cne 'AdminSDHolder.Identity' -or $Request.SourceId -cne 'onboarding' -or
        $Request.AuthorityId -cne 'records' -or $Request.ReaderId -cne 'reviewer' -or
        $Request.ReaderViewId -cne 'read-only' -or $Request.Remaining.TotalSeconds -gt 10 -or
        $Request.Remaining.Ticks -le 0 -or $Request.PSObject.Properties['ObjectId']) {
        $ledger.Ambient++
        throw 'Unexpected request.'
    }
}
$confirm = {
    param($r)
    $ledger.Approvals++
    Assert-Request $r
    if ($ledger.Mode -eq 'throwApproval') { throw 'private-canary' }
    if ($ledger.Mode -eq 'replayApproval') { return $ledger.LastGrant }
    if ($ledger.Mode -eq 'missing') { return }
    if ($ledger.Mode -eq 'cancel') { $ledger.Cancellation.Cancel() }
    $grant = $current + @{RequestId=$r.RequestId; ObservedAt=[DateTimeOffset]::UtcNow}
    if ($ledger.Mode -eq 'duplicate') { $grant }
    if ($ledger.Mode -eq 'oldTime') { $grant.ObservedAt=$r.StartedAt.AddTicks(-1) }
    if ($ledger.Mode -eq 'future') { $grant.ObservedAt=$r.StartedAt.AddDays(1) }
    $ledger.LastGrant=$grant
    $grant
}
$read = {
    param($r)
    $ledger.Reads++
    Assert-Request $r
    if ($ledger.Mode -eq 'throwRead') { throw 'private-canary' }
    if ($ledger.Mode -eq 'replayRow') { return $ledger.LastRow }
    $reply = $row + @{RequestId=$r.RequestId; ObservedAt=[DateTimeOffset]::UtcNow}
    if ($ledger.Mode -eq 'oldRow') { $reply.ObservedAt=$r.StartedAt.AddTicks(-1) }
    if ($ledger.Mode -eq 'duplicateRow') { $reply }
    $ledger.LastRow=$reply
    $reply
}
function Assert-Outcome($Owner, $Intent, $Why, [int]$Reads, [int]$Approvals=1) {
    $ledger.Reads=0
    $ledger.Approvals=0
    $result=$Owner.Scan($Intent)
    $positive=$Why -ceq 'ApprovedIdentityObserved'
    if ($result.Reason -cne $Why -or $result.ReadAttempts -ne $Reads -or
        $ledger.Reads -ne $Reads -or $ledger.Approvals -ne $Approvals -or $ledger.Ambient -or
        ($null -ne $result.ObservedAt) -ne $positive -or
        $result.Status -cne @('Unknown','IdentityMatched')[[int]$positive] -or
        ($result | ConvertTo-Json -Compress) -match 'private-canary|approval-3|6fad4e1d|north.example') {
        throw "Unexpected inventory result for $Why ($($result.Reason), $($ledger.Approvals), $($ledger.Reads))."
    }
    $ledger.Mode='normal'
}

$make = @{InventorySelection=$selection; CurrentApproval=$confirm; RecordSource=$read}
$missing = & $factory @make
$pending = $record.Clone()
$pending.Approved = $false
$waiting = & $factory @make -ApprovedInventory $pending
$expired = $record.Clone()
$expired.ExpiresUtc = [DateTimeOffset]::UtcNow
$past = & $factory @make -ApprovedInventory $expired
$owner = & $factory @make -ApprovedInventory $enrollment
$direct = [ADAnalyzer.Assessment.InventoryReview]::new($selection, $enrollment, $confirm, $read)
$intent = $owner.Plan()
if ($ledger.Reads -or $ledger.Approvals -or $ledger.Ambient) { throw 'Plan performed I/O.' }
Assert-Outcome $missing $missing.Plan() ApprovalRequired 0 0
Assert-Outcome $waiting $waiting.Plan() ApprovalRequired 0 0
Assert-Outcome $past $past.Plan() ApprovalExpired 0 0
$refused=$false
try { $null=$owner.Scan($direct.Plan()) } catch { $refused=$true }
if (!$refused -or $ledger.Reads -or $ledger.Approvals) { throw 'Foreign plan accepted.' }
foreach ($key in 'DomainId','SourceId','ScopeId','ReaderViewId') {
    $wrong=$record.Clone()
    $wrong[$key]='unrelated'
    $refused=$false
    try { $null=& $factory @make -ApprovedInventory $wrong } catch { $refused=$true }
    if (!$refused -or $ledger.Reads -or $ledger.Approvals) { throw "Pre-existing $key mismatch accepted." }
}
$refused=$false
try { $null=& $factory -InventorySelection $selection -CurrentApproval $confirm -RecordSource $confirm } catch { $refused=$true }
if (!$refused -or $ledger.Reads -or $ledger.Approvals) { throw 'Same callback accepted for both owners.' }
$renewal=$selection.Clone()
$renewal.Version=4
$enrollment.ObjectId=$other
$selection.ScopeId='changed'
Assert-Outcome $owner $intent ApprovedIdentityObserved 1
$ledger.Mode='replayApproval'
Assert-Outcome $owner $intent ApprovalNotCurrent 0
$ledger.Mode='replayRow'
Assert-Outcome $owner $intent UnqualifiedObservation 1
foreach ($change in @(
    @{Approved=$false}, @{Approved='true'}, @{Version=4}, @{ApprovalId='replacement'},
    @{DomainId='south.example.invalid'}, @{ScopeId='south'}, @{SourceId='copy'},
    @{ObjectId=$other}, @{ReaderId='guest'}, @{ReaderViewId='partial'}, @{AuthorityId='other'},
    @{Operation='other'}, @{ExpiresUtc=[DateTimeOffset]::UtcNow}, @{MaximumDuration=[TimeSpan]::FromSeconds(15)}
)) {
    $current = $record.Clone()
    foreach ($key in $change.Keys) { $current[$key]=$change[$key] }
    Assert-Outcome $owner $intent ApprovalNotCurrent 0
}
$current=$record.Clone()
foreach ($mode in 'throwApproval','duplicate','missing','oldTime','future') {
    $ledger.Mode=$mode
    $why=if ($mode -in 'future','oldTime') {'ApprovalNotCurrent'} else {'ApprovalUnavailable'}
    Assert-Outcome $owner $intent $why 0
}
foreach ($field in 'Visible','Complete','DomainId','AuthorityId','ReaderViewId','SourceId','ScopeId') {
    $row=$observation.Clone()
    $row[$field]=$false
    Assert-Outcome $owner $intent UnqualifiedObservation 1
}
foreach ($bad in @($original.ToString(),[guid]::Empty)) {
    $row=$observation.Clone()
    $row.ObjectId=$bad
    Assert-Outcome $owner $intent UnqualifiedObservation 1
}
$row=$observation.Clone()
$row.ObjectId=$other
Assert-Outcome $owner $intent IdentityChanged 1
# Only a new enrollment and fresh confirmation can qualify the replacement.
$current=$record.Clone()
$current.Version=4
$current.ObjectId=$other
$current.ApprovalId='approval-4'
$row.Version=4
$renewed=& $factory -InventorySelection $renewal -ApprovedInventory $current -CurrentApproval $confirm -RecordSource $read
Assert-Outcome $owner $intent ApprovalNotCurrent 0
Assert-Outcome $renewed $renewed.Plan() ApprovedIdentityObserved 1
Assert-Outcome $owner $intent ApprovalNotCurrent 0
$current=$record.Clone()
$row=$observation.Clone()
foreach ($mode in 'throwRead','duplicateRow','oldRow') {
    $ledger.Mode=$mode
    $why=if ($mode -eq 'oldRow') {'UnqualifiedObservation'} else {'RecordUnavailable'}
    Assert-Outcome $owner $intent $why 1
}
$ledger.Cancellation=[Threading.CancellationTokenSource]::new()
try {
    $ledger.Mode='cancel'
    $ledger.Approvals=0
    $ledger.Reads=0
    $cancelled=$false
    try { $null=$owner.Scan($intent,$ledger.Cancellation.Token) }
    catch { $cancelled=$_.Exception.GetBaseException() -is [OperationCanceledException] }
    if (!$cancelled -or $ledger.Reads -or $ledger.Approvals -ne 1) { throw 'Dispatch ignored cancellation.' }
    $cancelled=$false
    try { $null=$owner.Scan($intent,$ledger.Cancellation.Token) }
    catch { $cancelled=$_.Exception.GetBaseException() -is [OperationCanceledException] }
    if (!$cancelled -or $ledger.Reads -or $ledger.Approvals -ne 1) { throw 'Cancelled intake asked for approval.' }
} finally { $ledger.Cancellation.Dispose() }
$ledger.Mode='normal'
Assert-Outcome $direct $direct.Plan() ApprovedIdentityObserved 1
Assert-Outcome $owner $intent ApprovedIdentityObserved 1
Write-Host "PASS current host approval at inventory dispatch via $Loader"

# Verify the printed, inert DACL example with its own approval and raw response.
$daclExample = {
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
}
$published = ($daclExample.ToString() -replace '(?m)^    ', '').Trim().Replace("`r`n","`n")
if (!$guide.Contains($published)) { throw 'Review the DACL example and both expected outcomes.' }
$observations = @(& $daclExample)
if ($observations.Count -ne 2 -or $observations[0].Status -cne 'ConditionPresent' -or
    $observations[0].Reason -cne 'InheritanceEnabled' -or $observations[0].ReadAttempts -ne 1 -or
    !$observations[0].EvidenceId -or $observations[1].Status -cne 'Unknown' -or
    $observations[1].Reason -cne 'ApprovalNotCurrent' -or $observations[1].ReadAttempts -ne 0 -or
    $observations[1].EvidenceId -or $ledger.Ambient) {
    throw 'The packaged DACL example changed.'
}
Write-Host "PASS packaged DACL example and withdrawal via $Loader"
