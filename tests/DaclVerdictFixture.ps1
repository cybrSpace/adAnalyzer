# Run from the packaged catalog fixture after the inventory factory has loaded the engine.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][ValidateSet('Class','Command')][string]$Loader
)
$ErrorActionPreference = 'Stop'
$factory = Get-Command New-ADAnalyzer -CommandType Function
if ($factory.ScriptBlock.File -ine (Join-Path $PackageRoot 'bin/AssessmentHost.ps1')) {
    throw 'Wrong DACL inventory factory.'
}

# AdminSDHolder-source-independent-fixture-spec.json
# SHA-256 e4dba6ebafcfbc2139cca6ad4249fd8c01fb8ddd3fc08cf96b8b3a0159299c74
# Bind synthetic observations to the actual request window instead of replaying the example clock.
$domain = [guid]'22506306-9e4b-4056-9994-632984197831'
$original = [guid]'6fad4e1d-5e16-4d6e-8801-b7fa768aeccc'
$other = [guid]'167773bf-aa83-4374-b3b4-caa769847960'
$context = 'DC=north,DC=example,DC=invalid'
$dn = 'CN=AdminSDHolder,CN=System,DC=north,DC=example,DC=invalid'
$selection = @{
    Operation='AdminSDHolder.DaclInheritance'; DomainId='north.example.invalid'; ScopeId='north'
    SourceId='onboarding'; Version=3; AuthorityId='records'; ReaderId='reviewer'; ReaderViewId='read-only'
    DomainGuid=$domain; DirectoryHost='dc1.north.example.invalid'
}
$enrollment = $selection + @{
    Approved=$true; ApprovalId='dacl-approval-3'; ExpiresUtc=[DateTimeOffset]::UtcNow.AddMinutes(5)
    MaximumDuration=[TimeSpan]::FromSeconds(10); ObjectId=$original
}
$current = $enrollment.Clone()
$source = @{
    Authenticated=$true; DirectoryHost='dc1.north.example.invalid'; DomainGuid=$domain; NamingContext=$context
    ReaderId='reviewer'; ReaderViewId='read-only'; SourceId='onboarding'
}
$binding = $source.Clone()
$ledger = @{
    Events=[Collections.Generic.List[string]]::new(); Seen=[Collections.Generic.HashSet[guid]]::new()
    Mode=''; Request=$null; Challenge=$null; Searched=$null; Observed=$null
}
function Deny-DaclAmbient {
    # InvocationName may be the call operator when an AliasInfo is invoked.
    $ledger.Events.Add('ambient')
    throw 'Unapproved ambient call.'
}
foreach ($name in 'Get-ADObject','Get-ADDomain','Get-ADRootDSE','Get-ADDomainController','Get-ADUser',
    'Get-ADGroupMember','Get-Acl','Get-CimInstance','Invoke-RestMethod','Invoke-WebRequest',
    'Resolve-DnsName','Test-NetConnection','Invoke-Command','New-PSDrive') {
    Set-Alias -Scope Local -Name $name -Value Deny-DaclAmbient
}

# A02. A caught discovery or probe must still be visible before any real plan is built.
foreach ($name in 'Get-ADRootDSE','Resolve-DnsName') {
    $guard = Get-Alias -Name $name
    if ($guard.Name -cne $name -or $guard.Definition -cne 'Deny-DaclAmbient') { throw 'Missing synthetic ambient guard.' }
    try { & $guard } catch {}
    if (($ledger.Events -join '|') -cne 'ambient') { throw 'The ambient observer missed a caught call.' }
    $ledger.Events.Clear()
}

$confirm = {
    param($request)
    $ledger.Events.Add('approve')
    $ledger.Challenge = $request
    if ($ledger.Mode -ceq 'cancelApproval') { $ledger.Token.Cancel() }
    $current + @{RequestId=$request.RequestId; ObservedAt=[DateTimeOffset]::UtcNow}
}
$search = {
    param($request)
    $ledger.Events.Add('search')
    $ledger.Searched = $request
    if ($ledger.Mode -ceq 'throwSearch') { throw 'private-dacl-canary' }
    if ($ledger.Mode -ceq 'cancelSearch') { $ledger.Token.Cancel() }
    $ledger.Observed = [DateTimeOffset]::UtcNow
    $reply = @{
        RequestId=$request.RequestId; ObservedAt=$ledger.Observed; Complete=$row.Complete; Visible=$row.Visible
    }
    foreach ($field in $request.Target.Fields) {
        switch -CaseSensitive ($field) {
            'objectGUID' { $reply.ObjectGuid = $row.ObjectGuid }
            'distinguishedName' { $reply.DistinguishedName = $row.DistinguishedName }
            'nTSecurityDescriptor' { $reply.SecurityDescriptor = $row.SecurityDescriptor }
            default { $reply[$field] = $row[$field] }
        }
    }
    switch ($ledger.Mode) {
        'omit' { $reply.Remove('SecurityDescriptor') }
        'stale' { $reply.ObservedAt = $request.StartedAt.AddTicks(-1) }
        'replay' { $reply.RequestId = $ledger.Challenge.RequestId }
        'duplicate' { $reply }
    }
    $reply
}
$close = {
    $ledger.Events.Add('close')
    if ($ledger.Mode -cin 'closeFailure','cancelSearch') { throw 'private-dacl-canary' }
}
$open = {
    param($request)
    $ledger.Events.Add('open')
    $ledger.Request = $request
    if ($ledger.Mode -ceq 'throwOpen') { throw 'private-dacl-canary' }
    if ($ledger.Mode -ceq 'unbound') { return @{Status='ConditionAbsent'; DaclProtected=$true} }
    $bound = $binding + @{RequestId=$request.RequestId}
    if ($ledger.Mode -ceq 'wrongBinding') { $bound.RequestId = $ledger.Challenge.RequestId }
    [ADAnalyzer.Assessment.DaclSession]::new($bound,$search,$close)
}

function Assert-DaclTarget($Target) {
    if ($null -eq $Target -or $Target.DomainGuid -ne $domain -or
        $Target.DirectoryHost -cne 'dc1.north.example.invalid' -or $Target.NamingContext -cne $context -or
        $Target.DistinguishedName -cne $dn -or $Target.SearchScope -cne 'Base' -or
        ($Target.Fields -join '|') -cne 'objectGUID|distinguishedName|nTSecurityDescriptor' -or
        $Target.DescriptorSections -cne 'Dacl' -or $Target.FollowReferrals -isnot [bool] -or $Target.FollowReferrals -or
        !$Target.RequiresVisibility -or !$Target.RequiresCompleteResponse) {
        throw 'The single approved target, projection or referral policy changed.'
    }
}
function Assert-DaclCalls([string]$Name, [string]$Expected) {
    $actual = $ledger.Events -join ' '
    if ($actual -cne $Expected) { throw "Unexpected calls for $Name [$actual] expected [$Expected]." }
    foreach ($r in $ledger.Challenge,$ledger.Request) {
        if ($null -eq $r) { continue }
        Assert-DaclTarget $r.Target
        if (!$ledger.Seen.Add($r.RequestId) -or $r.RequestId -eq [guid]::Empty -or
            $r.Operation -cne 'AdminSDHolder.DaclInheritance' -or $r.DomainId -cne 'north.example.invalid' -or
            $r.ScopeId -cne 'north' -or $r.ReaderId -cne 'reviewer' -or $r.ReaderViewId -cne 'read-only' -or
            $r.AuthorityId -cne 'records' -or $r.SourceId -cne 'onboarding' -or $r.PSObject.Properties['ObjectId'] -or
            $r.Remaining.Ticks -le 0 -or $r.Remaining.TotalSeconds -gt 10) { throw "Wrong request for $Name." }
    }
    if ($null -ne $ledger.Searched -and ![object]::ReferenceEquals($ledger.Request,$ledger.Searched)) {
        throw "Search substituted a different request for $Name."
    }
    $ledger.Events.Clear()
    $ledger.Challenge = $ledger.Request = $ledger.Searched = $ledger.Observed = $null
    $ledger.Mode = ''
}

$ledger.Mode = 'throwOpen'
try { $null = & $open $null } catch {}
Assert-DaclCalls calibration 'open'
$make = @{InventorySelection=$selection; CurrentApproval=$confirm; RecordSource=$open}
foreach ($field in 'DomainGuid','DirectoryHost','Operation') {
    $mismatch = $enrollment.Clone()
    $mismatch[$field] = switch ($field) {
        'Operation' { 'AdminSDHolder.Identity' }
        'DirectoryHost' { 'dc2.north.example.invalid' }
        'DomainGuid' { $other }
    }
    $refused = $false
    try { $null = & $factory @make -ApprovedInventory $mismatch }
    catch { $refused = $_.Exception.GetBaseException() -is [ArgumentException] }
    if (!$refused) { throw "Unrelated enrollment accepted for $field." }
}
$missing = & $factory @make
$authorize = [System.Func[ADAnalyzer.Assessment.InventoryRequest,object]]$confirm
$connect = [System.Func[ADAnalyzer.Assessment.InventoryRequest,object]]$open
$lookup = [System.Func[ADAnalyzer.Assessment.InventoryRequest,object]]$search
$release = [System.Action]$close
foreach ($kind in 'approve','open','search','close') {
    $refused = $false
    try {
        switch ($kind) {
            'approve' { $null = [ADAnalyzer.Assessment.InventoryReview]::new($selection,$enrollment,
                [Delegate]::Combine($authorize,$authorize),$connect) }
            'open' { $null = [ADAnalyzer.Assessment.InventoryReview]::new($selection,$enrollment,
                $authorize,[Delegate]::Combine($connect,$connect)) }
            'search' { $null = [ADAnalyzer.Assessment.DaclSession]::new($binding,
                [Delegate]::Combine($lookup,$lookup),$release) }
            'close' { $null = [ADAnalyzer.Assessment.DaclSession]::new($binding,
                $lookup,[Delegate]::Combine($release,$release)) }
        }
    }
    catch { $refused = $_.Exception.GetBaseException() -is [ArgumentException] }
    if (!$refused) { throw "Multiple $kind callbacks were accepted for a single dispatch." }
}
Assert-DaclCalls multicast ''
$pending = $enrollment.Clone()
$pending.Approved = $false
$waiting = & $factory @make -ApprovedInventory $pending
$expired = $enrollment.Clone()
$expired.ExpiresUtc = [DateTimeOffset]::UtcNow
$past = & $factory @make -ApprovedInventory $expired
$approved = $enrollment.Clone()
$owner = & $factory @make -ApprovedInventory $approved
$direct = [ADAnalyzer.Assessment.InventoryReview]::new($selection,$approved,$confirm,$open)
$approved.ObjectId = $other
$selection.DirectoryHost = 'dc2.north.example.invalid'
foreach ($review in $owner,$direct) {
    $plan = $review.Plan()
    Assert-DaclTarget $plan.Target
    $sync = [Collections.ICollection].GetProperty('SyncRoot').GetValue($plan.Target.Fields)
    if ($sync -is [Collections.IList]) { throw 'The frozen DACL projection exposed its backing list.' }
    $projection = $plan | ConvertTo-Json -Depth 6 -Compress
    if ($plan.DomainId -cne 'north.example.invalid' -or $plan.ScopeId -cne 'north' -or
        $plan.SourceId -cne 'onboarding' -or $plan.ReaderViewId -cne 'read-only' -or $plan.ReaderId -cne 'reviewer' -or
        $plan.Operation -cne 'AdminSDHolder.DaclInheritance' -or $plan.ObjectId -ne $original -or
        $projection -notmatch [regex]::Escape($dn) -or $projection -notmatch $original.ToString('D') -or
        $projection -notmatch 'nTSecurityDescriptor' -or $projection -match 'SACL|owner|memberOf|adminCount') {
        throw 'The explicit DACL plan changed its logical scope.'
    }
}
Assert-DaclCalls Plan ''

function Assert-DaclVerdict($Name, $Reason, $Status='Unknown', $Calls='approve open search close', $Review=$owner) {
    $result = $Review.Scan($Review.Plan())
    $decisive = $Status -cne 'Unknown'
    if ($result.Status -cne $Status -or $result.Reason -cne $Reason -or
        $result.ReadAttempts -ne [int]($Calls -cmatch 'open') -or
        ($decisive -and ($result.ObservedAt -ne $ledger.Observed -or
            $result.EvidenceId -cne $ledger.Request.RequestId.ToString('D'))) -or
        (!$decisive -and ($null -ne $result.EvidenceId -or $null -ne $result.ObservedAt)) -or
        ($result | ConvertTo-Json -Compress) -match 'private-dacl-canary|dacl-approval-3|north.example|6fad4e1d') {
        throw "Unexpected DACL verdict for $Name ($($result.Status), $($result.Reason), $($result.ReadAttempts))."
    }
    Assert-DaclCalls $Name $Calls
}
Assert-DaclVerdict missing ApprovalRequired -Calls '' -Review $missing
Assert-DaclVerdict pending ApprovalRequired -Calls '' -Review $waiting
Assert-DaclVerdict expired ApprovalExpired -Calls '' -Review $past
foreach ($change in @(
    @{Approved=$false}, @{Operation='AdminSDHolder.Identity'}, @{ObjectId=$other}, @{Version=4},
    @{DomainId='south.example.invalid'}, @{DomainGuid=[guid]'73917905-46c4-4748-b40c-e2af37facc61'},
    @{DirectoryHost='dc2.north.example.invalid'}, @{ReaderViewId='partial'}, @{ReaderId='guest'},
    @{SourceId='copy'}, @{AuthorityId='other'}, @{ScopeId='south'}, @{ApprovalId='replacement'}
)) {
    $current = $enrollment.Clone()
    foreach ($key in $change.Keys) { $current[$key] = $change[$key] }
    Assert-DaclVerdict "withdrawn $key" ApprovalNotCurrent -Calls 'approve'
}
$current = $enrollment.Clone()

# Independent self-relative descriptor with a single explicit access-allowed ACE for S-1-1-0.
$clear = [byte[]]@(
    1,0,4,128, 0,0,0,0, 0,0,0,0, 0,0,0,0, 20,0,0,0,
    2,0,28,0,1,0,0,0,
    0,0,20,0,16,0,0,0, 1,1,0,0,0,0,0,1,0,0,0,0
)
$protected = $clear.Clone()
$protected[3] = 0x90
$row = @{
    Visible=$true; Complete=$true; ObjectGuid=$original.ToByteArray(); DistinguishedName=$dn
    SecurityDescriptor=$clear; adminCount=0; memberOf=@()
}
Assert-DaclVerdict R01 InheritanceEnabled ConditionPresent
$row.SecurityDescriptor = $protected
Assert-DaclVerdict R02 DaclProtected ConditionAbsent
$ledger.Mode = 'omit'
Assert-DaclVerdict R03 DaclUnreadable
$row.SecurityDescriptor = $null
Assert-DaclVerdict nullDescriptor DaclUnreadable
$row.Visible = $false
Assert-DaclVerdict R04 UnqualifiedObservation
$row.Visible = $true
$row.SecurityDescriptor = [byte[]]$protected[0..46]
Assert-DaclVerdict R05 DaclUnreadable
$absent = [byte[]]$protected[0..19]
$absent[2] = $absent[16] = 0
$row.SecurityDescriptor = $absent
Assert-DaclVerdict R06 DaclUnreadable
$row.SecurityDescriptor = [byte[]]@(
    1,0,16,160, 20,0,0,0, 0,0,0,0, 32,0,0,0, 0,0,0,0,
    1,1,0,0,0,0,0,1,0,0,0,0, 2,0,8,0,0,0,0,0
)
Assert-DaclVerdict R07 DaclUnreadable
$row.SecurityDescriptor = $protected
$row.ObjectGuid = ([guid]'b5b9a9a6-557e-4d87-b79b-e80f806b43a5').ToByteArray()
$row.DistinguishedName = 'CN=AdminSDHolder,CN=System,DC=south,DC=example,DC=invalid'
Assert-DaclVerdict R08 IdentityChanged
$row.SecurityDescriptor = $clear
$row.ObjectGuid = $other.ToByteArray()
$row.DistinguishedName = 'CN=IllustrativeObject,CN=System,DC=north,DC=example,DC=invalid'
Assert-DaclVerdict R09 IdentityChanged
$row.ObjectGuid = $original.ToByteArray()
Assert-DaclVerdict wrongName IdentityChanged
$row.DistinguishedName = $dn
$row.ObjectGuid = $other.ToByteArray()
Assert-DaclVerdict sameNameReplacement IdentityChanged
$row.ObjectGuid = $original.ToByteArray()
$row.SecurityDescriptor = $clear.Clone()
$row.SecurityDescriptor[3] = 0xa0
Assert-DaclVerdict R10 InheritanceEnabled ConditionPresent
$row.SecurityDescriptor = $clear
$row.adminCount = 1
Assert-DaclVerdict R11 InheritanceEnabled ConditionPresent
$row.adminCount = 0
$row.memberOf = @('protected-group')
Assert-DaclVerdict R12 InheritanceEnabled ConditionPresent
$row.memberOf = @()

# An empty ACL is readable. A null DACL, missing DACL or malformed ACL is not decisive.
$row.SecurityDescriptor = $absent.Clone()
$row.SecurityDescriptor[2] = 4
Assert-DaclVerdict nullDacl DaclUnreadable
$row.SecurityDescriptor = [byte[]]$clear[0..27]
$row.SecurityDescriptor[22] = 8
$row.SecurityDescriptor[24] = 0
Assert-DaclVerdict empty InheritanceEnabled ConditionPresent
$row.SecurityDescriptor[3] = 0x90
Assert-DaclVerdict emptyProtected DaclProtected ConditionAbsent
$row.SecurityDescriptor = $protected.Clone()
$row.SecurityDescriptor[20] = 4
$row.SecurityDescriptor[28] = 1
Assert-DaclVerdict deniedAce DaclProtected ConditionAbsent -Review $direct
# Revision 4 object ACE with an optional GUID before the SID.
$row.SecurityDescriptor = [byte[]]($protected[0..19] + @(4,0,48,0,1,0,0,0) +
    @(5,0,40,0,16,0,0,0,1,0,0,0) + $other.ToByteArray() + $protected[36..47])
Assert-DaclVerdict objectAce DaclProtected ConditionAbsent
$row.SecurityDescriptor[36] = 3
Assert-DaclVerdict truncatedObjectAce DaclUnreadable
foreach ($fault in @(
    @{Index=0;Value=2}, @{Index=3;Value=16}, @{Index=16;Value=24}, @{Index=20;Value=3},
    @{Index=22;Value=32}, @{Index=24;Value=2}, @{Index=30;Value=24}, @{Index=37;Value=2}
)) {
    $row.SecurityDescriptor = $protected.Clone()
    $row.SecurityDescriptor[$fault.Index] = $fault.Value
    Assert-DaclVerdict "malformed byte $($fault.Index)" DaclUnreadable
}
$row.SecurityDescriptor = $protected
$row.Complete = $false
Assert-DaclVerdict incomplete UnqualifiedObservation
$row.Complete = $true
foreach ($change in @(
    @{Authenticated=$false}, @{DirectoryHost='dc2.north.example.invalid'}, @{SourceId='copy'},
    @{DomainGuid=[guid]'73917905-46c4-4748-b40c-e2af37facc61'}, @{NamingContext='DC=south,DC=example,DC=invalid'},
    @{ReaderId='guest'}, @{ReaderViewId='partial'}
)) {
    $binding = $source.Clone()
    foreach ($key in $change.Keys) { $binding[$key] = $change[$key] }
    Assert-DaclVerdict "wrong binding $key" SourceUnverified -Calls 'approve open close'
}
$binding = $source.Clone()
$ledger.Mode = 'wrongBinding'
Assert-DaclVerdict wrongBinding SourceUnverified -Calls 'approve open close'
$ledger.Mode = 'throwOpen'
Assert-DaclVerdict throwOpen RecordUnavailable -Calls 'approve open'
$ledger.Mode = 'unbound'
Assert-DaclVerdict unbound SourceUnverified -Calls 'approve open'
foreach ($mode in 'throwSearch','duplicate','stale','replay','closeFailure') {
    $ledger.Mode = $mode
    $reason = switch ($mode) {
        'closeFailure' { 'CleanupFailed' }
        'stale' { 'UnqualifiedObservation' }
        'replay' { 'UnqualifiedObservation' }
        default { 'RecordUnavailable' }
    }
    Assert-DaclVerdict $mode $reason
}
foreach ($mode in 'cancelApproval','cancelSearch') {
    $ledger.Mode = $mode
    $ledger.Token = [Threading.CancellationTokenSource]::new()
    try {
        $cancelled = $false
        try { $null = $owner.Scan($owner.Plan(),$ledger.Token.Token) }
        catch { $cancelled = $_.Exception.GetBaseException() -is [OperationCanceledException] }
        if (!$cancelled) { throw "Cancellation was lost for $mode." }
        $expected = if ($mode -ceq 'cancelApproval') { 'approve' } else { 'approve open search close' }
        Assert-DaclCalls $mode $expected
    } finally { $ledger.Token.Dispose() }
}
Assert-DaclVerdict freshDirect DaclProtected ConditionAbsent -Review $direct
Write-Host "PASS AdminSDHolder DACL approval and scoped verdicts via $Loader"
