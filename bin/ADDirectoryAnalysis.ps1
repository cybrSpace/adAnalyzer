# Read-only directory assessment. No managed password values are requested.
. (Join-Path $PSScriptRoot 'ADSecret.ps1')
. (Join-Path $PSScriptRoot 'ADAccountControl.ps1')

# Hidden PowerShell fields serialize; the private .NET capsule has no properties.
if (-not ('ADAnalyzer.InternalState' -as [type])) {
    Add-Type -TypeDefinition (
        "#define ADANALYZER_CONFIGURATION`n" + [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'RuntimeSupport.cs'))
    ) -ErrorAction Stop
}

function Get-ADAnalyzerDirectoryField {
    param(
        $InputObject,
        [string]$Name,
        $Default = $null

    )
    if ($null -eq $InputObject) {
        return $Default
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if (([Collections.IDictionary]$InputObject).Contains($Name)) {
            return $InputObject[$Name]
        }
        return $Default
    }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $property) {
        return $property.Value
    }
    return $Default
}

function Get-ADAnalyzerDirectoryObservationField {
    param($Record, [string]$Name)

    # Preserve the original shape and the caller's PowerShell error scope.
    if ($null -eq $Record) {
        return $null
    }
    if ($Record -is [Collections.IDictionary]) {
        if (([Collections.IDictionary]$Record).Contains($Name)) {
            return , ($Record[$Name])
        }
        return $null
    }

    $property = $Record.PSObject.Properties[$Name]
    if ($null -ne $property) {
        return , $property.Value
    }
    return $null
}

function ConvertTo-ADAnalyzerSid {
    param($Value)
    if ($null -eq $Value) {
        return $null
    }
    $sid = Get-ADAnalyzerDirectoryField $Value 'Value'
    if ($null -ne $sid) {
        return [string]$sid
    }
    return [string]$Value
}

function ConvertTo-ADAnalyzerDirectoryDate {
    param(
        $Value,
        [switch]$FileTime

    )
    if ($null -eq $Value -or [string]::IsNullOrEmpty([string]$Value)) {
        return $null
    }
    try {
        if ($FileTime) {
            if ([long]$Value -le 0) {
                return $null
            }
            return [datetime]::FromFileTimeUtc([long]$Value)
        }
        return ([datetime]$Value).ToUniversalTime()
    }
    catch {
        return $null
    }
}

function Get-ADAnalyzerDirectoryTarget {
    param($Object)
    foreach ($name in @('DistinguishedName', 'SID', 'ObjectGuid', 'SamAccountName', 'Name')) {
        $value = Get-ADAnalyzerDirectoryField $Object $name
        if ($null -ne $value -and -not [string]::IsNullOrEmpty([string]$value)) {
            return [string]$value
        }
    }
    return 'Unknown'
}

function Test-ADAnalyzerClassificationAttribute {
    param([string]$Name)
    $Name -match '^[A-Za-z][A-Za-z0-9-]*$' -and
        -not ([ADAnalyzerSecretIndicator]::new().IsSecretName($Name))
}

class ADAnalyzerMembershipIndexBuilder {
    [object] Build([object[]]$Groups) {
        $byDn = @{}
        $bySid = @{}
        foreach ($group in $Groups) {
            $dn = [string](Get-ADAnalyzerDirectoryField $group 'DistinguishedName')
            $sid = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $group 'SID' (Get-ADAnalyzerDirectoryField $group 'objectSid'))
            if ($dn) {
                $byDn[$dn] = $group
            }
            if ($sid) {
                $bySid[$sid] = $group
            }
        }
        return [pscustomobject]@{
            ByDn = $byDn
            BySid = $bySid
        }
    }
}

class ADAnalyzerMembershipGraph {
    hidden [object]$State

    ADAnalyzerMembershipGraph() {
        $this.Initialize(@())
    }

    ADAnalyzerMembershipGraph([object[]]$Groups) {
        $this.Initialize($Groups)
    }

    hidden [void] Initialize([object[]]$Groups) {
        $snapshots = [Collections.Generic.List[object]]::new()
        foreach ($group in $Groups) {
            $parents = [Collections.Generic.List[string]]::new()
            foreach ($parent in @(Get-ADAnalyzerDirectoryField $group 'MemberOf' @())) {
                if ($parent) {
                    $parents.Add([string]$parent)
                }
            }

            $snapshots.Add([pscustomobject]@{
                    DistinguishedName = [string](Get-ADAnalyzerDirectoryField $group 'DistinguishedName')
                    SID = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $group 'SID' (Get-ADAnalyzerDirectoryField $group 'objectSid'))
                    MemberOf = $parents.ToArray()
                })
        }

        $builder = [ADAnalyzerMembershipIndexBuilder]::new()
        $index = $builder.Build($snapshots.ToArray())
        $this.State = [Activator]::CreateInstance(
            ('ADAnalyzer.InternalState' -as [type]),
            [object[]]@($index)
        )
    }

    # Compatibility indexes deliberately preserve the original group references.
    static [object] BuildIndex([object[]]$Groups) {
        $builder = [ADAnalyzerMembershipIndexBuilder]::new()
        return $builder.Build($Groups)
    }

    [object] Resolve([object]$Object) {
        return $this.Resolve($Object, '', @())
    }

    [object] Resolve([object]$Object, [string]$DomainSid) {
        return $this.Resolve($Object, $DomainSid, @())
    }

    [object] Resolve([object]$Object, [string]$DomainSid, [string[]]$PrivilegedSids) {
        return $this.ResolveUsingIndex($Object, $this.State.GetValue(), $DomainSid, $PrivilegedSids)
    }

    hidden [object] ResolveUsingIndex(
        [object]$Object,
        [object]$GroupIndex,
        [string]$DomainSid,
        [string[]]$PrivilegedSids
    ) {
        $privilegedLookup = $null
        # Unwrap only the collector's index, without probing caller-borrowed indexes for additional members.
        if ($GroupIndex -is [Tuple[object, Collections.Generic.HashSet[string]]] -and
            [object]::ReferenceEquals($GroupIndex, $this.State.GetValue())) {
            $privilegedLookup = $GroupIndex.Item2
            $GroupIndex = $GroupIndex.Item1
        }
        $byDn = $GroupIndex.ByDn
        $bySid = $GroupIndex.BySid
        $stack = [Collections.Generic.Stack[object]]::new()
        $direct = [System.Collections.Generic.List[string]]::new()
        $effective = [System.Collections.Generic.List[string]]::new()
        $unresolved = [System.Collections.Generic.List[string]]::new()
        $cycles = [System.Collections.Generic.List[string]]::new()
        $cycleSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $colors = [Collections.Generic.Dictionary[string, int]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($parent in @(Get-ADAnalyzerDirectoryField $Object 'MemberOf' @())) {
            if ($parent) {
                $direct.Add([string]$parent)
            }
        }
        $primary = Get-ADAnalyzerDirectoryField $Object 'PrimaryGroupID'
        if ($null -ne $primary) {
            $objectSid = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $Object 'SID' (Get-ADAnalyzerDirectoryField $Object 'objectSid'))
            $sidRoot = if ($objectSid -match '^S-\d-\d+(?:-\d+)+-\d+$') {
                $objectSid -replace '-\d+$', ''
            }
            else {
                $DomainSid
            }
            if ($sidRoot) {
                $identity = '{0}-{1}' -f $sidRoot, $primary
                $direct.Add($identity)
            }
            else {
                $unresolved.Add('PrimaryGroupID:' + $primary)
            }
        }
        for ($i = $direct.Count - 1; $i -ge 0; $i--) {
            $stack.Push([pscustomobject]@{
                    Identity = $direct[$i]
                    Exit = $false
                })
        }
        while ($stack.Count) {
            $item = $stack.Pop()
            if ($item.Exit) {
                $colors[$item.Canonical] = 2
                continue
            }
            $identity = [string]$item.Identity
            $group = if ($byDn.ContainsKey($identity)) {
                $byDn[$identity]
            }
            elseif ($bySid.ContainsKey($identity)) {
                $bySid[$identity]
            }
            else {
                $null
            }
            $sid = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $group 'SID' (Get-ADAnalyzerDirectoryField $group 'objectSid'))
            $canonical = if ($sid) {
                $sid
            }
            else {
                $identity
            }
            if ($colors.ContainsKey($canonical)) {
                # Gray nodes are active ancestors; black nodes are complete.
                if ($colors[$canonical] -eq 1 -and $cycleSet.Add($canonical)) {
                    $cycles.Add($canonical)
                }
                continue
            }
            $colors[$canonical] = 1
            if ($null -eq $group) {
                if ($identity -match '^S-\d-') {
                    $effective.Add($identity)
                }
                $unresolved.Add($identity)
                $colors[$canonical] = 2
                continue
            }
            if ($sid) {
                $effective.Add($sid)
            }
            if (-not $sid) {
                $unresolved.Add($identity + ':SID')
            }
            $stack.Push([pscustomobject]@{
                    Canonical = $canonical
                    Exit = $true
                })
            $parents = @(Get-ADAnalyzerDirectoryField $group 'MemberOf' @())
            for ($i = $parents.Count - 1; $i -ge 0; $i--) {
                if ($parents[$i]) {
                    $stack.Push([pscustomobject]@{
                            Identity = [string]$parents[$i]
                            Exit = $false
                        })
                }
            }
        }
        if ($null -eq $privilegedLookup) {
            $privileged = @($effective | Where-Object { $_ -in $PrivilegedSids })
        }
        else {
            $privileged = @(
                foreach ($effectiveSid in $effective) {
                    if ($privilegedLookup.Contains($effectiveSid)) {
                        $effectiveSid
                    }
                }
            )
        }
        return [pscustomobject]@{
            DirectSids = @(
                $direct.ToArray() |
                    ForEach-Object {
                        if ($byDn.ContainsKey($_)) {
                            ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $byDn[$_] 'SID' (Get-ADAnalyzerDirectoryField $byDn[$_] 'objectSid'))
                        }
                        else {
                            $_
                        }
                    } |
                    Where-Object { $_ } |
                    Select-Object -Unique
            )
            EffectiveSids = $effective.ToArray()
            PrivilegedSids = $privileged
            IsPrivileged = $privileged.Count -gt 0
            Unresolved = @($unresolved.ToArray() | Select-Object -Unique)
            Cycles = @($cycles.ToArray() | Select-Object -Unique)
            ResolutionStatus = if ($unresolved.Count) {
                'Unknown'
            }
            else {
                'Complete'
            }
        }
    }
}

function New-ADAnalyzerMembershipIndex {
    param([object[]]$Groups = @())

    $builder = [ADAnalyzerMembershipIndexBuilder]::new()
    $builder.Build($Groups)
}

function Resolve-ADAnalyzerMembership {
    [CmdletBinding()]
    param(
        $Object,
        [object[]]$Groups = @(),
        [string]$DomainSid,
        [string[]]$PrivilegedSids = @(),
        $GroupIndex

    )

    if ($null -eq $GroupIndex) {
        $GroupIndex = New-ADAnalyzerMembershipIndex -Groups $Groups
    }

    $graph = [ADAnalyzerMembershipGraph]::new()
    $graph.ResolveUsingIndex($Object, $GroupIndex, $DomainSid, $PrivilegedSids)
}

class ADAnalyzerAccountClassifier {
    ADAnalyzerAccountClassifier() {
    }

    [object] Classify([object]$Object) {
        return $this.Classify($Object, $null, $null)
    }

    [object] Classify([object]$Object, [hashtable]$Profile) {
        return $this.Classify($Object, $Profile, $null)
    }

    [object] Classify(
        [object]$Object,
        [hashtable]$Profile,
        [object]$Membership
    ) {
        return $this.ClassifyObserved($Object, $Profile, $Membership, $null)
    }

    hidden [object] ClassifyObserved(
        [object]$Object,
        [hashtable]$Profile,
        [object]$Membership,
        [hashtable]$RawAttributes
    ) {
        $classification = Get-ADAnalyzerDirectoryField $Profile 'AccountClassification' @{}
        $evidence = [System.Collections.Generic.List[object]]::new()
        $invalidRules = [System.Collections.Generic.List[string]]::new()
        $objectClass = [string](Get-ADAnalyzerDirectoryField $Object 'DirectoryObjectClass')
        if ($objectClass -in @('msDS-GroupManagedServiceAccount', 'msDS-ManagedServiceAccount')) {
            $evidence.Add([pscustomobject]@{
                    Type = 'Service'
                    Source = 'DirectoryObjectClass'
                    Value = $objectClass
                })
        }
        $dn = [string](Get-ADAnalyzerDirectoryField $Object 'DistinguishedName')
        foreach ($type in @('User', 'Service')) {
            foreach ($ou in @(Get-ADAnalyzerDirectoryField $classification ($type + 'OUs') @())) {
                if ($ou -and ($dn -ieq $ou -or $dn.EndsWith(',' + $ou, [StringComparison]::OrdinalIgnoreCase))) {
                    $evidence.Add([pscustomobject]@{
                            Type = $type
                            Source = 'OU'
                            Value = [string]$ou
                        })
                }
            }
            $identities = @(Get-ADAnalyzerDirectoryField $Object 'MemberOf' @())
            if ($Membership) {
                $identities += @($Membership.EffectiveSids)
            }
            foreach ($group in @(Get-ADAnalyzerDirectoryField $classification ($type + 'Groups') @())) {
                if ($group -and $group -in $identities) {
                    $evidence.Add([pscustomobject]@{
                            Type = $type
                            Source = 'Group'
                            Value = [string]$group
                        })
                }
            }
        }
        foreach ($rule in @(Get-ADAnalyzerDirectoryField $classification 'AttributeRules' @())) {
            $attribute = [string](Get-ADAnalyzerDirectoryField $rule 'Attribute')
            $type = [string](Get-ADAnalyzerDirectoryField $rule 'Type')
            if (-not $attribute -or $type -notin @('User', 'Service')) {
                continue
            }
            if (-not (Test-ADAnalyzerClassificationAttribute $attribute)) {
                $invalidRules.Add($attribute)
                continue
            }
            if ($null -ne $RawAttributes -and $RawAttributes.ContainsKey($attribute)) {
                $actual = Get-ADAnalyzerDirectoryField $RawAttributes $attribute
            }
            else {
                $actual = Get-ADAnalyzerDirectoryField $Object $attribute
            }
            $expected = Get-ADAnalyzerDirectoryField $rule 'Value'
            $matchType = Get-ADAnalyzerDirectoryField $rule 'Match' 'Equals'
            $matched = $false
            if ($matchType -eq 'Regex') {
                try {
                    $matched = [string]$actual -match [string]$expected
                }
                catch {
                    $matched = $false
                    $invalidRules.Add($attribute + ':Regex')
                }
            }
            else {
                $matched = $null -ne $actual -and [string]$actual -ieq [string]$expected
            }
            if ($matched) {
                $evidence.Add([pscustomobject]@{
                        Type = $type
                        Source = ('Attribute:' + $attribute)
                        Value = $actual
                    })
            }
        }
        $types = [Collections.Generic.List[string]]::new()
        foreach ($entry in $evidence) {
            if ($entry.Type -notin $types) {
                $types.Add($entry.Type)
            }
        }
        return [pscustomobject]@{
            Type = if ($types.Count -eq 1 -and -not $invalidRules.Count) {
                $types[0]
            }
            else {
                'Unknown'
            }
            Evidence = $evidence.ToArray()
            Conflicting = $types.Count -gt 1
            InvalidRules = $invalidRules.ToArray()
        }
    }
}

function Get-ADAnalyzerAccountType {
    [CmdletBinding()]
    param(
        $Object,
        [hashtable]$Profile,
        $Membership

    )
    $classifier = [ADAnalyzerAccountClassifier]::new()
    $classifier.Classify($Object, $Profile, $Membership)
}

function Invoke-ADAnalyzerDirectoryQuery {
    param(
        [string]$Command,
        [hashtable]$Parameters,
        [string]$Key,
        $Coverage,
        $Errors,
        [string]$Target,
        [string]$ExpectedDrive,
        [string]$ConnectionError

    )
    try {
        if ($ConnectionError) {
            throw $ConnectionError
        }
        if ($ExpectedDrive -and (Get-Location).Drive.Name -ne $ExpectedDrive) {
            $Coverage['DirectoryConnection'] = 'Unreadable'
            throw 'The owned AD PSDrive is no longer the active directory context'
        }
        $items = @(& $Command @Parameters -ErrorAction Stop)
        $Coverage[$Key] = 'Collected'
        return $items
    }
    catch {
        $Coverage[$Key] = 'Unreadable'
        $Errors.Add([pscustomobject]@{
                Collector = $Key
                Target = $Target
                Status = 'Unreadable'
                Message = $_.Exception.Message
                ExceptionType = $_.Exception.GetType().FullName
            }) > $null
    }
}

class ADAnalyzerDirectoryObjectProjector {
    ADAnalyzerDirectoryObjectProjector() {
    }

    [object] Project([object]$Record, [string]$Kind) {
        return $this.Project($Record, $Kind, @())
    }

    [object] Project([object]$Record, [string]$Kind, [string[]]$AdditionalProperties) {
        $ErrorActionPreference = 'Stop'
        $result = $this.BeginObject($Kind)
        foreach ($name in $this.StandardProperties()) {
            if ($Kind -eq 'User' -and $name -eq 'UserAccountControl') {
                $result[$name] = Get-ADAnalyzerDirectoryObservationField $Record $name
            }
            else {
                $result[$name] = Get-ADAnalyzerDirectoryField $Record $name
            }
        }
        $result['SID'] = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $Record 'SID')
        foreach ($name in @('BuildNumber', 'EsuStatus', 'EsuValidUntil') + $AdditionalProperties) {
            if (-not (Test-ADAnalyzerClassificationAttribute $name)) {
                continue
            }
            if ($name -notin 'ObjectClass', 'SID') {
                if ($Kind -eq 'User' -and $name -eq 'UserAccountControl') {
                    $result[$name] = Get-ADAnalyzerDirectoryObservationField $Record $name
                }
                else {
                    $result[$name] = Get-ADAnalyzerDirectoryField $Record $name
                }
                continue
            }
            $null = Get-ADAnalyzerDirectoryField $Record $name
        }
        $result['ObjectGuid'] = if ($result['ObjectGuid']) {
            [string]$result['ObjectGuid']
        }
        else {
            $null
        }
        $result['DirectoryObjectClass'] = [string](Get-ADAnalyzerDirectoryField $Record 'ObjectClass')
        foreach ($name in @('WhenChanged', 'WhenCreated', 'LastLogonDate', 'PasswordLastSet')) {
            $result[$name] = ConvertTo-ADAnalyzerDirectoryDate (Get-ADAnalyzerDirectoryField $Record $name)
        }
        $result['PasswordNeverExpires'] = Get-ADAnalyzerDirectoryObservationField $Record 'PasswordNeverExpires'
        $result['SIDHistory'] = @(Get-ADAnalyzerDirectoryField $Record 'SIDHistory' @() | ForEach-Object { ConvertTo-ADAnalyzerSid $_ })
        $resultantDn = @(Get-ADAnalyzerDirectoryField $Record 'msDS-ResultantPSO' @())
        $result['ResultantPasswordPolicyDN'] = $this.ResultantPolicyDn($resultantDn)
        $result['AllowedToDelegateTo'] = @(Get-ADAnalyzerDirectoryField $Record 'msDS-AllowedToDelegateTo' @())
        $result['SupportedEncryptionTypes'] = Get-ADAnalyzerDirectoryField $Record 'msDS-SupportedEncryptionTypes'
        $result['Protected'] = if ($null -eq $result['ProtectedFromAccidentalDeletion']) {
            $null
        }
        else {
            [bool]$result['ProtectedFromAccidentalDeletion']
        }
        $projectedControl = $result['UserAccountControl']
        if ($Kind -eq 'User') {
            # Preserve the legacy cast and error scope without discarding the raw User observation.
            $projectedControl = $($projectedControl)
        }
        $uac = if ($null -ne $projectedControl) {
            [long]$projectedControl
        }
        else {
            0
        }
        $result['IsDomainController'] = $Kind -eq 'Computer' -and $this.HasControllerRole(@{
                UserAccountControl = $uac
                PrimaryGroupID = $result['PrimaryGroupID']
            })
        $descriptor = Get-ADAnalyzerDirectoryField $Record 'msDS-AllowedToActOnBehalfOfOtherIdentity'
        $result['ResourceBasedDelegation'] = @($this.ProjectAces($descriptor, [string]$result['DistinguishedName'], 'RBCD'))
        $result['LapsExpiration'] = ConvertTo-ADAnalyzerDirectoryDate (Get-ADAnalyzerDirectoryField $Record 'msLAPS-PasswordExpirationTime') `
            -FileTime
        $result['LegacyLapsExpiration'] = ConvertTo-ADAnalyzerDirectoryDate (Get-ADAnalyzerDirectoryField $Record 'ms-Mcs-AdmPwdExpirationTime') `
            -FileTime
        return $this.FinishObject($result, $null)
    }

    [object[]] ProjectAces([object]$Descriptor, [string]$Target, [string]$TargetType) {
        $ErrorActionPreference = 'Stop'
        if ($null -eq $Descriptor) {
            return @()
        }
        if ($Descriptor -is [byte[]]) {
            $security = [System.DirectoryServices.ActiveDirectorySecurity]::new()
            $security.SetSecurityDescriptorBinaryForm($Descriptor)
            $Descriptor = $security
        }
        $access = if ($Descriptor.PSObject.Methods['GetAccessRules']) {
            $Descriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
        }
        else {
            Get-ADAnalyzerDirectoryField $Descriptor 'Access' @()
        }
        $rows = [Collections.Generic.List[object]]::new()
        foreach ($ace in $access) {
            $rows.Add($this.CreateAce(@{
                Target = $Target
                TargetType = $TargetType
                IdentitySid = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $ace 'IdentityReference' (Get-ADAnalyzerDirectoryField $ace 'IdentitySid'))
                Rights = [string](Get-ADAnalyzerDirectoryField $ace 'ActiveDirectoryRights' (Get-ADAnalyzerDirectoryField $ace 'Rights'))
                AccessControlType = [string](Get-ADAnalyzerDirectoryField $ace 'AccessControlType')
                ObjectType = [string](Get-ADAnalyzerDirectoryField $ace 'ObjectType')
                InheritedObjectType = [string](Get-ADAnalyzerDirectoryField $ace 'InheritedObjectType')
                IsInherited = [bool](Get-ADAnalyzerDirectoryField $ace 'IsInherited' $false)
                PropagationFlags = [string](Get-ADAnalyzerDirectoryField $ace 'PropagationFlags' 'None')
                InheritanceType = [string](Get-ADAnalyzerDirectoryField $ace 'InheritanceType' 'None')
            }))
        }
        return $rows.ToArray()
    }

    hidden [string[]] StandardProperties() {
        return @(
            'ObjectGuid'
            'DistinguishedName'
            'SamAccountName'
            'Name'
            'Enabled'
            'AdminCount'
            'PrimaryGroupID'
            'IsCriticalSystemObject'
            'ProtectedFromAccidentalDeletion'
            'ServicePrincipalNames'
            'MemberOf'
            'Members'
            'ManagedBy'
            'DNSHostName'
            'OperatingSystem'
            'OperatingSystemVersion'
            'UserAccountControl'
            'TrustedForDelegation'
            'PrincipalsAllowedToDelegateToAccount'
            'PrincipalsAllowedToRetrieveManagedPassword'
            'ManagedPasswordIntervalInDays'
            'Description'
        )
    }

    hidden [Collections.Specialized.OrderedDictionary] BeginObject([string]$Kind) {
        return [ordered]@{
            ObjectClass = $Kind
        }
    }

    hidden [object] ResultantPolicyDn([object[]]$Candidates) {
        if ($Candidates.Count -eq 1 -and
            $Candidates[0] -is [string] -and
            -not [string]::IsNullOrWhiteSpace($Candidates[0])) {
            return $Candidates[0]
        }
        return $null
    }

    hidden [bool] HasControllerRole([hashtable]$Observed) {
        return ($Observed.UserAccountControl -band 8192) -ne 0 -or $Observed.PrimaryGroupID -in @(516, 521)
    }

    hidden [object] FinishObject(
        [Collections.Specialized.OrderedDictionary]$Result,
        [hashtable]$RawAttributes
    ) {
        if ($null -ne $RawAttributes) {
            $Result['_ClassificationAttributes'] = $RawAttributes
        }
        return [pscustomobject]$Result
    }

    hidden [object] CreateAce([hashtable]$Observed) {
        return [pscustomobject]@{
            Target = $Observed.Target
            TargetType = $Observed.TargetType
            IdentitySid = $Observed.IdentitySid
            Rights = $Observed.Rights
            AccessControlType = $Observed.AccessControlType
            ObjectType = $Observed.ObjectType
            InheritedObjectType = $Observed.InheritedObjectType
            IsInherited = $Observed.IsInherited
            PropagationFlags = $Observed.PropagationFlags
            InheritanceType = $Observed.InheritanceType
        }
    }
}

function Get-ADAnalyzerSecurityAces {
    param(
        $Descriptor,
        [string]$Target,
        [string]$TargetType

    )
    # Native observations and conversions keep the caller's error scope.
    $projector = [ADAnalyzerDirectoryObjectProjector]::new()
    if ($null -eq $Descriptor) {
        return
    }
    if ($Descriptor -is [byte[]]) {
        $security = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $security.SetSecurityDescriptorBinaryForm($Descriptor)
        $Descriptor = $security
    }
    $access = if ($Descriptor.PSObject.Methods['GetAccessRules']) {
        $Descriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    }
    else {
        Get-ADAnalyzerDirectoryField $Descriptor 'Access' @()
    }
    foreach ($ace in $access) {
        $projector.CreateAce(@{
            Target = $Target
            TargetType = $TargetType
            IdentitySid = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $ace 'IdentityReference' (Get-ADAnalyzerDirectoryField $ace 'IdentitySid'))
            Rights = [string](Get-ADAnalyzerDirectoryField $ace 'ActiveDirectoryRights' (Get-ADAnalyzerDirectoryField $ace 'Rights'))
            AccessControlType = [string](Get-ADAnalyzerDirectoryField $ace 'AccessControlType')
            ObjectType = [string](Get-ADAnalyzerDirectoryField $ace 'ObjectType')
            InheritedObjectType = [string](Get-ADAnalyzerDirectoryField $ace 'InheritedObjectType')
            IsInherited = [bool](Get-ADAnalyzerDirectoryField $ace 'IsInherited' $false)
            PropagationFlags = [string](Get-ADAnalyzerDirectoryField $ace 'PropagationFlags' 'None')
            InheritanceType = [string](Get-ADAnalyzerDirectoryField $ace 'InheritanceType' 'None')
        })
    }
}

function ConvertTo-ADAnalyzerDirectoryObject {
    param(
        $Record,
        [string]$Kind,
        [string[]]$AdditionalProperties = @(),
        [switch]$PreserveClassificationInput

    )
    # Native observations and conversions keep the caller's error scope.
    $projector = [ADAnalyzerDirectoryObjectProjector]::new()
    $result = $projector.BeginObject($Kind)
    foreach ($name in $projector.StandardProperties()) {
        if ($Kind -eq 'User' -and $name -eq 'UserAccountControl') {
            $result[$name] = Get-ADAnalyzerDirectoryObservationField $Record $name
        }
        else {
            $result[$name] = Get-ADAnalyzerDirectoryField $Record $name
        }
    }
    $result['SID'] = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $Record 'SID')
    $rawAttributes = $null
    foreach ($name in @('BuildNumber', 'EsuStatus', 'EsuValidUntil') + $AdditionalProperties) {
        if (-not (Test-ADAnalyzerClassificationAttribute $name)) {
            continue
        }
        if ($name -notin 'ObjectClass', 'SID') {
            if ($Kind -eq 'User' -and $name -eq 'UserAccountControl') {
                $result[$name] = Get-ADAnalyzerDirectoryObservationField $Record $name
            }
            else {
                $result[$name] = Get-ADAnalyzerDirectoryField $Record $name
            }
            continue
        }
        if ($PreserveClassificationInput) {
            if ($null -eq $rawAttributes) {
                $rawAttributes = @{}
            }
            $rawAttributes[$name] = Get-ADAnalyzerDirectoryField $Record $name
        }
        else {
            $null = Get-ADAnalyzerDirectoryField $Record $name
        }
    }
    $result['ObjectGuid'] = if ($result['ObjectGuid']) {
        [string]$result['ObjectGuid']
    }
    else {
        $null
    }
    $result['DirectoryObjectClass'] = [string](Get-ADAnalyzerDirectoryField $Record 'ObjectClass')
    foreach ($name in @('WhenChanged', 'WhenCreated', 'LastLogonDate', 'PasswordLastSet')) {
        $result[$name] = ConvertTo-ADAnalyzerDirectoryDate (Get-ADAnalyzerDirectoryField $Record $name)
    }
    $result['PasswordNeverExpires'] = Get-ADAnalyzerDirectoryObservationField $Record 'PasswordNeverExpires'
    $result['SIDHistory'] = @(Get-ADAnalyzerDirectoryField $Record 'SIDHistory' @() | ForEach-Object { ConvertTo-ADAnalyzerSid $_ })
    $resultantDn = @(Get-ADAnalyzerDirectoryField $Record 'msDS-ResultantPSO' @())
    $result['ResultantPasswordPolicyDN'] = $projector.ResultantPolicyDn($resultantDn)
    $result['AllowedToDelegateTo'] = @(Get-ADAnalyzerDirectoryField $Record 'msDS-AllowedToDelegateTo' @())
    $result['SupportedEncryptionTypes'] = Get-ADAnalyzerDirectoryField $Record 'msDS-SupportedEncryptionTypes'
    $result['Protected'] = if ($null -eq $result['ProtectedFromAccidentalDeletion']) {
        $null
    }
    else {
        [bool]$result['ProtectedFromAccidentalDeletion']
    }
    $projectedControl = $result['UserAccountControl']
    if ($Kind -eq 'User') {
        # Preserve the legacy cast and error scope without discarding the raw User observation.
        $projectedControl = $($projectedControl)
    }
    $uac = if ($null -ne $projectedControl) {
        [long]$projectedControl
    }
    else {
        0
    }
    $result['IsDomainController'] = $Kind -eq 'Computer' -and $projector.HasControllerRole(@{
            UserAccountControl = $uac
            PrimaryGroupID = $result['PrimaryGroupID']
        })
    $result['ResourceBasedDelegation'] = @(Get-ADAnalyzerSecurityAces (Get-ADAnalyzerDirectoryField $Record 'msDS-AllowedToActOnBehalfOfOtherIdentity') ([string]$result['DistinguishedName']) 'RBCD')
    $result['LapsExpiration'] = ConvertTo-ADAnalyzerDirectoryDate (Get-ADAnalyzerDirectoryField $Record 'msLAPS-PasswordExpirationTime') `
        -FileTime
    $result['LegacyLapsExpiration'] = ConvertTo-ADAnalyzerDirectoryDate (Get-ADAnalyzerDirectoryField $Record 'ms-Mcs-AdmPwdExpirationTime') `
        -FileTime
    $projector.FinishObject($result, $rawAttributes)
}

. (Join-Path $PSScriptRoot 'ADHostCollection.ps1')

class ADAnalyzerDirectoryCollector {
    ADAnalyzerDirectoryCollector() {
    }

    [object] Collect([object]$Context, [hashtable]$Profile) {
        $ErrorActionPreference = 'Stop'
        $collector = $this
        $connectionMode = $collector.ResolveMode(
            (Get-ADAnalyzerDirectoryField (Get-ADAnalyzerDirectoryField $Profile 'Analysis' @{}) 'DirectoryConnection' 'PSDrive')
        )
        if (-not $connectionMode) {
            throw 'Analysis.DirectoryConnection must be PSDrive or Direct'
        }
        $server = [string](Get-ADAnalyzerDirectoryField $Context 'Server')
        if ([string]::IsNullOrWhiteSpace($server)) {
            $server = [string](Get-ADAnalyzerDirectoryField $Context 'Domain')
        }
        if ([string]::IsNullOrWhiteSpace($server)) {
            throw 'Context.Server or Context.Domain is required'
        }
        $credential = Get-ADAnalyzerDirectoryField $Context 'Credential'
        $common = @{
            Server = $server
        }
        if ($null -ne $credential -and $credential -ne [pscredential]::Empty) {
            $common['Credential'] = $credential
        }
        $observation = Get-ADAnalyzerDirectoryObservation
        $providerPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'lib/Microsoft.ActiveDirectory.Management.dll'
        $provider = Import-Module -Name $providerPath -Scope Local -PassThru -ErrorAction Stop
        $capabilities = $provider.ExportedCmdlets
        foreach ($name in $collector.RequiredCommands()) {
            if (-not $capabilities -or $capabilities[$name] -isnot [Management.Automation.CommandInfo]) {
                throw ('The bundled Active Directory provider did not export ' + $name)
            }
        }

        $coverage = [ordered]@{}
        $errors = [System.Collections.Generic.List[object]]::new()
        $expectedDrive = $null
        $connectionError = $null
        $query = {
            param(
                $Command,
                $Arguments,
                $Key
            )

            $splat = @{} + $common + $Arguments
            $collector.ObserveQuery(
                $capabilities[$Command],
                $splat,
                $Key,
                $coverage,
                $errors,
                $server,
                $expectedDrive,
                $connectionError
            )
        }
        $root = @(& $query 'Get-ADRootDSE' @{} 'RootDSE') | Select-Object -First 1
        $domainIdentity = [string](Get-ADAnalyzerDirectoryField $Context 'Domain')
        if ([string]::IsNullOrWhiteSpace($domainIdentity)) {
            $domainIdentity = [string](Get-ADAnalyzerDirectoryField $root 'DefaultNamingContext' $server)
        }
        $domain = @(& $query 'Get-ADDomain' @{
                Identity = $domainIdentity
            } 'Domain') | Select-Object -First 1
        $domainDn = [string](Get-ADAnalyzerDirectoryField $domain 'DistinguishedName' (Get-ADAnalyzerDirectoryField $root 'DefaultNamingContext'))
        $domainSid = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $domain 'DomainSID')

        $drive = $null
        $previousLocation = $null
        $primaryError = $null
        $restorationError = $null
        $removalError = $null
        $result = $null
        $connectionStatus = 'Direct'
        $coverage['DirectoryConnection'] = 'NotConfigured'
        . $observation
        if ($null -ne $primaryError) {
            if ($null -ne $restorationError) {
                $primaryError.Exception.Data['ADAnalyzerLocationRestorationError'] = $restorationError.Exception.Message
            }
            if ($null -ne $removalError) {
                $primaryError.Exception.Data['ADAnalyzerDriveRemovalError'] = $removalError.Exception.Message
            }
            throw $primaryError
        }
        if ($null -ne $restorationError) {
            if ($null -ne $removalError) {
                $restorationError.Exception.Data['ADAnalyzerDriveRemovalError'] = $removalError.Exception.Message
            }
            throw $restorationError
        }
        if ($null -ne $removalError) {
            throw $removalError
        }
        return $result
    }

    hidden [object[]] ObserveQuery(
        [Management.Automation.CommandInfo]$Capability,
        [hashtable]$Parameters,
        [string]$Key,
        [System.Collections.IDictionary]$Coverage,
        [System.Collections.Generic.List[object]]$Errors,
        [string]$Server,
        [string]$ExpectedDrive,
        [string]$ConnectionError
    ) {
        try {
            if ($ConnectionError) {
                throw $ConnectionError
            }
            if ($ExpectedDrive -and (Get-Location).Drive.Name -ne $ExpectedDrive) {
                $Coverage['DirectoryConnection'] = 'Unreadable'
                throw 'The owned AD PSDrive is no longer the active directory context'
            }
            $items = @(& $Capability @Parameters -ErrorAction Stop)
            $Coverage[$Key] = 'Collected'
            return $items
        }
        catch {
            $Coverage[$Key] = 'Unreadable'
            $Errors.Add([pscustomobject]@{
                    Collector = $Key
                    Target = $Server
                    Status = 'Unreadable'
                    Message = $_.Exception.Message
                    ExceptionType = $_.Exception.GetType().FullName
                })
            return @()
        }
    }

    hidden [string[]] RequiredCommands() {
        return @(
            'Get-ADRootDSE'
            'Get-ADDomain'
            'Get-ADForest'
            'Get-ADObject'
            'Get-ADUser'
            'Get-ADComputer'
            'Get-ADGroup'
            'Get-ADTrust'
            'Get-ADDomainController'
            'Get-ADServiceAccount'
            'Get-ADDefaultDomainPasswordPolicy'
            'Get-ADFineGrainedPasswordPolicy'
            'Get-ADOptionalFeature'
            'Get-ADUserResultantPasswordPolicy'
            'Get-ADOrganizationalUnit'
        )
    }

    hidden [string] ResolveMode([object]$Mode) {
        if ($Mode -isnot [string] -or $Mode -notin 'PSDrive', 'Direct') {
            return ''
        }
        if ($Mode -ieq 'PSDrive') {
            return 'PSDrive'
        }
        return 'Direct'
    }

    hidden [hashtable] CreateDriveParameters(
        [string]$Name,
        [string]$Root,
        [hashtable]$Connection
    ) {
        $parameters = @{
            Name = $Name
            PSProvider = 'ActiveDirectory'
            Root = $Root
            Server = $Connection.Server
            Scope = 'Local'
            ErrorAction = 'Stop'
            WhatIf = $false
            Confirm = $false
        }
        if ($Connection.ContainsKey('Credential')) {
            $parameters.Credential = $Connection.Credential
        }
        return $parameters
    }

    hidden [object] FeatureSchemaRequest([string]$SchemaDn, [System.Collections.IDictionary]$Coverage) {
        if (-not $SchemaDn) {
            $Coverage['FeatureSchema'] = 'Unreadable'
            return $null
        }
        # Query only schema names and GUIDs. Never request managed-password values.
        $featureNames = @(
            'msLAPS-PasswordExpirationTime'
            'ms-Mcs-AdmPwdExpirationTime'
            'msLAPS-Password'
            'msLAPS-EncryptedPassword'
            'ms-Mcs-AdmPwd'
            'msDS-AllowedToActOnBehalfOfOtherIdentity'
            'msDS-GroupMSAMembership'
            'msDS-ResultantPSO'
        )
        $clauses = ($featureNames | ForEach-Object { '(lDAPDisplayName=' + $_ + ')' }) -join ''
        return [pscustomobject]@{
            Command = 'Get-ADObject'
            Key = 'FeatureSchema'
            Arguments = @{
                SearchBase = $SchemaDn
                LDAPFilter = ('(|' + $clauses + ')')
                Properties = @('lDAPDisplayName', 'schemaIDGUID')
            }
        }
    }

    hidden [object] ForestRootRequest([string]$ForestRoot, [object]$DomainDns) {
        if (-not $ForestRoot -or $ForestRoot -ieq $DomainDns) {
            return $null
        }
        return [pscustomobject]@{
            Command = 'Get-ADDomain'
            Key = 'ForestRootDomain'
            Arguments = @{
                Identity = $ForestRoot
            }
        }
    }

    hidden [object] AccountPlan(
        [string]$SearchBase,
        [string]$DomainDn,
        [object[]]$Available,
        [hashtable]$Profile,
        [System.Collections.IDictionary]$Coverage,
        [System.Collections.Generic.List[object]]$Errors,
        [string]$Server
    ) {
        $userProperties = @(
            'ObjectGuid'
            'SID'
            'SIDHistory'
            'SamAccountName'
            'Enabled'
            'WhenChanged'
            'WhenCreated'
            'LastLogonDate'
            'PasswordLastSet'
            'PasswordNeverExpires'
            'AdminCount'
            'IsCriticalSystemObject'
            'MemberOf'
            'PrimaryGroupID'
            'ServicePrincipalNames'
            'UserAccountControl'
            'ProtectedFromAccidentalDeletion'
            'msDS-AllowedToDelegateTo'
            'msDS-SupportedEncryptionTypes'
            'Description'
        )
        $computerProperties = @(
            'ObjectGuid'
            'SID'
            'SIDHistory'
            'SamAccountName'
            'Enabled'
            'WhenChanged'
            'WhenCreated'
            'LastLogonDate'
            'PasswordLastSet'
            'AdminCount'
            'MemberOf'
            'PrimaryGroupID'
            'UserAccountControl'
            'ServicePrincipalNames'
            'TrustedForDelegation'
            'IsCriticalSystemObject'
            'ProtectedFromAccidentalDeletion'
            'OperatingSystem'
            'OperatingSystemVersion'
            'DNSHostName'
            'msDS-AllowedToDelegateTo'
            'msDS-SupportedEncryptionTypes'
        )
        $classificationAttributes = @()
        $classification = Get-ADAnalyzerDirectoryField $Profile 'AccountClassification' @{}
        foreach ($rule in @(Get-ADAnalyzerDirectoryField $classification 'AttributeRules' @())) {
            $attribute = [string](Get-ADAnalyzerDirectoryField $rule 'Attribute')
            if (Test-ADAnalyzerClassificationAttribute $attribute) {
                $classificationAttributes += $attribute
            }
            else {
                $Errors.Add([pscustomobject]@{
                        Collector = 'AccountClassification'
                        Target = $Server
                        Status = 'Invalid'
                        Message = ('Unsafe or invalid classification attribute: ' + $attribute)
                    })
            }
        }
        $classificationAttributes = @($classificationAttributes | Select-Object -Unique)
        $userProperties = @($userProperties + $classificationAttributes | Select-Object -Unique)
        $resultantPsoAvailable = $Coverage['FeatureSchema'] -eq 'Collected' -and 'msDS-ResultantPSO' -in $Available
        if ($resultantPsoAvailable) {
            $userProperties += 'msDS-ResultantPSO'
        }
        $computerProperties = @($computerProperties + $classificationAttributes | Select-Object -Unique)
        foreach ($attribute in @(
                'msLAPS-PasswordExpirationTime'
                'ms-Mcs-AdmPwdExpirationTime'
                'msDS-AllowedToActOnBehalfOfOtherIdentity'
            )) {
            if ($attribute -in $Available) {
                $computerProperties += $attribute
                if ($attribute -eq 'msDS-AllowedToActOnBehalfOfOtherIdentity') {
                    $userProperties += $attribute
                }
            }
        }
        $userArgs = @{
            Filter = '*'
            Properties = $userProperties
        }
        $computerArgs = @{
            Filter = '*'
            Properties = $computerProperties
        }
        if ($SearchBase) {
            $userArgs.SearchBase = $SearchBase
            $computerArgs.SearchBase = $SearchBase
        }

        # Membership needs domain-wide groups even when account scanning is OU-scoped.
        $groupArgs = @{
            Filter = '*'
            Properties = @(
                'SID'
                'ObjectGuid'
                'MemberOf'
                'Members'
                'PrimaryGroupID'
                'AdminCount'
                'ProtectedFromAccidentalDeletion'
                'ManagedBy'
            )
        }
        $serviceArgs = @{
            Filter = '*'
            Properties = @(
                'SID'
                'ObjectGuid'
                'SIDHistory'
                'Enabled'
                'AdminCount'
                'IsCriticalSystemObject'
                'UserAccountControl'
                'MemberOf'
                'PrimaryGroupID'
                'ServicePrincipalNames'
                'PrincipalsAllowedToRetrieveManagedPassword'
                'ManagedPasswordIntervalInDays'
                'DNSHostName'
                'msDS-SupportedEncryptionTypes'
                'WhenChanged'
                'WhenCreated'
                'ProtectedFromAccidentalDeletion'
            )
        }
        $serviceArgs.Properties = @($serviceArgs.Properties + $classificationAttributes | Select-Object -Unique)
        if ($DomainDn) {
            $groupArgs.SearchBase = $DomainDn
            $serviceArgs.SearchBase = $DomainDn
        }
        return [pscustomobject]@{
            UserArguments = $userArgs
            ComputerArguments = $computerArgs
            GroupArguments = $groupArgs
            TrustArguments = @{
                Filter = '*'
                Properties = @(
                    'SIDFilteringForestAware'
                    'SIDFilteringQuarantined'
                    'SelectiveAuthentication'
                    'TGTDelegation'
                    'ForestTransitive'
                    'IntraForest'
                    'Direction'
                    'TrustType'
                    'Source'
                    'Target'
                )
            }
            ControllerArguments = @{
                Filter = '*'
            }
            ServiceArguments = $serviceArgs
            AdditionalProperties = $classificationAttributes
            PreserveClassificationInput = 'ObjectClass' -in $classificationAttributes -or 'SID' -in $classificationAttributes
            ResultantPsoAvailable = $resultantPsoAvailable
        }
    }

    hidden [object] DomainPolicyPlan([string]$DomainDn, [System.Collections.IDictionary]$Coverage) {
        if (-not $DomainDn) {
            foreach ($key in @('DomainSettings', 'DefaultPasswordPolicy', 'FineGrainedPasswordPolicies', 'OptionalFeatures')) {
                $Coverage[$key] = 'Unreadable'
            }
            return $null
        }
        return [pscustomobject]@{
            SettingsArguments = @{
                Identity = $DomainDn
                Properties = @('ms-DS-MachineAccountQuota', 'msDS-Behavior-Version')
            }
            DefaultArguments = @{
                Identity = $DomainDn
            }
            FineGrainedArguments = @{
                Filter = '*'
                Properties = @(
                    'AppliesTo'
                    'Precedence'
                    'MinPasswordLength'
                    'PasswordHistoryCount'
                    'ComplexityEnabled'
                    'ReversibleEncryptionEnabled'
                    'MaxPasswordAge'
                    'MinPasswordAge'
                    'LockoutThreshold'
                    'LockoutDuration'
                    'LockoutObservationWindow'
                )
            }
            OptionalArguments = @{
                Filter = '*'
                Properties = @('EnabledScopes', 'FeatureGUID')
            }
        }
    }

    hidden [object] ClassifyAccounts(
        [object[]]$Users,
        [object[]]$Computers,
        [object[]]$Services,
        [object[]]$Groups,
        [string]$DomainSid,
        [string]$RootDomainSid,
        [hashtable]$Profile,
        [System.Collections.IDictionary]$Coverage,
        [bool]$PreserveClassificationInput
    ) {
        $serviceIds = @($services | ForEach-Object { if ($_.SID) {
                    $_.SID
                }
                else {
                    $_.DistinguishedName
                } })
        # Index string identities with PowerShell's invariant comparison, retaining coercion for other values.
        $serviceIdIndex = $null
        if ($serviceIds.Count -gt 0) {
            $serviceIdIndex = [Collections.Generic.HashSet[string]]::new([StringComparer]::InvariantCultureIgnoreCase)
            foreach ($serviceId in $serviceIds) {
                if ($serviceId -isnot [string]) {
                    $serviceIdIndex = $null
                    break
                }
                [void]$serviceIdIndex.Add($serviceId)
            }
        }
        $computers = @($computers | Where-Object {
                $computerId = $(if ($_.SID) {
                        $_.SID
                    }
                    else {
                        $_.DistinguishedName
                    })
                if ($null -ne $serviceIdIndex -and $computerId -is [string]) {
                    -not $serviceIdIndex.Contains($computerId)
                }
                else {
                    $computerId -notin $serviceIds
                }
            })
        $policy = Get-ADAnalyzerDirectoryField $Profile 'Policy' @{}
        $privilegedSids = @(Get-ADAnalyzerPrivilegedSids -DomainSid $domainSid -RootDomainSid $rootDomainSid -Profile $Profile)
        foreach ($sid in @(Get-ADAnalyzerDirectoryField $policy 'PrivilegedSids' @())) {
            $expanded = ([string]$sid).Replace('{DomainSid}', [string]$domainSid).Replace('{RootDomainSid}', [string]$rootDomainSid)
            if ($expanded) {
                $privilegedSids += $expanded
            }
        }
        # Only the collector-owned strings can be indexed once for the entire account loop.
        $privilegedLookup = $null
        if ($privilegedSids.Count -ge 32) {
            $privilegedLookup = [Collections.Generic.HashSet[string]]::new([StringComparer]::InvariantCultureIgnoreCase)
            foreach ($sid in $privilegedSids) {
                if ($sid -isnot [string]) {
                    $privilegedLookup = $null
                    break
                }
                [void]$privilegedLookup.Add($sid)
            }
        }
        $membershipGraph = [ADAnalyzerMembershipGraph]::new($groups)
        if ($null -ne $privilegedLookup) {
            $index = [Tuple[object, Collections.Generic.HashSet[string]]]::new($membershipGraph.State.GetValue(), $privilegedLookup)
            $membershipGraph.State = [Activator]::CreateInstance(
                ('ADAnalyzer.InternalState' -as [type]),
                [object[]]@($index)
            )
        }
        $accountClassifier = [ADAnalyzerAccountClassifier]::new()
        foreach ($object in @($users) + @($computers) + @($services)) {
            $rawAttributes = $null
            if ($preserveClassificationInput) {
                $rawAttributes = Get-ADAnalyzerDirectoryField $object '_ClassificationAttributes'
                $object.PSObject.Properties.Remove('_ClassificationAttributes')
            }
            $sourceKey = if ($object.ObjectClass -eq 'User') {
                'Users'
            }
            elseif ($object.ObjectClass -eq 'Computer') {
                'Computers'
            }
            else {
                'ServiceAccounts'
            }
            $safetyStatus = 'Unknown'
            if ($coverage[$sourceKey] -eq 'Collected') {
                # Unset optional schema flags have defined defaults only after an explicit successful query.
                if ($null -eq $object.AdminCount) {
                    $object.AdminCount = 0
                }
                if ($null -eq $object.IsCriticalSystemObject) {
                    $object.IsCriticalSystemObject = $false
                }
                if ($object.SID -and
                    $null -ne $object.UserAccountControl -and
                    $null -ne $object.PrimaryGroupID -and
                    $null -ne $object.ProtectedFromAccidentalDeletion) {
                    $safetyStatus = 'Collected'
                }
            }
            $object | Add-Member NoteProperty SafetyMetadataStatus $safetyStatus -Force
            $membership = $membershipGraph.Resolve($object, $domainSid, $privilegedSids)
            $type = $accountClassifier.ClassifyObserved($object, $Profile, $membership, $rawAttributes)
            $object | Add-Member NoteProperty TransitiveGroups $membership.EffectiveSids -Force
            $object | Add-Member NoteProperty Membership $membership -Force
            $object | Add-Member NoteProperty Privileged $membership.IsPrivileged -Force
            $complete = $coverage['Groups'] -eq 'Collected' -and
            $membership.ResolutionStatus -eq 'Complete' -and
            $object.SID -and
            $null -ne $object.PrimaryGroupID
            $object | Add-Member NoteProperty PrivilegeResolutionStatus $(if ($complete) {
                    'Complete'
                }
                else {
                    'Unknown'
                }) -Force
            $object | Add-Member NoteProperty AccountType $type.Type -Force
            $object | Add-Member NoteProperty AccountClassification $type -Force
            $object | Add-Member NoteProperty DelegationSchemaStatus $coverage['FeatureSchema'] -Force
        }
        return [pscustomobject]@{
            Computers = $computers
            PrivilegedSids = $privilegedSids
        }
    }

    hidden [Collections.Generic.Dictionary[string, object]] BuildResultantPolicyIndex(
        [bool]$ResultantPsoAvailable,
        [Collections.IDictionary]$Coverage,
        [object[]]$FineGrained
    ) {
        $index = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        if (-not $ResultantPsoAvailable -or $Coverage['FineGrainedPasswordPolicies'] -ne 'Collected') {
            return $index
        }

        $requiredFields = @(
            'MinPasswordLength'
            'PasswordHistoryCount'
            'ComplexityEnabled'
            'ReversibleEncryptionEnabled'
            'LockoutThreshold'
            'LockoutDuration'
            'LockoutObservationWindow'
            'MinPasswordAge'
            'MaxPasswordAge'
        )
        foreach ($pso in $FineGrained) {
            $dn = Get-ADAnalyzerDirectoryField $pso 'DistinguishedName'
            if ($dn -isnot [string] -or [string]::IsNullOrWhiteSpace($dn)) {
                continue
            }
            if ($index.ContainsKey($dn)) {
                $index[$dn].Count++
                continue
            }
            $complete = $true
            foreach ($field in $requiredFields) {
                if ($null -eq (Get-ADAnalyzerDirectoryField $pso $field)) {
                    $complete = $false
                    break
                }
            }
            $index[$dn] = [pscustomobject]@{
                Policy = $pso
                Count = 1
                Complete = $complete
            }
        }
        return $index
    }

    hidden [pscustomobject] PlanResultantPolicy(
        [object]$User,
        [Collections.Generic.Dictionary[string, object]]$Index,
        [Collections.IDictionary]$Coverage
    ) {
        $key = 'ResultantPasswordPolicy:' + $User.DistinguishedName
        # Only a positive server-computed association can select cached policy.
        # An absent attribute can also mean unreadable and requires the dedicated query.
        $dn = $User.ResultantPasswordPolicyDN
        if ($dn -and $Index.ContainsKey($dn) -and $Index[$dn].Count -eq 1 -and $Index[$dn].Complete) {
            $Coverage[$key] = 'Collected'
            return [pscustomobject]@{
                Key = $key
                Arguments = $null
                CachedPolicy = $Index[$dn].Policy
            }
        }
        return [pscustomobject]@{
            Key = $key
            Arguments = @{
                Identity = $User.DistinguishedName
            }
            CachedPolicy = $null
        }
    }

    hidden [pscustomobject] CreateResultantPolicyRecord(
        [object]$Target,
        [object]$Effective,
        [object]$DefaultPolicy,
        [object]$Status
    ) {
        return [pscustomobject]@{
            Target = $Target
            Policy = if ($Effective) {
                $Effective
            }
            else {
                $DefaultPolicy
            }
            Source = if ($Effective) {
                'FineGrained'
            }
            else {
                'DefaultDomain'
            }
            Status = $Status
        }
    }

    hidden [void] CompleteResultantPolicyCoverage(
        [Collections.IDictionary]$Coverage,
        [Collections.Generic.List[object]]$Resultant
    ) {
        $Coverage['ResultantPasswordPolicies'] = if (@($Resultant | Where-Object Status -ne 'Collected').Count) {
            'Partial'
        }
        elseif ($Coverage['Users'] -eq 'Collected') {
            'Collected'
        }
        else {
            'Unreadable'
        }
    }

    hidden [pscustomobject] PlanAcl(
        [bool]$IncludeAcl,
        [string]$DomainDn,
        [string]$SchemaDn,
        [string]$SearchBase
    ) {
        $plan = [pscustomobject]@{
            IncludeAcl = $IncludeAcl
            Enabled = [bool]($IncludeAcl -and $DomainDn)
            GuidMap = @{}
            Entries = [Collections.Generic.List[object]]::new()
            Observations = [Collections.Generic.List[object]]::new()
            Targets = [Collections.Generic.List[object]]::new()
            SchemaArguments = $null
            OuArguments = $null
            GpoArguments = $null
        }
        if ($plan.Enabled) {
            if ($SchemaDn) {
                $plan.SchemaArguments = @{
                    SearchBase = $SchemaDn
                    LDAPFilter = '(|(objectClass=attributeSchema)(objectClass=classSchema))'
                    Properties = @('lDAPDisplayName', 'schemaIDGUID')
                }
            }
            $plan.OuArguments = @{
                Filter = '*'
                SearchBase = if ($SearchBase) {
                    $SearchBase
                }
                else {
                    $DomainDn
                }
            }
            $plan.GpoArguments = @{
                SearchBase = ('CN=Policies,CN=System,' + $DomainDn)
                LDAPFilter = '(objectClass=groupPolicyContainer)'
                Properties = @('displayName')
            }
        }
        return $plan
    }

    hidden [hashtable] PlanAclExtendedRights([string]$ConfigurationDn) {
        if (-not $ConfigurationDn) {
            return $null
        }
        return @{
            SearchBase = ('CN=Extended-Rights,' + $ConfigurationDn)
            LDAPFilter = '(objectClass=controlAccessRight)'
            Properties = @('rightsGuid', 'displayName')
        }
    }

    hidden [void] AddAclGuidLabel([hashtable]$GuidMap, [string]$Key, [string]$Label) {
        $GuidMap[$Key] = $Label
    }

    hidden [pscustomobject] CreateAclSchemaError([string]$SchemaDn) {
        return [pscustomobject]@{
            Collector = 'AclSchema'
            Target = $SchemaDn
            Status = 'Unknown'
            Message = 'Unparseable schema GUID'
        }
    }

    hidden [void] AddAclBaseTargets([Collections.Generic.List[object]]$Targets, [string]$DomainDn) {
        $this.AddAclTarget($Targets, $DomainDn, 'DomainRoot')
        $this.AddAclTarget($Targets, ('CN=AdminSDHolder,CN=System,' + $DomainDn), 'AdminSDHolder')
    }

    hidden [void] AddAclTarget([Collections.Generic.List[object]]$Targets, [string]$Dn, [string]$Kind) {
        $Targets.Add([pscustomobject]@{
                DN = $Dn
                Type = $Kind
            })
    }

    hidden [pscustomobject] PlanAclDescriptor([pscustomobject]$Target) {
        return [pscustomobject]@{
            Key = ('Acl:' + $Target.DN)
            Arguments = @{
                Identity = $Target.DN
                Properties = @('nTSecurityDescriptor')
            }
        }
    }

    hidden [object] AclDescriptorStatus([object]$Status, [object]$Descriptor) {
        if ($Status -eq 'Collected' -and $null -eq $Descriptor) {
            return 'Unreadable'
        }
        return $Status
    }

    hidden [pscustomobject] CreateAclReadError([object]$Target, [string]$Message) {
        return [pscustomobject]@{
            Collector = 'Acl'
            Target = $Target
            Status = 'Unreadable'
            Message = $Message
        }
    }

    hidden [void] AddAclObservation(
        [Collections.Generic.List[object]]$Observations,
        [pscustomobject]$Target,
        [object]$Status
    ) {
        $Observations.Add([pscustomobject]@{
                Target = $Target.DN
                Type = $Target.Type
                Status = $Status
            })
    }

    hidden [void] CompleteAclCoverage([Collections.IDictionary]$Coverage, [pscustomobject]$Plan) {
        $Coverage['Acl'] = if ($Plan.Enabled) {
            if ($Coverage['AclOUs'] -eq 'Unreadable' -or
                $Coverage['AclGPOs'] -eq 'Unreadable' -or
                @($Plan.Observations | Where-Object Status -ne 'Collected').Count) {
                'Partial'
            }
            else {
                'Collected'
            }
        }
        elseif ($Plan.IncludeAcl) {
            'Unreadable'
        }
        else {
            'NotConfigured'
        }
    }

    hidden [pscustomobject] CreateAclSnapshot(
        [Collections.Generic.List[object]]$Observations,
        [Collections.Generic.List[object]]$Entries,
        [hashtable]$GuidMap
    ) {
        return [pscustomobject]@{
            Targets = $Observations.ToArray()
            Entries = $Entries.ToArray()
            GuidMap = $GuidMap
            EffectiveAccessCalculated = $false
        }
    }

    hidden [object] PlanHosts([object]$Context, [object]$Analysis, [object[]]$Controllers) {
        $fallback = Get-ADAnalyzerDirectoryField $Analysis 'IncludeHostChecks' $false
        if (-not [bool](Get-ADAnalyzerDirectoryField $Context 'IncludeHostChecks' $fallback)) {
            return $null
        }
        return [pscustomobject]@{
            Names = @($Controllers | ForEach-Object { [string](Get-ADAnalyzerDirectoryField $_ 'HostName') })
            TimeoutSeconds = Get-ADAnalyzerDirectoryField $Analysis 'HostTimeoutSeconds' 30
        }
    }

    hidden [void] CompleteHostCoverage(
        [System.Collections.IDictionary]$Coverage,
        [object[]]$Hosts,
        [bool]$Enabled
    ) {
        if (-not $Enabled) {
            $Coverage['Hosts'] = 'NotConfigured'
            return
        }
        if (-not $Hosts.Count) {
            $Coverage['Hosts'] = 'Unreadable'
            return
        }

        $status = 'Collected'
        # Resolve the collector after its script is dot-sourced.
        $hostCollectorType = 'ADAnalyzerHostCollector' -as [type]
        $hostCollector = $hostCollectorType::new()
        :scanHosts foreach ($hostRecord in $Hosts) {
            if ($hostRecord.Status -ne 'Observed') {
                $status = 'Partial'
                break scanHosts
            }

            $registry = $hostRecord.PSObject.Properties['Registry']
            if ($null -eq $registry) {
                continue
            }
            foreach ($record in $registry.Value) {
                if ($null -eq $record -or $record.Status -ne 'Unknown') {
                    continue
                }

                $members = $record.PSObject.Properties
                $returnCode = $members['ReturnValue']
                if ($null -ne $returnCode) {
                    # Win32 code 2 is the established missing-value observation.
                    if ($hostCollector.RegistryReturnCodeIs($returnCode.Value, 2)) {
                        continue
                    }
                }
                elseif ($null -eq $members['Message']) {
                    continue
                }

                $status = 'Partial'
                break scanHosts
            }
        }

        $Coverage['Hosts'] = $status
    }

    hidden [object] DescribeUsersObservation(
        [string]$RequestedSearchBase,
        [string]$SearchBase,
        [string]$Server,
        [object]$RootDse,
        [string]$Mode,
        [Collections.IDictionary]$Coverage
    ) {
        if ([string]::IsNullOrWhiteSpace($RequestedSearchBase)) {
            return $null
        }

        $observedAt = $null
        $status = 'Unreadable'
        if ($Coverage['Users'] -eq 'Collected') {
            $status = 'Completed'
            $observedAt = [datetime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        }
        elseif ($Mode -eq 'PSDrive' -and $Coverage['DirectoryConnection'] -ne 'Collected') {
            $status = 'Unobserved'
        }

        $controller = $null
        $ErrorActionPreference = 'Stop'
        try {
            $reportedServer = Get-ADAnalyzerDirectoryObservationField $RootDse 'DnsHostName'
            if ($reportedServer -is [string] -and
                [string]::Equals($reportedServer, $Server, [StringComparison]::OrdinalIgnoreCase)) {
                $controller = $Server
            }
        }
        catch {
            # A missing controller witness does not change the query outcome.
            $controller = $null
        }
        return [pscustomobject][ordered]@{
            Version = 1
            RequestedSearchBase = $RequestedSearchBase
            SearchBase = $SearchBase
            Server = $controller
            Mode = $Mode
            ObservedAt = $observedAt
            Status = $status
        }
    }

    hidden [object] ReadMachineAccountQuota([object[]]$Settings, [string]$DomainDn) {
        if ($null -eq $Settings -or $Settings.Count -ne 1 -or $null -eq $Settings[0]) {
            return $null
        }

        $root = Get-ADAnalyzerDirectoryObservationField $Settings[0] 'DistinguishedName'
        $values = @(Get-ADAnalyzerDirectoryField $Settings[0] 'ms-DS-MachineAccountQuota')
        if ($values.Count -ne 1) {
            return $null
        }
        $settingsType = 'ADAnalyzer.Directory.DomainSettings' -as [type]
        return $settingsType::BindMachineAccountQuota($DomainDn, $root, $values[0])
    }

    hidden [object] CreateSnapshot([hashtable]$Observations) {
        $connectionStatus = $Observations.ConnectionStatus
        if ($Observations.ConnectionMode -eq 'PSDrive' -and $Observations.Coverage['DirectoryConnection'] -ne 'Collected') {
            $connectionStatus = 'Unreadable'
        }
        $snapshot = [ordered]@{
            Server = $Observations.Server
            Domain = [pscustomobject]@{
                DistinguishedName = $Observations.DomainDn
                DNSRoot = Get-ADAnalyzerDirectoryField $Observations.Domain 'DNSRoot'
                SID = $Observations.DomainSid
                RootDomainSID = $Observations.RootDomainSid
                DomainMode = Get-ADAnalyzerDirectoryField $Observations.Domain 'DomainMode'
                ForestMode = Get-ADAnalyzerDirectoryField $Observations.Forest 'ForestMode'
                MachineAccountQuota = $this.ReadMachineAccountQuota($Observations.Settings, $Observations.DomainDn)
                OptionalFeatures = $Observations.OptionalFeatures
                FeatureSchema = $Observations.FeatureSchema
                PrivilegedSids = @($Observations.PrivilegedSids | Select-Object -Unique)
            }
            Users = $Observations.Users
            Groups = $Observations.Groups
            Computers = $Observations.Computers
            ServiceAccounts = $Observations.ServiceAccounts
            DirectoryConnection = [pscustomobject]@{
                Mode = $Observations.ConnectionMode
                Server = $Observations.Server
                Status = $connectionStatus
            }
            Objects = @($Observations.Users) + @($Observations.Computers) + @($Observations.ServiceAccounts)
            Trusts = $Observations.Trusts
            PasswordPolicies = [pscustomobject]@{
                Default = $Observations.DefaultPolicy
                FineGrained = $Observations.FineGrained
                Resultant = $Observations.Resultant.ToArray()
            }
            DomainControllers = $Observations.Controllers
            Acl = $Observations.Acl
            Hosts = $Observations.Hosts
            Errors = $Observations.Errors.ToArray()
            Coverage = $Observations.Coverage
        }
        if ($null -ne $Observations.UsersObservation) {
            $snapshot['UsersObservation'] = $Observations.UsersObservation
        }
        return [pscustomobject]$snapshot
    }
}

# Dot-source the observation in the caller that owns the local drive. Keep
# preflight throws and terminal rethrows in the entry point's native scope.
function Get-ADAnalyzerDirectoryObservation {
    return {
        try {
            if ($connectionMode -eq 'PSDrive') {
                try {
                    $previousLocation = Get-Location
                    $driveName = 'ADAnalyzerData' + [guid]::NewGuid().ToString('N')
                    $driveArguments = $collector.CreateDriveParameters($driveName, $domainDn, $common)
                    $drive = New-PSDrive @driveArguments
                    if ($drive.Provider.Name -ne 'ActiveDirectory') {
                        throw 'The requested AD PSDrive provider was not established'
                    }
                    Set-Location -LiteralPath ($drive.Name + ':') -ErrorAction Stop
                    $expectedDrive = $drive.Name
                    $null = $common.Remove('Credential')
                    $connectionStatus = 'Connected'
                    $coverage['DirectoryConnection'] = 'Collected'
                }
                catch {
                    $connectionStatus = 'Unreadable'
                    $coverage['DirectoryConnection'] = 'Unreadable'
                    $connectionError = 'AD PSDrive connection is unavailable: ' + $_.Exception.Message
                    $errors.Add([pscustomobject]@{
                            Collector = 'DirectoryConnection'
                            Target = $server
                            Status = 'Unreadable'
                            Message = $_.Exception.Message
                            ExceptionType = $_.Exception.GetType().FullName
                        }) > $null
                }
            }
            $forest = @(& $query 'Get-ADForest' @{} 'Forest') | Select-Object -First 1
            $rootDomainSid = $domainSid
            $forestRoot = [string](Get-ADAnalyzerDirectoryField $forest 'RootDomain')
            if ($forestRoot) {
                $request = $collector.ForestRootRequest($forestRoot, (Get-ADAnalyzerDirectoryField $domain 'DNSRoot'))
                if ($null -ne $request) {
                    $rootDomain = @(& $query $request.Command $request.Arguments $request.Key) | Select-Object -First 1
                    $rootDomainSid = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $rootDomain 'DomainSID')
                }
            }

            $schema = @()
            $schemaDn = [string](Get-ADAnalyzerDirectoryField $root 'SchemaNamingContext')
            $request = $collector.FeatureSchemaRequest($schemaDn, $coverage)
            if ($null -ne $request) {
                $schema = @(& $query $request.Command $request.Arguments $request.Key)
            }
            $available = @($schema | ForEach-Object { [string](Get-ADAnalyzerDirectoryField $_ 'lDAPDisplayName') })
            $requestedSearchBase = [string](Get-ADAnalyzerDirectoryField $Context 'SearchBase')
            $searchBase = $requestedSearchBase
            if ([string]::IsNullOrWhiteSpace($searchBase)) {
                $searchBase = $domainDn
            }

            $accountPlan = $collector.AccountPlan($searchBase, $domainDn, $available, $Profile, $coverage, $errors, $server)
            $rawUsers = @(& $query 'Get-ADUser' $accountPlan.UserArguments 'Users')
            $usersObservation = $collector.DescribeUsersObservation(
                $requestedSearchBase,
                $accountPlan.UserArguments.SearchBase,
                $server,
                $root,
                $connectionMode,
                $coverage
            )
            $rawComputers = @(& $query 'Get-ADComputer' $accountPlan.ComputerArguments 'Computers')
            $groups = @(& $query 'Get-ADGroup' $accountPlan.GroupArguments 'Groups')
            $trusts = @(& $query 'Get-ADTrust' $accountPlan.TrustArguments 'Trusts')
            $controllers = @(& $query 'Get-ADDomainController' $accountPlan.ControllerArguments 'DomainControllers')
            $rawServices = @(& $query 'Get-ADServiceAccount' $accountPlan.ServiceArguments 'ServiceAccounts')

            $settings = $null
            $optional = @()
            $defaultPolicy = $null
            $fineGrained = @()
            $resultant = [System.Collections.Generic.List[object]]::new()
            $policyPlan = $collector.DomainPolicyPlan($domainDn, $coverage)
            if ($null -ne $policyPlan) {
                $settings = @(& $query 'Get-ADObject' $policyPlan.SettingsArguments 'DomainSettings')
                $defaultPolicy = @(& $query 'Get-ADDefaultDomainPasswordPolicy' $policyPlan.DefaultArguments 'DefaultPasswordPolicy') |
                    Select-Object -First 1
                if ($null -eq $defaultPolicy -and $coverage['DefaultPasswordPolicy'] -eq 'Collected') {
                    $coverage['DefaultPasswordPolicy'] = 'Unreadable'
                }
                $fineGrained = @(& $query 'Get-ADFineGrainedPasswordPolicy' $policyPlan.FineGrainedArguments 'FineGrainedPasswordPolicies')
                $optional = @(& $query 'Get-ADOptionalFeature' $policyPlan.OptionalArguments 'OptionalFeatures')
            }

            $projection = @{
                AdditionalProperties = $accountPlan.AdditionalProperties
                PreserveClassificationInput = $accountPlan.PreserveClassificationInput
            }
            $users = @($rawUsers | ForEach-Object { ConvertTo-ADAnalyzerDirectoryObject $_ 'User' @projection })
            $computers = @($rawComputers | ForEach-Object { ConvertTo-ADAnalyzerDirectoryObject $_ 'Computer' @projection })
            $services = @($rawServices | ForEach-Object { ConvertTo-ADAnalyzerDirectoryObject $_ 'ServiceAccount' @projection })
            $classified = $collector.ClassifyAccounts(
                $users, $computers, $services, $groups, $domainSid, $rootDomainSid, $Profile, $coverage,
                $accountPlan.PreserveClassificationInput
            )
            $computers = $classified.Computers
            $privilegedSids = $classified.PrivilegedSids
            $resultantPsoAvailable = $accountPlan.ResultantPsoAvailable

            $psoIndex = $collector.BuildResultantPolicyIndex($resultantPsoAvailable, $coverage, $fineGrained)
            foreach ($user in $users) {
                $policyPlan = $collector.PlanResultantPolicy($user, $psoIndex, $coverage)
                $effective = $policyPlan.CachedPolicy
                if ($null -ne $policyPlan.Arguments) {
                    $effective = @(& $query 'Get-ADUserResultantPasswordPolicy' $policyPlan.Arguments $policyPlan.Key) |
                        Select-Object -First 1
                }
                if ($null -eq $effective -and $null -eq $defaultPolicy -and
                    $coverage[$policyPlan.Key] -eq 'Collected') {
                    $coverage[$policyPlan.Key] = 'Unreadable'
                }

                $resultant.Add($collector.CreateResultantPolicyRecord(
                        $user.DistinguishedName, $effective, $defaultPolicy, $coverage[$policyPlan.Key]
                    ))
            }
            $collector.CompleteResultantPolicyCoverage($coverage, $resultant)

            $analysis = Get-ADAnalyzerDirectoryField $Profile 'Analysis' @{}
            $includeAcl = [bool](Get-ADAnalyzerDirectoryField $Context 'IncludeAcl' (Get-ADAnalyzerDirectoryField $analysis 'IncludeAcl' $false))
            $aclPlan = $collector.PlanAcl($includeAcl, $domainDn, $schemaDn, $searchBase)
            $aces = $aclPlan.Entries
            $aclTargets = $aclPlan.Observations
            $guidMap = $aclPlan.GuidMap
            if ($aclPlan.Enabled) {
                if ($null -ne $aclPlan.SchemaArguments) {
                    foreach ($entry in @(& $query 'Get-ADObject' $aclPlan.SchemaArguments 'AclSchema')) {
                        $guid = Get-ADAnalyzerDirectoryField $entry 'schemaIDGUID'
                        if ($guid) {
                            try {
                                $label = [string](Get-ADAnalyzerDirectoryField $entry 'lDAPDisplayName')
                                $key = ([guid]$guid).ToString()
                                $collector.AddAclGuidLabel($guidMap, $key, $label)
                            }
                            catch {
                                $errors.Add($collector.CreateAclSchemaError($schemaDn))
                            }
                        }
                    }
                }

                $configDn = [string](Get-ADAnalyzerDirectoryField $root 'ConfigurationNamingContext')
                $rightsArguments = $collector.PlanAclExtendedRights($configDn)
                if ($null -ne $rightsArguments) {
                    foreach ($right in @(& $query 'Get-ADObject' $rightsArguments 'ExtendedRights')) {
                        $label = [string](Get-ADAnalyzerDirectoryField $right 'displayName')
                        $key = [string](Get-ADAnalyzerDirectoryField $right 'rightsGuid')
                        $collector.AddAclGuidLabel($guidMap, $key, $label)
                    }
                }

                $targets = $aclPlan.Targets
                $collector.AddAclBaseTargets($targets, $domainDn)
                foreach ($ou in @(& $query 'Get-ADOrganizationalUnit' $aclPlan.OuArguments 'AclOUs')) {
                    $dn = [string](Get-ADAnalyzerDirectoryField $ou 'DistinguishedName')
                    $collector.AddAclTarget($targets, $dn, 'OU')
                }
                foreach ($gpo in @(& $query 'Get-ADObject' $aclPlan.GpoArguments 'AclGPOs')) {
                    $dn = [string](Get-ADAnalyzerDirectoryField $gpo 'DistinguishedName')
                    $collector.AddAclTarget($targets, $dn, 'GPO')
                }
                foreach ($target in $targets) {
                    $descriptorPlan = $collector.PlanAclDescriptor($target)
                    $record = @(& $query 'Get-ADObject' $descriptorPlan.Arguments $descriptorPlan.Key) |
                        Select-Object -First 1
                    $descriptor = Get-ADAnalyzerDirectoryField $record 'nTSecurityDescriptor'
                    $status = $collector.AclDescriptorStatus($coverage[$descriptorPlan.Key], $descriptor)
                    try {
                        foreach ($ace in @(Get-ADAnalyzerSecurityAces $descriptor $target.DN $target.Type)) {
                            $ace | Add-Member NoteProperty ObjectTypeName (Get-ADAnalyzerDirectoryField $guidMap $ace.ObjectType $ace.ObjectType)
                            $aces.Add($ace)
                        }
                    }
                    catch {
                        $status = 'Unreadable'
                        $errors.Add($collector.CreateAclReadError($target.DN, $_.Exception.Message))
                    }
                    $collector.AddAclObservation($aclTargets, $target, $status)
                }
            }
            $collector.CompleteAclCoverage($coverage, $aclPlan)

            $hosts = @()
            $hostPlan = $collector.PlanHosts($Context, $analysis, $controllers)
            if ($null -ne $hostPlan) {
                if ($null -eq $capabilities) {
                    $hostArguments = @{
                        ComputerNames = $hostPlan.Names
                        Credential = $credential
                        Errors = $errors
                        TimeoutSeconds = $hostPlan.TimeoutSeconds
                        Profile = $Profile
                    }
                    $hosts = @(Get-ADAnalyzerHostData @hostArguments)
                }
                else {
                    $hostCollector = [ADAnalyzerHostCollector]::new()
                    $hostResults = $hostCollector.Collect($hostPlan.Names, $credential, $hostPlan.TimeoutSeconds, $Profile)
                    $hosts = $hostResults.Hosts
                    foreach ($failure in $hostResults.Errors) {
                        $errors.Add($failure)
                    }
                }
            }
            $collector.CompleteHostCoverage($coverage, $hosts, ($null -ne $hostPlan))
            $result = $collector.CreateSnapshot(@{
                    Server = $server
                    Domain = $domain
                    DomainDn = $domainDn
                    DomainSid = $domainSid
                    RootDomainSid = $rootDomainSid
                    Forest = $forest
                    Settings = $settings
                    OptionalFeatures = $optional
                    FeatureSchema = $available
                    PrivilegedSids = $privilegedSids
                    Users = $users
                    Groups = $groups
                    Computers = $computers
                    ServiceAccounts = $services
                    ConnectionMode = $connectionMode
                    ConnectionStatus = $connectionStatus
                    Trusts = $trusts
                    DefaultPolicy = $defaultPolicy
                    FineGrained = $fineGrained
                    Resultant = $resultant
                    Controllers = $controllers
                    Acl = $collector.CreateAclSnapshot($aclTargets, $aces, $guidMap)
                    Hosts = $hosts
                    Errors = $errors
                    Coverage = $coverage
                    UsersObservation = $usersObservation
                })
        }
        catch {
            $primaryError = $_
        }
        finally {
            if ($null -ne $drive) {
                try {
                    Set-Location -LiteralPath $previousLocation.Path -ErrorAction Stop
                }
                catch {
                    $restorationError = $_
                }
                try {
                    Remove-PSDrive -Name $drive.Name -Force -ErrorAction Stop -WhatIf:$false -Confirm:$false
                }
                catch {
                    $removalError = $_
                }
            }
        }
    }
}

function Get-ADAnalyzerDirectoryData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][hashtable]$Profile

    )
    $collector = [ADAnalyzerDirectoryCollector]::new()
    $connectionMode = $collector.ResolveMode(
        (Get-ADAnalyzerDirectoryField (Get-ADAnalyzerDirectoryField $Profile 'Analysis' @{}) 'DirectoryConnection' 'PSDrive')
    )
    if (-not $connectionMode) {
        throw 'Analysis.DirectoryConnection must be PSDrive or Direct'
    }
    $server = [string](Get-ADAnalyzerDirectoryField $Context 'Server')
    if ([string]::IsNullOrWhiteSpace($server)) {
        $server = [string](Get-ADAnalyzerDirectoryField $Context 'Domain')
    }
    if ([string]::IsNullOrWhiteSpace($server)) {
        throw 'Context.Server or Context.Domain is required'
    }
    $credential = Get-ADAnalyzerDirectoryField $Context 'Credential'
    $common = @{
        Server = $server
    }
    if ($null -ne $credential -and $credential -ne [pscredential]::Empty) {
        $common['Credential'] = $credential
    }
    $capabilities = $null
    $coverage = [ordered]@{}
    $errors = [System.Collections.Generic.List[object]]::new()
    $expectedDrive = $null
    $connectionError = $null
    $query = { param(
            $Command,
            $Arguments,
            $Key

        ) $splat = @{} + $common + $Arguments
        @(Invoke-ADAnalyzerDirectoryQuery $Command $splat $Key $coverage $errors $server `
                -ExpectedDrive $expectedDrive `
                -ConnectionError $connectionError) }
    $root = @(& $query 'Get-ADRootDSE' @{} 'RootDSE') | Select-Object -First 1
    $domainIdentity = [string](Get-ADAnalyzerDirectoryField $Context 'Domain')
    if ([string]::IsNullOrWhiteSpace($domainIdentity)) {
        $domainIdentity = [string](Get-ADAnalyzerDirectoryField $root 'DefaultNamingContext' $server)
    }
    $domain = @(& $query 'Get-ADDomain' @{
            Identity = $domainIdentity
        } 'Domain') | Select-Object -First 1
    $domainDn = [string](Get-ADAnalyzerDirectoryField $domain 'DistinguishedName' (Get-ADAnalyzerDirectoryField $root 'DefaultNamingContext'))
    $domainSid = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $domain 'DomainSID')
    $drive = $null
    $previousLocation = $null
    $primaryError = $null
    $restorationError = $null
    $removalError = $null
    $result = $null
    $connectionStatus = 'Direct'
    $coverage['DirectoryConnection'] = 'NotConfigured'
    $observation = Get-ADAnalyzerDirectoryObservation
    . $observation
    if ($null -ne $primaryError) {
        if ($null -ne $restorationError) {
            $primaryError.Exception.Data['ADAnalyzerLocationRestorationError'] = $restorationError.Exception.Message
        }
        if ($null -ne $removalError) {
            $primaryError.Exception.Data['ADAnalyzerDriveRemovalError'] = $removalError.Exception.Message
        }
        throw $primaryError
    }
    if ($null -ne $restorationError) {
        if ($null -ne $removalError) {
            $restorationError.Exception.Data['ADAnalyzerDriveRemovalError'] = $removalError.Exception.Message
        }
        throw $restorationError
    }
    if ($null -ne $removalError) {
        throw $removalError
    }
    $result
}

function Add-ADAnalyzerDirectoryCheck {
    param(
        [string]$RuleId,
        [string]$Status,
        [string]$Severity,
        [string]$Category,
        [string]$Target,
        $Observed,
        $Expected,
        $Evidence,
        [string]$Message,
        $Object,
        [string]$Applicability = 'Unknown'

    )
    $splat = @{
        RuleId = $RuleId
        Status = $Status
        Severity = $Severity
        Category = $Category
        Target = $Target
        Observed = $Observed
        Expected = $Expected
        Evidence = $Evidence
        Message = $Message
        Applicability = $Applicability
    }
    if ($null -ne $Object) {
        $splat['Object'] = $Object
    }
    New-ADAnalyzerCheck @splat
}

function Test-ADAnalyzerOperatingSystemProfile {
    param(
        $Object,
        [object[]]$Entries = @(),
        [datetimeoffset]$ReferenceTime = [datetimeoffset]::UtcNow

    )
    $evaluator = [ADAnalyzerDirectoryPolicyEvaluator]::new()
    return $evaluator.EvaluateOperatingSystem($Object, $Entries, $ReferenceTime)
}

. (Join-Path $PSScriptRoot 'ADDirectoryPolicyEvaluation.ps1')

function Test-ADAnalyzerDirectoryPolicy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Data,
        [Parameter(Mandatory = $true)][hashtable]$Profile

    )
    $evaluator = [ADAnalyzerDirectoryPolicyEvaluator]::new()
    $preference = if ($PSBoundParameters.ContainsKey('ErrorAction')) {
        $PSBoundParameters.ErrorAction
    }
    else {
        $ErrorActionPreference
    }

    $evaluator.EvaluateForCommand($Data, $Profile, $PSCmdlet, $preference)
}
