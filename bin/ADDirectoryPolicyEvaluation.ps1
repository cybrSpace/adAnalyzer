class ADAnalyzerDirectoryPolicyEvaluator {
    ADAnalyzerDirectoryPolicyEvaluator() {
    }

    [pscustomobject] EvaluateOperatingSystem([object]$Object, [object[]]$Entries) {
        return $this.EvaluateOperatingSystem($Object, $Entries, [datetimeoffset]::UtcNow)
    }

    [pscustomobject] EvaluateOperatingSystem(
        [object]$Object,
        [object[]]$Entries,
        [datetimeoffset]$ReferenceTime
    ) {
        $name = [string](Get-ADAnalyzerDirectoryField $Object 'OperatingSystem')
        $version = [string](Get-ADAnalyzerDirectoryField $Object 'OperatingSystemVersion')
        $build = Get-ADAnalyzerDirectoryField $Object 'BuildNumber'
        if ($null -eq $build -and $version -match '\((\d+)\)') {
            $parsedBuild = $null
            if ([Management.Automation.LanguagePrimitives]::TryConvertTo($Matches[1], [long], [ref]$parsedBuild)) {
                $build = $parsedBuild
            }
        }
        if ($null -eq $build) {
            $parsed = $null
            if ([version]::TryParse($version, [ref]$parsed) -and $parsed.Build -ge 0) {
                $build = $parsed.Build
            }
        }
        $esu = Get-ADAnalyzerDirectoryField $Object 'EsuStatus'
        $esuUntil = Get-ADAnalyzerDirectoryField $Object 'EsuValidUntil'
        $results = [System.Collections.Generic.List[object]]::new()
        foreach ($entry in $Entries) {
            $nameOnly = $entry -is [string]
            $pattern = if ($nameOnly) {
                $entry
            }
            else {
                [string](Get-ADAnalyzerDirectoryField $entry 'Name')
            }
            if (-not $nameOnly -and -not $pattern) {
                $results.Add([pscustomobject]@{
                        Status = 'Invalid'
                        Reason = 'OS profile entry requires Name'
                        Entry = $entry
                    })
                continue
            }
            try {
                if ($name -notlike $pattern) {
                    continue
                }
            }
            catch {
                $results.Add([pscustomobject]@{
                        Status = 'Invalid'
                        Reason = 'Invalid OS Name wildcard'
                        Entry = $entry
                    })
                continue
            }
            if ($nameOnly) {
                $results.Add([pscustomobject]@{
                        Status = 'Unknown'
                        Reason = 'A name-only allowlist is not lifecycle/build support evidence'
                        Entry = $entry
                    })
                continue
            }
            $versionPattern = Get-ADAnalyzerDirectoryField $entry 'VersionPattern'
            $minimum = Get-ADAnalyzerDirectoryField $entry 'MinimumBuild'
            $maximum = Get-ADAnalyzerDirectoryField $entry 'MaximumBuild'
            $until = Get-ADAnalyzerDirectoryField $entry 'SupportedUntil'
            $requireEsu = Get-ADAnalyzerDirectoryField $entry 'RequireEsu'
            $status = 'Pass'
            $reason = 'Explicit profile version/build/lifecycle metadata matches'
            $deadline = [datetimeoffset]::MinValue
            $deadlineValid = $null -ne $until -and [datetimeoffset]::TryParse([string]$until, [ref]$deadline)
            if ($null -ne $until -and -not $deadlineValid) {
                $status = 'Invalid'
                $reason = 'Invalid SupportedUntil timestamp'
            }
            elseif ($versionPattern -and $version -and $null -ne $build) {
                try {
                    if ($version -notmatch [string]$versionPattern) {
                        $status = 'Fail'
                        $reason = 'Operating-system version differs from the explicit profile'
                    }
                }
                catch {
                    $status = 'Invalid'
                    $reason = 'Invalid OS VersionPattern'
                }
            }
            $buildAvailable = $null -ne $build
            $invalidObservedBuild = $false
            if ($status -eq 'Pass' -and $buildAvailable -and ($null -ne $minimum -or $null -ne $maximum)) {
                $number = $null
                $minimumBuild = $null
                $maximumBuild = $null
                if (-not [Management.Automation.LanguagePrimitives]::TryConvertTo($build, [long], [ref]$number)) {
                    $buildAvailable = $false
                    $invalidObservedBuild = $true
                }
                elseif ($null -ne $minimum -and
                    -not [Management.Automation.LanguagePrimitives]::TryConvertTo($minimum, [long], [ref]$minimumBuild)) {
                    $status = 'Invalid'
                    $reason = 'Invalid OS MinimumBuild'
                }
                elseif ($null -ne $minimum -and $number -lt $minimumBuild) {
                    $status = 'Fail'
                    $reason = 'Build lies outside the configured range'
                }
                elseif ($null -ne $maximum -and
                    -not [Management.Automation.LanguagePrimitives]::TryConvertTo($maximum, [long], [ref]$maximumBuild)) {
                    $status = 'Invalid'
                    $reason = 'Invalid OS MaximumBuild'
                }
                elseif ($null -ne $maximum -and $number -gt $maximumBuild) {
                    $status = 'Fail'
                    $reason = 'Build lies outside the configured range'
                }
            }
            if ($status -eq 'Pass' -and $deadlineValid -and $deadline -lt $ReferenceTime -and $requireEsu -eq $false) {
                $status = 'Fail'
                $reason = 'Configured support lifecycle has expired'
            }
            if ($status -eq 'Pass' -and
                (-not $buildAvailable -or
                $null -eq $minimum -or
                -not $versionPattern -or
                -not $version -or
                -not $deadlineValid -or
                $null -eq $requireEsu)) {
                $status = 'Unknown'
                $reason = if ($invalidObservedBuild) {
                    'Observed OS build number is invalid'
                }
                else {
                    'Build, version, lifecycle or ESU applicability metadata is missing'
                }
            }
            if ($status -eq 'Pass' -and $requireEsu) {
                $expiry = [datetimeoffset]::MinValue
                if ($null -eq $esu -or $null -eq $esuUntil -or -not [datetimeoffset]::TryParse([string]$esuUntil, [ref]$expiry)) {
                    $status = 'Unknown'
                    $reason = 'Required ESU enrollment/expiry evidence is missing'
                }
                elseif ($esu -ne 'Active' -or $expiry -lt $ReferenceTime) {
                    $status = 'Fail'
                    $reason = 'Required ESU evidence is inactive or expired'
                }
            }
            $results.Add([pscustomobject]@{
                    Status = $status
                    Reason = $reason
                    Entry = $entry
                })
        }
        $status = if (-not $Entries.Count) {
            'NotConfigured'
        }
        elseif (-not $name) {
            'Unknown'
        }
        elseif (@($results | Where-Object Status -eq 'Invalid').Count) {
            'Invalid'
        }
        elseif (@($results | Where-Object Status -eq 'Pass').Count) {
            'Pass'
        }
        elseif (@($results | Where-Object Status -eq 'Unknown').Count) {
            'Unknown'
        }
        else {
            'Fail'
        }
        return [pscustomobject]@{
            Status = $status
            Observed = [pscustomobject]@{
                Name = $name
                Version = $version
                Build = $build
                EsuStatus = $esu
                EsuValidUntil = $esuUntil
            }
            Expected = $Entries
            Evidence = @{
                Matches = $results.ToArray()
                ReferenceTime = $ReferenceTime.ToString('o')
                LifecycleInferred = $false
            }
        }
    }

    [object[]] Evaluate([object]$Data, [hashtable]$Profile) {
        return $this.EvaluateCore($Data, $Profile, $null, 'Stop')
    }

    hidden [object[]] EvaluateForCommand(
        [object]$Data,
        [hashtable]$Profile,
        [Management.Automation.PSCmdlet]$CommandContext,
        [Management.Automation.ActionPreference]$ErrorPreference
    ) {
        return $this.EvaluateCore($Data, $Profile, $CommandContext, $ErrorPreference)
    }

    hidden [object[]] EvaluateCore(
        [object]$Data,
        [hashtable]$Profile,
        [Management.Automation.PSCmdlet]$CommandContext,
        [Management.Automation.ActionPreference]$ErrorPreference
    ) {
        if ($null -eq $Data) {
            throw [ArgumentNullException]::new('Data')
        }
        if ($null -eq $Profile) {
            throw [ArgumentNullException]::new('Profile')
        }

        $policy = Get-ADAnalyzerDirectoryField $Profile 'Policy' @{}
        $domain = Get-ADAnalyzerDirectoryField $Data 'Domain'
        $domainTarget = Get-ADAnalyzerDirectoryTarget $domain
        $coverage = Get-ADAnalyzerDirectoryField $Data 'Coverage' @{}
        $evaluation = @{
            Data = $Data
            Profile = $Profile
            Policy = $policy
            Domain = $domain
            DomainTarget = $domainTarget
            Coverage = $coverage
            Checks = [Collections.Generic.List[object]]::new()
            CommandContext = $CommandContext
            ErrorPreference = $ErrorPreference
        }

        $this.EvaluateDomain($evaluation)
        $this.EvaluateAccounts($evaluation)
        $this.EvaluateTrustsAndAcl($evaluation)
        $this.EvaluatePasswordPolicies($evaluation)
        $this.EvaluateHostEvidence($evaluation)
        return $evaluation.Checks.ToArray()
    }

    hidden [void] Emit([hashtable]$Evaluation, [Collections.IDictionary]$Specification) {
        $arguments = @{
            Applicability = 'Unknown'
        }
        foreach ($name in $Specification.Keys) {
            $arguments[$name] = $Specification[$name]
        }

        # Preserve the string coercions/defaults of the compatibility check helper.
        foreach ($name in @('RuleId', 'Status', 'Severity', 'Category', 'Target', 'Message', 'Applicability')) {
            $arguments[$name] = [string]$arguments[$name]
        }
        if ($null -eq $arguments.Object) {
            $arguments.Remove('Object')
        }

        $ErrorActionPreference = if ($null -ne $Evaluation.CommandContext -and
            $Evaluation.ErrorPreference -ne 'Stop') {
            'Continue'
        }
        else {
            'Stop'
        }
        if ($Evaluation.ErrorPreference -eq 'Ignore') {
            # Windows PowerShell 5.1 accepts Ignore as a parameter, not a preference.
            $arguments.ErrorAction = 'Ignore'
        }

        foreach ($item in @(New-ADAnalyzerCheck @arguments 2>&1)) {
            if ($item -is [Management.Automation.ErrorRecord]) {
                if ($null -eq $Evaluation.CommandContext) {
                    throw $item
                }
                $Evaluation.CommandContext.WriteError($item)
            }
            elseif ($null -ne $Evaluation.CommandContext) {
                $Evaluation.CommandContext.WriteObject($item)
            }
            else {
                $Evaluation.Checks.Add($item)
            }
        }
    }

    hidden [void] EvaluateDomain([hashtable]$Evaluation) {
        $Data = $Evaluation.Data
        $Profile = $Evaluation.Profile
        $policy = $Evaluation.Policy
        $domain = $Evaluation.Domain
        $domainTarget = $Evaluation.DomainTarget
        $coverage = $Evaluation.Coverage

        foreach ($key in @('Domain',
                'Users',
                'Groups',
                'Computers',
                'Trusts',
                'DefaultPasswordPolicy',
                'FineGrainedPasswordPolicies',
                'ResultantPasswordPolicies',
                'ServiceAccounts',
                'Acl',
                'Hosts')) {
            $state = [string](Get-ADAnalyzerDirectoryField $coverage $key 'Unreadable')
            if ($state -ne 'Collected') {
                $status = if ($state -eq 'NotConfigured') {
                    'NotConfigured'
                }
                elseif ($state -eq 'Unreadable') {
                    'Unreadable'
                }
                else {
                    'Unknown'
                }
                $this.Emit($Evaluation, @{
                    RuleId = ('COLLECTION.' + $key.ToUpperInvariant())
                    Status = $status
                    Severity = 'Information'
                    Category = 'Coverage'
                    Target = $domainTarget
                    Observed = $state
                    Expected = 'Collected'
                    Evidence = @()
                    Message = ('Collection coverage: ' + $key)
                    Object = $null
                })
            }
        }
        $quota = Get-ADAnalyzerDirectoryField $domain 'MachineAccountQuota'
        $expectedQuota = Get-ADAnalyzerDirectoryField $policy 'MachineAccountQuota' 0

        # Keep native casts in order and preserve the original values for the check.
        $quotaCount = $null
        $maximumCount = 0L
        $blankQuota = $quota -is [string] -and [string]::IsNullOrWhiteSpace($quota)
        if ($null -ne $quota -and -not $blankQuota) {
            $quotaCount = [long]$quota
            $maximumCount = [long]$expectedQuota

            # A native cast can turn a Boolean or round a fractional observation into a count.
            $quotaForComparison = $quota
            if ($quota -is [string]) {
                $quotaForComparison = $quota -as [decimal]
                if ($quotaForComparison -eq 0) {
                    # Decimal can round tiny nonzero text to zero before the integer comparison.
                    $quotaForComparison = $quota -as [double]
                }
            }
            $canHaveFraction = $quotaForComparison -is [decimal] -or
                $quotaForComparison -is [double] -or $quotaForComparison -is [single]
            if ($quota -is [bool] -or ($canHaveFraction -and $quotaForComparison -ne $quotaCount)) {
                $quotaCount = $null
            }
        }
        $settingsType = 'ADAnalyzer.Directory.DomainSettings' -as [type]
        $specification = $settingsType::EvaluateMachineAccountQuota($domainTarget, $quotaCount, $maximumCount)
        $specification['Observed'] = $quota
        $specification['Expected'] = $expectedQuota
        $this.Emit($Evaluation, $specification)
        $recycle = @(Get-ADAnalyzerDirectoryField $domain 'OptionalFeatures' @() | Where-Object { [string](Get-ADAnalyzerDirectoryField $_ 'FeatureGUID') -eq '766ddcd8-acd0-445e-f3b9-a7f9b6744f2a' })
        $recycleStatus = if ((Get-ADAnalyzerDirectoryField $coverage 'OptionalFeatures') -ne 'Collected') {
            'Unknown'
        }
        elseif (-not $recycle.Count) {
            'Unknown'
        }
        elseif (@(Get-ADAnalyzerDirectoryField $recycle[0] 'EnabledScopes' @()).Count) {
            'Pass'
        }
        else {
            'Fail'
        }
        $this.Emit($Evaluation, @{
            RuleId = 'DOMAIN.RECYCLE_BIN'
            Status = $recycleStatus
            Severity = 'Medium'
            Category = 'Domain'
            Target = $domainTarget
            Observed = @($recycle | ForEach-Object { Get-ADAnalyzerDirectoryField $_ 'EnabledScopes' })
            Expected = 'Recycle Bin optional feature enabled'
            Evidence = @()
            Message = 'This check observes optional-feature configuration and does not enable it.'
            Object = $null
            Applicability = 'Configured'
        })
    }

    hidden [hashtable] GetScopedUserEvidence([object]$Data) {
        $observation = Get-ADAnalyzerDirectoryObservationField $Data 'UsersObservation'
        $version = Get-ADAnalyzerDirectoryObservationField $observation 'Version'
        $outcome = Get-ADAnalyzerDirectoryObservationField $observation 'Status'
        $scope = Get-ADAnalyzerDirectoryObservationField $observation 'SearchBase'
        $requestedScope = Get-ADAnalyzerDirectoryObservationField $observation 'RequestedSearchBase'
        $coverage = Get-ADAnalyzerDirectoryObservationField $Data 'Coverage'
        $usersCoverage = Get-ADAnalyzerDirectoryObservationField $coverage 'Users'
        $users = Get-ADAnalyzerDirectoryObservationField $Data 'Users'
        if (($version -isnot [int] -and $version -isnot [long]) -or $version -ne 1 -or
            $outcome -isnot [string] -or $outcome -cne 'Completed' -or
            $usersCoverage -isnot [string] -or $usersCoverage -cne 'Collected' -or
            $scope -isnot [string] -or [string]::IsNullOrWhiteSpace($scope) -or
            $requestedScope -isnot [string] -or -not $scope.Equals($requestedScope, [StringComparison]::OrdinalIgnoreCase) -or
            $users -isnot [Collections.IList]) {
            return $null
        }

        $controller = Get-ADAnalyzerDirectoryObservationField $observation 'Server'
        $directoryServer = Get-ADAnalyzerDirectoryObservationField $Data 'Server'
        $connection = Get-ADAnalyzerDirectoryObservationField $Data 'DirectoryConnection'
        $connectionServer = Get-ADAnalyzerDirectoryObservationField $connection 'Server'
        if ($controller -isnot [string] -or [string]::IsNullOrWhiteSpace($controller) -or
            $directoryServer -isnot [string] -or $connectionServer -isnot [string] -or
            -not $controller.Equals($directoryServer, [StringComparison]::OrdinalIgnoreCase) -or
            -not $controller.Equals($connectionServer, [StringComparison]::OrdinalIgnoreCase)) {
            return @{ ControllerCorroborated = $false }
        }

        $index = New-ADAnalyzerScopedAccountIndex
        foreach ($user in $users) {
            $identity = Get-ADAnalyzerDirectoryObservationField $user 'ObjectGuid'
            $index.Add($identity, $user)
        }
        return @{
            ControllerCorroborated = $true
            Scope = $scope
            Users = $index.Rows
        }
    }

    hidden [object] FindScopedUser([object]$Object, [hashtable]$Evidence) {
        if ($null -eq $Evidence -or -not $Evidence.ControllerCorroborated) {
            return $null
        }
        $identity = ConvertTo-ADAnalyzerDirectorySubjectGuid (Get-ADAnalyzerDirectoryObservationField $Object 'ObjectGuid')
        $user = $null
        if ($identity -eq [guid]::Empty -or -not $Evidence.Users.TryGetValue($identity, [ref]$user) -or $null -eq $user) {
            return $null
        }

        $dn = Get-ADAnalyzerDirectoryObservationField $Object 'DistinguishedName'
        $userDn = Get-ADAnalyzerDirectoryObservationField $user 'DistinguishedName'
        $kind = Get-ADAnalyzerDirectoryObservationField $user 'ObjectClass'
        if ($kind -is [string] -and $kind -ieq 'User' -and $dn -is [string] -and $userDn -is [string] -and
            $dn.Equals($userDn, [StringComparison]::OrdinalIgnoreCase) -and
            (Test-ADAnalyzerDirectorySubjectInScope $dn $Evidence.Scope)) {
            return $user
        }
        return $null
    }

    hidden [void] EvaluateAccounts([hashtable]$Evaluation) {
        $Data = $Evaluation.Data
        $Profile = $Evaluation.Profile
        $policy = $Evaluation.Policy
        $domain = $Evaluation.Domain
        $domainTarget = $Evaluation.DomainTarget
        $coverage = $Evaluation.Coverage
        $scopedUsers = if ($Data -is [Collections.IDictionary]) {
            ([Collections.IDictionary]$Data).Contains('UsersObservation')
        }
        else {
            $null -ne $Data -and $null -ne $Data.PSObject.Properties['UsersObservation']
        }
        $scopedEvidence = $null
        if ($scopedUsers) {
            $scopedEvidence = $this.GetScopedUserEvidence($Data)
        }
        $controllerUncorroborated = $null -ne $scopedEvidence -and -not $scopedEvidence.ControllerCorroborated

        $allObjects = @(Get-ADAnalyzerDirectoryField $Data 'Objects' @())
        if (-not $allObjects.Count) {
            $allObjects = @(Get-ADAnalyzerDirectoryField $Data 'Users' @()) + @(Get-ADAnalyzerDirectoryField $Data 'Computers' @()) + @(Get-ADAnalyzerDirectoryField $Data 'ServiceAccounts' @())
        }
        $groups = @(Get-ADAnalyzerDirectoryField $Data 'Groups' @())
        $sidLookup = @{}
        $spns = @{}
        $membershipGraph = [ADAnalyzerMembershipGraph]::new($groups)
        foreach ($object in $allObjects + $groups) {
            $sid = ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $object 'SID')
            if ($sid) {
                $sidLookup[$sid] = $object
            }
        }
        foreach ($object in $allObjects) {
            $target = Get-ADAnalyzerDirectoryTarget $object
            $kind = [string](Get-ADAnalyzerDirectoryField $object 'ObjectClass')
            $scopedUser = $scopedUsers -and $kind -eq 'User'
            $scopedControl = $null
            $recordedEnabled = $null
            $classification = [string](Get-ADAnalyzerDirectoryField $object 'AccountType' 'Unknown')
            if ($kind -in @('User', 'ServiceAccount')) {
                $classificationEvidence = Get-ADAnalyzerDirectoryField $object 'AccountClassification'
                $classificationStatus = if (@(Get-ADAnalyzerDirectoryField $classificationEvidence 'InvalidRules' @()).Count) {
                    'Invalid'
                }
                elseif ($classification -eq 'Unknown') {
                    'Unknown'
                }
                else {
                    'Pass'
                }
                $this.Emit($Evaluation, @{
                    RuleId = 'ACCOUNT.CLASSIFICATION'
                    Status = $classificationStatus
                    Severity = 'Information'
                    Category = 'Account'
                    Target = $target
                    Observed = $classification
                    Expected = 'Explicit User or Service classification'
                    Evidence = $classificationEvidence
                    Message = 'No username-based classification is used.'
                    Object = $object
                })
            }
            if ($kind -in @('User', 'Computer')) {
                $inactiveKey = if ($kind -eq 'Computer') {
                    'ComputerInactivityDays'
                }
                else {
                    'UserInactivityDays'
                }
                $inactiveDays = Get-ADAnalyzerDirectoryField $policy $inactiveKey 60
                $last = ConvertTo-ADAnalyzerDirectoryDate (Get-ADAnalyzerDirectoryField $object 'LastLogonDate')
                $created = ConvertTo-ADAnalyzerDirectoryDate (Get-ADAnalyzerDirectoryField $object 'WhenCreated')
                $age = if ($last) {
                    [math]::Floor(([datetime]::UtcNow - $last).TotalDays)
                }
                elseif ($created) {
                    [math]::Floor(([datetime]::UtcNow - $created).TotalDays)
                }
                else {
                    $null
                }
                $enabled = if ($scopedUser) {
                    $recordedEnabled = Get-ADAnalyzerDirectoryObservationField $object 'Enabled'
                    $recordedEnabled
                }
                else {
                    Get-ADAnalyzerDirectoryField $object 'Enabled'
                }
                $status = if ($null -eq $enabled -or $null -eq $age) {
                    'Unknown'
                }
                elseif (-not $enabled) {
                    'NotApplicable'
                }
                elseif ($age -ge $inactiveDays) {
                    'Fail'
                }
                else {
                    'Pass'
                }
                $rule = if ($kind -eq 'Computer') {
                    'COMPUTER.INACTIVE'
                }
                else {
                    'ACCOUNT.INACTIVE'
                }
                $this.Emit($Evaluation, @{
                    RuleId = $rule
                    Status = $status
                    Severity = 'Medium'
                    Category = 'Account'
                    Target = $target
                    Observed = $age
                    Expected = $inactiveDays
                    Evidence = @{
                                LastLogonDate = $last
                                WhenCreated = $created
                                Signal = 'Replicated LastLogonDate, or creation age when no logon is recorded'
                                Approximate = $true
                            }
                    Message = 'Inactivity is a signal, not authorization to disable this object.'
                    Object = $object
                    Applicability = 'Applicable'
                })
            }
            if ($kind -eq 'User') {
                $passwordDate = ConvertTo-ADAnalyzerDirectoryDate (Get-ADAnalyzerDirectoryField $object 'PasswordLastSet')
                $maxAge = if ($classification -eq 'User') {
                    Get-ADAnalyzerDirectoryField $policy 'UserPasswordAgeDays'
                }
                elseif ($classification -eq 'Service') {
                    Get-ADAnalyzerDirectoryField $policy 'ServicePasswordAgeDays'
                }
                else {
                    $null
                }
                $passwordAge = if ($passwordDate) {
                    [math]::Floor(([datetime]::UtcNow - $passwordDate).TotalDays)
                }
                else {
                    $null
                }
                $status = if ($null -eq $maxAge -or $classification -eq 'Unknown' -or $null -eq $passwordAge) {
                    'Unknown'
                }
                elseif ($maxAge -eq 0) {
                    'NotConfigured'
                }
                elseif ($passwordAge -gt $maxAge) {
                    'Fail'
                }
                else {
                    'Pass'
                }
                $this.Emit($Evaluation, @{
                    RuleId = 'ACCOUNT.PASSWORD_AGE'
                    Status = $status
                    Severity = 'Medium'
                    Category = 'Account'
                    Target = $target
                    Observed = $passwordAge
                    Expected = $maxAge
                    Evidence = @{
                                AccountType = $classification
                                PasswordStrengthEvaluated = $false
                            }
                    Message = 'Account age policy is profile-controlled and is not a password-strength test.'
                    Object = $object
                    Applicability = 'Configured'
                })
                $never = Get-ADAnalyzerDirectoryObservationField $object 'PasswordNeverExpires'
                $allowed = Get-ADAnalyzerDirectoryField $policy 'AllowPasswordNeverExpires'
                $expirationMessage = 'Exceptions and account purpose require explicit profile decisions.'
                $disabled = $false
                if ($scopedUser) {
                    if ($controllerUncorroborated) {
                        $expirationMessage = 'The Users query did not corroborate the selected directory controller. Recheck the account using a confirmed controller.'
                    }
                    $observation = @{
                        Value = Get-ADAnalyzerDirectoryObservationField $object 'UserAccountControl'
                        Enabled = $recordedEnabled
                        ExpirationFlag = $never
                    }
                    $scopedControl = Get-ADAnalyzerAccountControlObservation @observation
                    $user = $this.FindScopedUser($object, $scopedEvidence)
                    $subjectControl = $null
                    if ($null -ne $user) {
                        $subjectControl = $scopedControl
                        if (-not [object]::ReferenceEquals($user, $object)) {
                            $observed = @{
                                Value = Get-ADAnalyzerDirectoryObservationField $user 'UserAccountControl'
                                Enabled = Get-ADAnalyzerDirectoryObservationField $user 'Enabled'
                                ExpirationFlag = Get-ADAnalyzerDirectoryObservationField $user 'PasswordNeverExpires'
                            }
                            $subjectControl = Get-ADAnalyzerAccountControlObservation @observed
                        }
                    }
                    $never = $null
                    if ($null -ne $subjectControl -and $subjectControl.Consistent) {
                        $never = $subjectControl.PasswordNeverExpires
                        $disabled = -not $subjectControl.Enabled
                    }
                }
                $status = if ($disabled) {
                    'NotApplicable'
                }
                elseif ($never -isnot [bool] -or $null -eq $allowed) {
                    'Unknown'
                }
                elseif ($never -and -not $allowed) {
                    'Fail'
                }
                else {
                    'Pass'
                }
                $this.Emit($Evaluation, @{
                    RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
                    Status = $status
                    Severity = 'Medium'
                    Category = 'Account'
                    Target = $target
                    Observed = $never
                    Expected = $allowed
                    Evidence = @()
                    Message = $expirationMessage
                    Object = $object
                    Applicability = 'Configured'
                })
            }
            $uac = if ($scopedUser) {
                if ($null -ne $scopedControl) {
                    $scopedControl.Flags
                }
            }
            else {
                Get-ADAnalyzerDirectoryField $object 'UserAccountControl'
            }
            $unconstrained = Get-ADAnalyzerDirectoryField $object 'TrustedForDelegation'
            if (-not $scopedUser -and $null -ne $uac) {
                # The native cast accepts hex but can also round or invent a zero bitfield.
                if ($uac -is [bool] -or ($uac -is [string] -and [string]::IsNullOrWhiteSpace($uac))) {
                    $uac = $null
                }
                elseif ($uac -is [string] -or $uac -is [double] -or $uac -is [single] -or $uac -is [decimal]) {
                    $bits = [long]$uac
                    $observedBits = $uac
                    if ($uac -is [string]) {
                        $observedBits = $uac -as [decimal]
                        if ($observedBits -eq 0) {
                            $observedBits = $uac -as [double]
                        }
                    }
                    if ($null -ne $observedBits -and $observedBits -ne $bits) {
                        $uac = $null
                    }
                }
            }
            if ($null -ne $uac) {
                $unconstrained = ([long]$uac -band 524288) -ne 0
            }
            $protocol = if ($null -ne $uac) {
                ([long]$uac -band 16777216) -ne 0
            }
            else {
                $null
            }
            $targets = @(Get-ADAnalyzerDirectoryField $object 'AllowedToDelegateTo' @())
            $approved = @(@(Get-ADAnalyzerDirectoryField $Profile 'ApprovedDelegationTargets' @()) + @(Get-ADAnalyzerDirectoryField $policy 'ApprovedDelegationTargets' @()) | Select-Object `
                    -Unique)
            $unapproved = @($targets | Where-Object { $_ -notin $approved })
            $rbcd = @(Get-ADAnalyzerDirectoryField $object 'ResourceBasedDelegation' @() | Where-Object { $_.AccessControlType -eq 'Allow' })
            $unapprovedRbcd = @($rbcd | Where-Object { $_.IdentitySid -notin $approved })
            $delegationStatus = if ($unconstrained -or $protocol -or $unapproved.Count -or $unapprovedRbcd.Count) {
                'Fail'
            }
            elseif ($null -eq $unconstrained -and $null -eq $protocol) {
                'Unknown'
            }
            elseif (
                (Get-ADAnalyzerDirectoryField $object 'DelegationSchemaStatus') -ne 'Collected' -or
                $null -eq $unconstrained -or
                $null -eq $protocol
            ) {
                'Unknown'
            }
            else {
                'Pass'
            }
            $this.Emit($Evaluation, @{
                RuleId = 'DELEGATION.EXPOSURE'
                Status = $delegationStatus
                Severity = 'High'
                Category = 'Delegation'
                Target = $target
                Observed = @{
                        Unconstrained = $unconstrained
                        ProtocolTransition = $protocol
                        ConstrainedTargets = $targets
                        ResourceBasedPrincipals = $rbcd
                    }
                Expected = $approved
                Evidence = @{
                        EffectiveAccessCalculated = $false
                    }
                Message = 'Review delegation configuration; ACEs do not constitute a complete effective-access calculation.'
                Object = $object
                Applicability = 'Configured'
            })
            if ($null -ne $uac) {
                foreach ($flag in @(@{
                            Rule = 'ACCOUNT.PASSWORD_NOT_REQUIRED'
                            Mask = 32
                        }, @{
                            Rule = 'KERBEROS.PREAUTH_NOT_REQUIRED'
                            Mask = 4194304
                        }, @{
                            Rule = 'KERBEROS.DES_ONLY'
                            Mask = 2097152
                        }, @{
                            Rule = 'ACCOUNT.REVERSIBLE_ENCRYPTION'
                            Mask = 128
                        })) {
                    $set = ([long]$uac -band $flag.Mask) -ne 0
                    $allowed = $flag.Rule -eq 'ACCOUNT.REVERSIBLE_ENCRYPTION' -and
                    (Get-ADAnalyzerDirectoryField $policy 'AllowReversibleEncryption' $false)
                    $this.Emit($Evaluation, @{
                        RuleId = $flag.Rule
                        Status = $(if ($set -and -not $allowed) {
                                            'Fail'
                                        }
                                        else {
                                            'Pass'
                                        })
                        Severity = 'High'
                        Category = 'Account'
                        Target = $target
                        Observed = $set
                        Expected = $allowed
                        Evidence = @{
                                        UserAccountControl = $uac
                                    }
                        Message = 'Configured account-control flag.'
                        Object = $object
                        Applicability = 'Configured'
                    })
                }
            }
            $enc = Get-ADAnalyzerDirectoryField $object 'SupportedEncryptionTypes'
            $encStatus = if ($null -eq $enc -or [long]$enc -eq 0) {
                'Unknown'
            }
            elseif (([long]$enc -band 24) -eq 0) {
                'Fail'
            }
            else {
                'Pass'
            }
            $this.Emit($Evaluation, @{
                RuleId = 'KERBEROS.ENCRYPTION_METADATA'
                Status = $encStatus
                Severity = 'Medium'
                Category = 'Kerberos'
                Target = $target
                Observed = $enc
                Expected = 'AES flags in explicit supported-encryption metadata'
                Evidence = @{
                        PasswordStrengthEvaluated = $false
                    }
                Message = 'Missing or zero metadata can inherit domain behavior and does not prove weak keys.'
                Object = $object
                Applicability = 'Configured'
            })
            foreach ($spn in @(Get-ADAnalyzerDirectoryField $object 'ServicePrincipalNames' @())) {
                if (-not $spn) {
                    continue
                }
                $key = ([string]$spn).ToLowerInvariant()
                if (-not $spns.ContainsKey($key)) {
                    $spns[$key] = [System.Collections.Generic.List[object]]::new()
                }
                $spns[$key].Add($object)
            }
            $history = @(Get-ADAnalyzerDirectoryField $object 'SIDHistory' @())
            if ($history.Count) {
                $privileged = @(Get-ADAnalyzerDirectoryField $domain 'PrivilegedSids' @())
                $knownPrivileged = [System.Collections.Generic.List[string]]::new()
                $unresolved = [System.Collections.Generic.List[string]]::new()
                foreach ($sid in $history) {
                    if ($sid -in $privileged) {
                        $knownPrivileged.Add([string]$sid)
                    }
                    elseif ($sidLookup.ContainsKey([string]$sid)) {
                        $historical = $sidLookup[[string]$sid]
                        $membership = $membershipGraph.Resolve($historical, $domain.SID, $privileged)
                        if ($membership.IsPrivileged -or (Get-ADAnalyzerDirectoryField $historical 'Privileged' $false)) {
                            $knownPrivileged.Add([string]$sid)
                        }
                        elseif ($membership.ResolutionStatus -ne 'Complete') {
                            $unresolved.Add([string]$sid)
                        }
                    }
                    else {
                        $unresolved.Add([string]$sid)
                    }
                }
                $status = if ($knownPrivileged.Count) {
                    'Fail'
                }
                elseif ($unresolved.Count) {
                    'Unknown'
                }
                else {
                    'Pass'
                }
                $this.Emit($Evaluation, @{
                    RuleId = 'SIDHISTORY.PRIVILEGED'
                    Status = $status
                    Severity = 'High'
                    Category = 'Identity'
                    Target = $target
                    Observed = $history
                    Expected = 'No privileged historical SIDs'
                    Evidence = @{
                                Privileged = $knownPrivileged.ToArray()
                                Unresolved = $unresolved.ToArray()
                            }
                    Message = 'Unresolved historical SIDs are not declared invalid.'
                    Object = $object
                    Applicability = 'Configured'
                })
            }
            if ($kind -eq 'Computer') {
                $schema = @(Get-ADAnalyzerDirectoryField $domain 'FeatureSchema' @())
                $lapsKnown = 'msLAPS-PasswordExpirationTime' -in $schema -or 'ms-Mcs-AdmPwdExpirationTime' -in $schema
                $expiry = Get-ADAnalyzerDirectoryField $object 'LapsExpiration'
                if ($null -eq $expiry) {
                    $expiry = Get-ADAnalyzerDirectoryField $object 'LegacyLapsExpiration'
                }
                $require = Get-ADAnalyzerDirectoryField $policy 'RequireLaps'
                $status = if ($null -eq $require) {
                    'NotConfigured'
                }
                elseif (-not $require -or (Get-ADAnalyzerDirectoryField $object 'IsDomainController' $false)) {
                    'NotApplicable'
                }
                elseif (-not $lapsKnown -or $null -eq $expiry) {
                    'Unknown'
                }
                elseif ([datetime]$expiry -lt [datetime]::UtcNow) {
                    'Fail'
                }
                else {
                    'Pass'
                }
                $this.Emit($Evaluation, @{
                    RuleId = 'LAPS.ROTATION_METADATA'
                    Status = $status
                    Severity = 'Medium'
                    Category = 'LAPS'
                    Target = $target
                    Observed = $expiry
                    Expected = 'Present, unexpired LAPS rotation metadata'
                    Evidence = @{
                                SecretValuesRead = $false
                                SchemaAvailable = $lapsKnown
                                DomainControllerRequiresSeparateDsrmAssessment = $object.IsDomainController
                            }
                    Message = 'Metadata is not proof of effective retrieval permissions or successful rotation.'
                    Object = $object
                    Applicability = 'Configured'
                })
                $osResult = $this.EvaluateOperatingSystem(
                    $object,
                    @(Get-ADAnalyzerDirectoryField $policy 'SupportedOperatingSystems' @())
                )
                $this.Emit($Evaluation, @{
                    RuleId = 'COMPUTER.OS_POLICY'
                    Status = $osResult.Status
                    Severity = 'Medium'
                    Category = 'Host'
                    Target = $target
                    Observed = $osResult.Observed
                    Expected = $osResult.Expected
                    Evidence = $osResult.Evidence
                    Message = 'Support requires explicit version/build/lifecycle metadata and ESU evidence when required.'
                    Object = $object
                    Applicability = 'Configured'
                })
            }
            if ($classification -eq 'Service') {
                $required = Get-ADAnalyzerDirectoryField $policy 'RequireGmsaForServiceAccounts' $false
                $managed = $object.DirectoryObjectClass -in @('msDS-GroupManagedServiceAccount', 'msDS-ManagedServiceAccount')
                $this.Emit($Evaluation, @{
                    RuleId = 'SERVICE_ACCOUNT.MANAGED_IDENTITY'
                    Status = $(if (-not $required) {
                                    'NotApplicable'
                                }
                                elseif ($managed) {
                                    'Pass'
                                }
                                else {
                                    'Fail'
                                })
                    Severity = 'Medium'
                    Category = 'ServiceAccount'
                    Target = $target
                    Observed = $object.DirectoryObjectClass
                    Expected = 'Managed service account when required by profile'
                    Evidence = @{
                                RetrievalPrincipals = Get-ADAnalyzerDirectoryField $object 'PrincipalsAllowedToRetrieveManagedPassword'
                                IntervalDays = Get-ADAnalyzerDirectoryField $object 'ManagedPasswordIntervalInDays'
                                SecretValuesRead = $false
                            }
                    Message = 'Managed-account configuration metadata; managed password values are never read.'
                    Object = $object
                    Applicability = 'Configured'
                })
                if ($managed) {
                    $principals = @(Get-ADAnalyzerDirectoryField $object 'PrincipalsAllowedToRetrieveManagedPassword' @() | ForEach-Object { ConvertTo-ADAnalyzerSid (Get-ADAnalyzerDirectoryField $_ 'SID' $_) })
                    $approvedReaders = @(Get-ADAnalyzerDirectoryField $policy 'ApprovedGmsaReaderSids' @())
                    $unresolvedReaders = @($principals | Where-Object { $_ -notmatch '^S-\d-' })
                    $readerStatus = if (-not $approvedReaders.Count) {
                        'NotConfigured'
                    }
                    elseif (-not $principals.Count -or $unresolvedReaders.Count) {
                        'Unknown'
                    }
                    elseif (@($principals | Where-Object { $_ -notin $approvedReaders }).Count) {
                        'Fail'
                    }
                    else {
                        'Pass'
                    }
                    $this.Emit($Evaluation, @{
                        RuleId = 'GMSA.RETRIEVAL_PRINCIPALS'
                        Status = $readerStatus
                        Severity = 'High'
                        Category = 'ServiceAccount'
                        Target = $target
                        Observed = $principals
                        Expected = $approvedReaders
                        Evidence = @{
                                        Unresolved = $unresolvedReaders
                                        EffectiveAccessCalculated = $false
                                        SecretValuesRead = $false
                                    }
                        Message = 'Configured retrieval-principal metadata; nested tokens and deny precedence are not an effective-access calculation.'
                        Object = $object
                        Applicability = 'Configured'
                    })
                }
            }
        }
        foreach ($key in ([Collections.IDictionary].GetProperty('Keys')).GetValue($spns, $null)) {
            $owners = @($spns[$key] | ForEach-Object { Get-ADAnalyzerDirectoryTarget $_ } | Select-Object -Unique)
            if ($owners.Count -gt 1) {
                $this.Emit($Evaluation, @{
                    RuleId = 'SPN.DUPLICATE'
                    Status = 'Fail'
                    Severity = 'High'
                    Category = 'Kerberos'
                    Target = $key
                    Observed = $owners
                    Expected = 'One owner per SPN in the collected scope'
                    Evidence = @{
                                Scope = $Data.Server
                            }
                    Message = 'Duplicate SPN owners require review, without inferring password strength.'
                    Object = $null
                    Applicability = 'Configured'
                })
            }
        }
    }

    hidden [void] EvaluateTrustsAndAcl([hashtable]$Evaluation) {
        $Data = $Evaluation.Data
        $Profile = $Evaluation.Profile
        $policy = $Evaluation.Policy
        $domain = $Evaluation.Domain
        $domainTarget = $Evaluation.DomainTarget
        $coverage = $Evaluation.Coverage

        foreach ($trust in @(Get-ADAnalyzerDirectoryField $Data 'Trusts' @())) {
            $intraForest = Get-ADAnalyzerDirectoryObservationField $trust 'IntraForest'
            $forestTrust = Get-ADAnalyzerDirectoryObservationField $trust 'ForestTransitive'
            $filtering = $null
            if ($forestTrust -is [bool]) {
                $flagName = if ($forestTrust) {
                    'SIDFilteringForestAware'
                }
                else {
                    'SIDFilteringQuarantined'
                }
                $filtering = Get-ADAnalyzerDirectoryObservationField $trust $flagName
            }

            $status = if ($intraForest -is [bool] -and $intraForest) {
                'NotApplicable'
            }
            elseif ($intraForest -isnot [bool] -or $forestTrust -isnot [bool] -or $filtering -isnot [bool]) {
                'Unknown'
            }
            elseif ($filtering) {
                'Pass'
            }
            else {
                'Fail'
            }
            $this.Emit($Evaluation, @{
                RuleId = 'TRUST.SID_FILTERING'
                Status = $status
                Severity = 'High'
                Category = 'Trust'
                Target = ([string](Get-ADAnalyzerDirectoryField $trust 'Target' (Get-ADAnalyzerDirectoryField $trust 'Name')))
                Observed = $filtering
                Expected = $true
                Evidence = @{
                        IntraForest = $intraForest
                        Direction = Get-ADAnalyzerDirectoryField $trust 'Direction'
                        Type = Get-ADAnalyzerDirectoryField $trust 'TrustType'
                        SelectiveAuthentication = Get-ADAnalyzerDirectoryField $trust 'SelectiveAuthentication'
                        TGTDelegation = Get-ADAnalyzerDirectoryField $trust 'TGTDelegation'
                    }
                Message = 'Boundary SID filtering is not applied to normal intra-forest parent/child trusts.'
                Object = $null
                Applicability = 'Configured'
            })
        }
        $acl = Get-ADAnalyzerDirectoryField $Data 'Acl'
        $approvedReplication = @(@(Get-ADAnalyzerDirectoryField $Profile 'ApprovedReplicationSids' @()) + @(Get-ADAnalyzerDirectoryField $policy 'ApprovedReplicationSids' @()) | Select-Object `
                -Unique)
        if ($domain.SID) {
            $approvedReplication += ($domain.SID + '-516')
        }
        $approvedReplication += 'S-1-5-9'
        if (Get-ADAnalyzerDirectoryField $policy 'IncludeAdministrativeReplicationRoles' $true) {
            $approvedReplication += @('S-1-5-18', 'S-1-5-32-544')
            if ($domain.SID) {
                $approvedReplication += ($domain.SID + '-512')
            }
            if ($domain.RootDomainSID) {
                $approvedReplication += ($domain.RootDomainSID + '-519')
            }
        }
        $replication = @{}
        $seenAces = @{}
        foreach ($ace in @(Get-ADAnalyzerDirectoryField $acl 'Entries' @())) {
            if ($ace.AccessControlType -ne 'Allow' -or -not $ace.IdentitySid) {
                continue
            }
            $aceKey = (@($ace.Target,
                    $ace.IdentitySid,
                    $ace.ObjectType,
                    $ace.Rights,
                    $ace.InheritedObjectType,
                    [string]$ace.IsInherited,
                    [string]$ace.PropagationFlags,
                    [string]$ace.InheritanceType) -join '|')
            if ($seenAces.ContainsKey($aceKey)) {
                continue
            }
            $seenAces[$aceKey] = $true
            if ($ace.TargetType -eq 'DomainRoot' -and [string]$ace.PropagationFlags -notmatch 'InheritOnly') {
                if (-not $replication.ContainsKey($ace.IdentitySid)) {
                    $replication[$ace.IdentitySid] = @{
                        Changes = $false
                        All = $false
                        Evidence = [System.Collections.Generic.List[object]]::new()
                    }
                }
                $grant = $replication[$ace.IdentitySid]
                $allRights = $ace.Rights -match 'GenericAll' -or
                ($ace.Rights -match 'ExtendedRight' -and
                (!$ace.ObjectType -or
                $ace.ObjectType -eq ([guid]::Empty).ToString()))
                if ($allRights -or ($ace.Rights -match 'ExtendedRight' -and $ace.ObjectType -eq '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2')) {
                    $grant.Changes = $true
                }
                if ($allRights -or ($ace.Rights -match 'ExtendedRight' -and $ace.ObjectType -eq '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2')) {
                    $grant.All = $true
                }
                $grant.Evidence.Add($ace)
            }
            if ($ace.Rights -match 'GenericAll|WriteDacl|WriteOwner' -and $ace.IdentitySid -notin @($domain.PrivilegedSids)) {
                $this.Emit($Evaluation, @{
                    RuleId = 'ACL.DELEGATED_CONTROL'
                    Status = 'Fail'
                    Severity = 'High'
                    Category = 'ACL'
                    Target = $aceKey
                    Observed = $ace
                    Expected = @{
                                ApprovedPrivilegedSids = $domain.PrivilegedSids
                            }
                    Evidence = @{
                                EffectiveAccessCalculated = $false
                            }
                    Message = 'Potential broad delegated control; ACE order, deny rules and token semantics still require review.'
                    Object = $null
                    Applicability = 'Configured'
                })
            }
            if ($ace.ObjectTypeName -in @('msLAPS-Password',
                    'msLAPS-EncryptedPassword',
                    'msLAPS-EncryptedPasswordHistory',
                    'msLAPS-EncryptedDSRMPassword',
                    'ms-Mcs-AdmPwd') -and
                $ace.Rights -match 'ReadProperty|ExtendedRight|GenericRead|GenericAll') {
                $approvedReaders = @(Get-ADAnalyzerDirectoryField $policy 'ApprovedLapsReaderSids' @())
                $readerStatus = if (-not $approvedReaders.Count) {
                    'NotConfigured'
                }
                elseif ($ace.IdentitySid -in $approvedReaders) {
                    'Pass'
                }
                else {
                    'Fail'
                }
                $this.Emit($Evaluation, @{
                    RuleId = 'LAPS.ATTRIBUTE_READ_ACL'
                    Status = $readerStatus
                    Severity = 'High'
                    Category = 'ACL'
                    Target = $aceKey
                    Observed = $ace
                    Expected = $approvedReaders
                    Evidence = @{
                                EffectiveAccessCalculated = $false
                                ConfidentialAttributeAccessCalculated = $false
                                DecryptionPermissionsCalculated = $false
                            }
                    Message = 'An allow ACE references LAPS data; this does not establish plaintext retrieval or effective access.'
                    Object = $null
                    Applicability = 'Configured'
                })
            }
        }
        foreach ($sid in ([Collections.IDictionary].GetProperty('Keys')).GetValue($replication, $null)) {
            $grant = $replication[$sid]
            if ($grant.Changes -and $grant.All) {
                $this.Emit($Evaluation, @{
                    RuleId = 'ACL.REPLICATION_RIGHTS'
                    Status = $(if ($sid -in $approvedReplication) {
                                    'Pass'
                                }
                                else {
                                    'Fail'
                                })
                    Severity = 'Critical'
                    Category = 'ACL'
                    Target = ($domainTarget + '|SID=' + $sid)
                    Observed = $sid
                    Expected = $approvedReplication
                    Evidence = @{
                                Aces = $grant.Evidence.ToArray()
                                EffectiveAccessCalculated = $false
                            }
                    Message = 'Direct allow ACEs expose replication capabilities; this is not complete effective access.'
                    Object = $null
                    Applicability = 'Configured'
                })
            }
        }
    }

    hidden [void] EvaluatePasswordPolicies([hashtable]$Evaluation) {
        $Data = $Evaluation.Data
        $Profile = $Evaluation.Profile
        $policy = $Evaluation.Policy
        $domain = $Evaluation.Domain
        $domainTarget = $Evaluation.DomainTarget
        $coverage = $Evaluation.Coverage

        $effective = Get-ADAnalyzerDirectoryField (Get-ADAnalyzerDirectoryField $Data 'PasswordPolicies') 'Resultant' @()
        foreach ($entry in @($effective)) {
            $password = $entry.Policy
            foreach ($spec in @(
                    @{
                        Rule = 'PASSWORD.MIN_LENGTH'
                        Field = 'MinPasswordLength'
                        Profile = 'MinimumPasswordLength'
                        Mode = 'Minimum'
                    },
                    @{
                        Rule = 'PASSWORD.LOCKOUT_THRESHOLD'
                        Field = 'LockoutThreshold'
                        Profile = 'LockoutThreshold'
                        Mode = 'MaximumNonzero'
                    },
                    @{
                        Rule = 'PASSWORD.HISTORY'
                        Field = 'PasswordHistoryCount'
                        Profile = 'PasswordHistorySize'
                        Mode = 'Minimum'
                    },
                    @{
                        Rule = 'PASSWORD.COMPLEXITY'
                        Field = 'ComplexityEnabled'
                        Profile = 'PasswordComplexity'
                        Mode = 'Equal'
                    },
                    @{
                        Rule = 'PASSWORD.REVERSIBLE_ENCRYPTION'
                        Field = 'ReversibleEncryptionEnabled'
                        Profile = 'AllowReversibleEncryption'
                        Mode = 'Allow'
                    }
                )) {
                $expected = Get-ADAnalyzerDirectoryField $policy $spec.Profile
                $actual = Get-ADAnalyzerDirectoryField $password $spec.Field
                $status = if ($null -eq $expected -or ($spec.Mode -eq 'MaximumNonzero' -and $expected -eq 0)) {
                    'NotConfigured'
                }
                elseif ($entry.Status -ne 'Collected' -or $null -eq $actual) {
                    'Unknown'
                }
                elseif ($spec.Mode -eq 'Minimum' -and $actual -lt $expected) {
                    'Fail'
                }
                elseif ($spec.Mode -eq 'MaximumNonzero' -and ($actual -eq 0 -or $actual -gt $expected)) {
                    'Fail'
                }
                elseif ($spec.Mode -eq 'Equal' -and $actual -ne $expected) {
                    'Fail'
                }
                elseif ($spec.Mode -eq 'Allow' -and $actual -and -not $expected) {
                    'Fail'
                }
                else {
                    'Pass'
                }
                $this.Emit($Evaluation, @{
                    RuleId = $spec.Rule
                    Status = $status
                    Severity = 'Medium'
                    Category = 'PasswordPolicy'
                    Target = $entry.Target
                    Observed = $actual
                    Expected = $expected
                    Evidence = @{
                                PolicySource = $entry.Source
                                PolicyDN = Get-ADAnalyzerDirectoryField $password 'DistinguishedName'
                            }
                    Message = 'Effective/default policy metadata; actual password content is not inspected.'
                    Object = $null
                    Applicability = 'Applicable'
                })
            }
            foreach ($spec in @(
                    @{
                        Rule = 'PASSWORD.LOCKOUT_DURATION'
                        Field = 'LockoutDuration'
                        Profile = 'LockoutDurationMinutes'
                        Unit = 'Minutes'
                        Zero = 'Unlimited'
                    },
                    @{
                        Rule = 'PASSWORD.LOCKOUT_RESET'
                        Field = 'LockoutObservationWindow'
                        Profile = 'ResetLockoutMinutes'
                        Unit = 'Minutes'
                        Zero = 'Normal'
                    },
                    @{
                        Rule = 'PASSWORD.MIN_AGE'
                        Field = 'MinPasswordAge'
                        Profile = 'MinimumPasswordAgeDays'
                        Unit = 'Days'
                        Zero = 'Normal'
                    },
                    @{
                        Rule = 'PASSWORD.MAX_AGE'
                        Field = 'MaxPasswordAge'
                        Profile = 'MaximumPasswordAgeDays'
                        Unit = 'Days'
                        Zero = 'Never'
                    }
                )) {
                $expected = Get-ADAnalyzerDirectoryField $policy $spec.Profile
                $raw = Get-ADAnalyzerDirectoryField $password $spec.Field
                $actual = $null
                if ($null -ne $raw) {
                    try {
                        $span = [timespan]$raw
                        $actual = if ($spec.Unit -eq 'Days') {
                            $span.TotalDays
                        }
                        else {
                            $span.TotalMinutes
                        }
                    }
                    catch {
                    }
                }
                $allowNever = Get-ADAnalyzerDirectoryField $policy 'AllowPasswordNeverExpires' $false
                $status = if ($null -eq $expected) {
                    'NotConfigured'
                }
                elseif ($entry.Status -ne 'Collected' -or $null -eq $actual) {
                    'Unknown'
                }
                elseif ($spec.Zero -eq 'Unlimited' -and $actual -eq 0) {
                    'Pass'
                }
                elseif ($spec.Zero -eq 'Never' -and $actual -eq 0 -and $allowNever) {
                    'Pass'
                }
                elseif ($spec.Zero -eq 'Never' -and $expected -eq 0) {
                    'NotConfigured'
                }
                elseif ($spec.Zero -eq 'Never' -and ($actual -eq 0 -or $actual -gt $expected)) {
                    'Fail'
                }
                elseif ($spec.Zero -ne 'Never' -and $actual -lt $expected) {
                    'Fail'
                }
                else {
                    'Pass'
                }
                $this.Emit($Evaluation, @{
                    RuleId = $spec.Rule
                    Status = $status
                    Severity = 'Medium'
                    Category = 'PasswordPolicy'
                    Target = $entry.Target
                    Observed = $actual
                    Expected = $expected
                    Evidence = @{
                                PolicySource = $entry.Source
                                ZeroSemantics = $spec.Zero
                                AllowPasswordNeverExpires = $allowNever
                            }
                    Message = 'Durations use explicit zero-value semantics.'
                    Object = $null
                    Applicability = 'Applicable'
                })
            }
        }
    }

    hidden [void] EvaluateHostEvidence([hashtable]$Evaluation) {
        $Data = $Evaluation.Data
        $Profile = $Evaluation.Profile
        $policy = $Evaluation.Policy
        $domain = $Evaluation.Domain
        $domainTarget = $Evaluation.DomainTarget
        $coverage = $Evaluation.Coverage

        foreach ($hostRecord in @(Get-ADAnalyzerDirectoryField $Data 'Hosts' @())) {
            $this.Emit($Evaluation, @{
                RuleId = 'HOST.OBSERVATIONS'
                Status = 'Unknown'
                Severity = 'Information'
                Category = 'Host'
                Target = $hostRecord.ComputerName
                Observed = $hostRecord
                Expected = 'Explicit host baseline and effective-state validation'
                Evidence = @{
                        ObservedOnly = $true
                    }
                Message = 'CIM and registry observations are not implied effective compliance.'
                Object = $null
                Applicability = 'Unknown'
            })
        }
    }
}
