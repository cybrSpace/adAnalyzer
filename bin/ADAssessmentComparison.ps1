class ADAnalyzerAssessmentComparer {
    ADAnalyzerAssessmentComparer() {
    }

    [object] Compare([object]$Reference, [object]$Difference) {
        $ErrorActionPreference = 'Stop'
        $reader = [ADAnalyzerOperationDocumentReader]::new()
        $before = $reader.Read($Reference)
        $after = $reader.Read($Difference)

        $oldTarget = [string](Get-ADAnalyzerOperationValue $before @('Target'))
        $newTarget = [string](Get-ADAnalyzerOperationValue $after @('Target'))
        if (-not $this.TargetsMatch($oldTarget, $newTarget)) {
            throw 'Cannot compare different directory targets as configuration drift'
        }

        $oldScope = [string](Get-ADAnalyzerOperationValue (Get-ADAnalyzerOperationValue $before @('Context')) @('SearchBase'))
        $newScope = [string](Get-ADAnalyzerOperationValue (Get-ADAnalyzerOperationValue $after @('Context')) @('SearchBase'))
        if (-not $this.SearchBasesMatch($oldScope, $newScope)) {
            throw 'Cannot compare different search-base scopes as configuration drift'
        }
        $projector = [ADAnalyzerEvidenceProjector]::new()
        $referenceSid = $this.GetRecordedDomainSid($before, $projector)
        $differenceSid = $this.GetRecordedDomainSid($after, $projector)
        if (-not $this.DirectoryDomainSidsMatch($referenceSid, $differenceSid)) {
            throw 'Cannot compare different recorded directory domain SIDs as configuration drift'
        }

        $oldMap = $this.IndexSnapshot($before, $projector)
        $newMap = $this.IndexSnapshot($after, $projector)
        $directoryEvidence = @{
            Reference = $before
            Difference = $after
            ReferenceDomainSid = $referenceSid
            DifferenceDomainSid = $differenceSid
        }
        $changes = @(
            foreach ($key in $this.GetComparisonKeys($oldMap, $newMap)) {
                $hasOld = $oldMap.ContainsKey($key)
                $hasNew = $newMap.ContainsKey($key)
                $old = @(
                    if ($hasOld) {
                        $oldMap[$key]
                    }
                )
                $new = @(
                    if ($hasNew) {
                        $newMap[$key]
                    }
                )
                $observation = $this.ClassifyPresence($hasOld, $hasNew)
                if ($observation.CompareContents) {
                    $oldComparable = $this.GetComparableChecks($key, $old, $projector)
                    $newComparable = $this.GetComparableChecks($key, $new, $projector)
                    $oldJson = ConvertTo-Json -InputObject ($this.NormalizeValue($oldComparable, '')) -Depth 100 -Compress
                    $newJson = ConvertTo-Json -InputObject ($this.NormalizeValue($newComparable, '')) -Depth 100 -Compress
                    $observation.Change = $this.ClassifyMatchedChecks($old, $new, ($oldJson -cne $newJson))
                    $this.QualifyPasswordExpirationTransition($key, $old, $new, $observation, $projector)
                    $this.QualifyDirectoryPasswordExpirationResolution(
                        $key, $old, $new, $observation, $directoryEvidence, $projector
                    )
                    $this.QualifyProjectedPolicyTransition(
                        $key, $old, $new, $observation, $oldMap, $newMap, $projector
                    )
                }

                $sample = $this.SelectSample($old, $new)
                $target = Get-ADAnalyzerOperationValue $sample ($this.TargetNames())
                $this.BuildChange($key, $target, $old, $new, $observation)
            }
        )

        $referenceRunId = Get-ADAnalyzerOperationValue $before @('RunId')
        $differenceRunId = Get-ADAnalyzerOperationValue $after @('RunId')
        $referenceRunId = $projector.ProjectIdentityMetadata($referenceRunId)
        $differenceRunId = $projector.ProjectIdentityMetadata($differenceRunId)
        $timestamp = $this.CreateTimestamp()
        return $this.BuildResult($referenceRunId, $differenceRunId, $timestamp, $changes, $this.CountChanges($changes))
    }

    hidden [hashtable] IndexSnapshot([object]$Snapshot, [ADAnalyzerEvidenceProjector]$Projector) {
        $map = $this.NewComparisonIndex()
        $rows = @(Get-ADAnalyzerOperationValue $Snapshot ($this.CheckNames()) @())
        foreach ($row in $rows) {
            if ($null -eq $row) {
                continue
            }

            $rule = [string](Get-ADAnalyzerOperationValue $row @('RuleId'))
            if (-not $rule) {
                $legacy = [string](Get-ADAnalyzerOperationValue $row @('Finding'))
                $rule = $this.TranslateLegacyRule($legacy)
                if (-not $rule) {
                    throw 'A snapshot finding is missing RuleId'
                }
            }

            $target = [string](Get-ADAnalyzerOperationValue $row ($this.TargetNames()))
            if (-not $target) {
                throw 'A snapshot finding is missing its stable target'
            }
            if ($this.UsesNamedHostIdentity($rule)) {
                $evidence = Get-ADAnalyzerOperationValue $row @('Evidence')
                $profileRuleId = Get-ADAnalyzerOperationValue $evidence @('ProfileRuleId')
                if ($null -ne $profileRuleId) {
                    $parts = @()
                    if ($this.RequiresRegistryIdentity($rule)) {
                        $path = Get-ADAnalyzerOperationValue $evidence @('RegistryPath')
                        $valueName = Get-ADAnalyzerOperationValue $evidence @('ValueName')
                        if (-not $this.HasLiteralRegistryIdentity($path, $valueName)) {
                            throw 'A named host registry snapshot is missing its literal path/value identity'
                        }
                        $parts = @($path, $valueName)
                    }
                    $target = Get-ADAnalyzerHostRuleIdentity -Rule @{
                        Id = $profileRuleId
                    } -Target $target -Parts $parts
                }
            }

            $bucket = $this.GetOrCreateBucket($map, $rule, $target)
            $null = $bucket.Add($Projector.Project($row))
        }
        return $map
    }

    hidden [bool] TargetsMatch([string]$Before, [string]$After) {
        return -not ($Before -and $After -and $Before -ine $After)
    }

    hidden [bool] SearchBasesMatch([string]$Before, [string]$After) {
        return $Before -ieq $After
    }

    hidden [bool] DirectoryDomainSidsMatch([string]$ReferenceSid, [string]$DifferenceSid) {
        return -not ($ReferenceSid -and $DifferenceSid -and $ReferenceSid -cne $DifferenceSid)
    }

    hidden [string] GetRecordedDomainSid([object]$Snapshot, [ADAnalyzerEvidenceProjector]$Projector) {
        $data = $this.GetRecordedEvidenceMember($Snapshot, 'Data', $Projector, $null)
        $directory = $this.GetRecordedEvidenceMember($data, 'Directory', $Projector, $null)
        $domain = $this.GetRecordedEvidenceMember($directory, 'Domain', $Projector, $null)
        $sid = $this.GetRecordedEvidenceMember($domain, 'SID', $Projector, $null)
        if ($sid -isnot [string]) {
            return ''
        }

        $match = [regex]::Match($sid, '\A[Ss]-1-5-21-([0-9]{1,10})-([0-9]{1,10})-([0-9]{1,10})\z')
        if (-not $match.Success) {
            return ''
        }

        $components = [uint32[]]::new(3)
        for ($index = 0; $index -lt $components.Length; $index++) {
            $component = [uint32]0
            if (-not [uint32]::TryParse(
                $match.Groups[$index + 1].Value,
                [Globalization.NumberStyles]::None,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$component
            )) {
                return ''
            }
            $components[$index] = $component
        }
        return ('S-1-5-21-{0}-{1}-{2}' -f $components[0], $components[1], $components[2])
    }

    hidden [object] GetRecordedEvidenceMember(
        [object]$Record,
        [string]$Name,
        [ADAnalyzerEvidenceProjector]$Projector,
        [object]$Default
    ) {
        if ($null -eq $Record) {
            return $Default
        }

        $wrapped = $Record.PSObject
        $type = $wrapped.BaseObject.GetType()
        $genericDictionary = ([Collections.Generic.Dictionary[object, object]]).GetGenericTypeDefinition()
        if ($type -eq [hashtable] -or $type -eq [Collections.Specialized.OrderedDictionary] -or
            ($type.IsGenericType -and $type.GetGenericTypeDefinition() -eq $genericDictionary)) {
            return $Projector.GetValue($Record, @($Name), $Default)
        }

        # Optional comparison qualifiers read captured fields without invoking legacy getters.
        $property = $wrapped.Properties[$Name]
        if ($property -is [Management.Automation.PSNoteProperty]) {
            return $property.Value
        }
        return $Default
    }

    hidden [bool] HasRecordedUsersObservation([object]$Snapshot, [ADAnalyzerEvidenceProjector]$Projector) {
        $data = $this.GetRecordedEvidenceMember($Snapshot, 'Data', $Projector, $null)
        $directory = $this.GetRecordedEvidenceMember($data, 'Directory', $Projector, $null)
        $missing = [object]::new()
        $observation = $this.GetRecordedEvidenceMember($directory, 'UsersObservation', $Projector, $missing)
        return -not [object]::ReferenceEquals($observation, $missing)
    }

    hidden [string[]] CheckNames() {
        return @('Checks', 'Findings')
    }

    hidden [string[]] TargetNames() {
        return @('Target', 'DistinguishedName', 'ObjectGuid', 'SID')
    }

    hidden [string] TranslateLegacyRule([string]$Legacy) {
        switch ($Legacy) {
            'Defect - User Inactivity' {
                return 'ACCOUNT.INACTIVE'
            }
            'Defect - Computer Inactivity' {
                return 'COMPUTER.INACTIVE'
            }
        }
        if ($Legacy) {
            return 'LEGACY.' + $Legacy
        }
        return ''
    }

    hidden [bool] UsesNamedHostIdentity([string]$Rule) {
        return $Rule -in 'HOST.SERVICE', 'HOST.REGISTRY'
    }

    hidden [bool] RequiresRegistryIdentity([string]$Rule) {
        return $Rule -eq 'HOST.REGISTRY'
    }

    hidden [bool] HasLiteralRegistryIdentity([object]$Path, [object]$ValueName) {
        return $Path -is [string] -and $ValueName -is [string]
    }

    hidden [hashtable] NewComparisonIndex() {
        # Use stable key equality on every supported PowerShell engine.
        return [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    }

    hidden [Collections.ArrayList] GetOrCreateBucket([hashtable]$Map, [string]$Rule, [string]$Target) {
        $key = $Rule.ToUpperInvariant() + [char]0 + $Target.ToUpperInvariant()
        if (-not $Map.ContainsKey($key)) {
            $Map[$key] = [Collections.ArrayList]::new()
        }
        return $Map[$key]
    }

    hidden [string[]] GetComparisonKeys([hashtable]$Reference, [hashtable]$Difference) {
        $keys = [Collections.Generic.List[string]]::new()
        foreach ($key in $Reference.Keys) {
            $keys.Add($key)
        }

        # Map membership defines identity. Sorting can consider distinct strings equal.
        foreach ($key in $Difference.Keys) {
            if (-not $Reference.ContainsKey($key)) {
                $keys.Add($key)
            }
        }
        return @($keys | Sort-Object)
    }

    hidden [hashtable] ClassifyPresence([bool]$HasBefore, [bool]$HasAfter) {
        if (-not $HasBefore) {
            return @{
                CompareContents = $false
                Change = 'New'
                Reason = $null
            }
        }
        if (-not $HasAfter) {
            return @{
                CompareContents = $false
                Change = 'Changed'
                Reason = 'NotObservedInDifference'
            }
        }
        return @{
            CompareContents = $true
            Change = 'Unchanged'
            Reason = $null
        }
    }

    hidden [string[]] FailureStatuses() {
        return @('Fail', 'Invalid')
    }

    hidden [string[]] AdequateStatuses() {
        return @('Pass', 'NotApplicable')
    }

    hidden [string] ClassifyMatchedChecks([object[]]$Before, [object[]]$After, [bool]$Changed) {
        $failureStatuses = $this.FailureStatuses()
        $adequateStatuses = $this.AdequateStatuses()
        $oldFail = @($Before | Where-Object Status -in $failureStatuses).Count -gt 0
        $newFail = @($After | Where-Object Status -in $failureStatuses).Count -gt 0
        # Only rows with observed adequate statuses count as evidence for a transition.
        $oldGood = @($Before | Where-Object Status -in $adequateStatuses).Count -eq $Before.Count
        $newGood = @($After | Where-Object Status -in $adequateStatuses).Count -eq $After.Count
        return $this.ClassifyStatus($Changed, $oldFail, $newFail, $oldGood, $newGood)
    }

    hidden [string] ClassifyStatus([bool]$Changed, [bool]$OldFail, [bool]$NewFail, [bool]$OldGood, [bool]$NewGood) {
        if ($OldFail -and $NewGood) {
            return 'Resolved'
        }
        if ($OldGood -and $NewFail) {
            return 'New'
        }
        if ($Changed) {
            return 'Changed'
        }
        return 'Unchanged'
    }

    hidden [void] QualifyPasswordExpirationTransition(
        [string]$Key,
        [object[]]$Before,
        [object[]]$After,
        [hashtable]$Observation,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        $rule = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
        if ($Observation.Change -notin 'Resolved', 'New' -or
            -not $Key.StartsWith(($rule + [char]0), [StringComparison]::Ordinal) -or
            $Before.Count -ne 1 -or $After.Count -ne 1) {
            return
        }
        $oldRule = $Projector.GetValue($Before[0], @('RuleId'))
        $newRule = $Projector.GetValue($After[0], @('RuleId'))
        if ($oldRule -isnot [string] -or $newRule -isnot [string] -or
            -not $oldRule.Equals($rule, [StringComparison]::OrdinalIgnoreCase) -or
            -not $newRule.Equals($rule, [StringComparison]::OrdinalIgnoreCase)) {
            return
        }

        $oldFlag = $Projector.GetValue($Before[0], @('Observed'))
        $newFlag = $Projector.GetValue($After[0], @('Observed'))
        $oldAllowance = $Projector.GetValue($Before[0], @('Expected'))
        $newAllowance = $Projector.GetValue($After[0], @('Expected'))
        if ($oldFlag -isnot [bool] -or $newFlag -isnot [bool] -or -not $oldFlag -or -not $newFlag -or
            $oldAllowance -isnot [bool] -or $newAllowance -isnot [bool] -or $oldAllowance -eq $newAllowance) {
            return
        }

        $oldStatus = $Projector.GetValue($Before[0], @('Status'))
        $newStatus = $Projector.GetValue($After[0], @('Status'))
        if ($oldStatus -isnot [string] -or $newStatus -isnot [string]) {
            return
        }
        $matchesAllowance = if ($oldAllowance) {
            $oldStatus -eq 'Pass' -and $newStatus -eq 'Fail'
        }
        else {
            $oldStatus -eq 'Fail' -and $newStatus -eq 'Pass'
        }
        if ($matchesAllowance) {
            $Observation.Change = 'Changed'
            $Observation.Reason = 'RulePredicateChanged'
        }
    }

    hidden [object] ReadDirectoryObservationTime([object]$Value) {
        if ($Value -is [datetime] -and $Value.Kind -eq [DateTimeKind]::Utc) {
            return $Value
        }
        if ($Value -is [datetimeoffset] -and $Value.Offset -eq [timespan]::Zero) {
            return $Value.UtcDateTime
        }
        $time = [datetime]::MinValue
        if ($Value -is [string] -and $Value.EndsWith('Z', [StringComparison]::Ordinal) -and
            [datetime]::TryParseExact(
                $Value,
                'o',
                [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::RoundtripKind,
                [ref]$time
            )) {
            return $time
        }
        return $null
    }

    hidden [hashtable] GetDirectoryUsersEvidence(
        [object]$Snapshot,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        $data = $Projector.GetValue($Snapshot, @('Data'))
        $directory = $Projector.GetValue($data, @('Directory'))
        $missing = [object]::new()
        $evidence = $Projector.GetValue($directory, @('UsersObservation'), $missing)
        if ([object]::ReferenceEquals($evidence, $missing)) {
            return @{ Present = $false }
        }

        $invalid = @{ Present = $true }
        $version = $Projector.GetValue($evidence, @('Version'))
        $status = $Projector.GetValue($evidence, @('Status'))
        $coverage = $Projector.GetValue($directory, @('Coverage'))
        $usersStatus = $Projector.GetValue($coverage, @('Users'))
        if (($version -isnot [int] -and $version -isnot [long]) -or $version -ne 1 -or
            $status -isnot [string] -or $status -cne 'Completed' -or
            $usersStatus -isnot [string] -or $usersStatus -cne 'Collected') {
            return $invalid
        }

        $requested = $Projector.GetValue($evidence, @('RequestedSearchBase'))
        $scope = $Projector.GetValue($evidence, @('SearchBase'))
        $server = $Projector.GetValue($evidence, @('Server'))
        $mode = $Projector.GetValue($evidence, @('Mode'))
        if ($requested -isnot [string] -or [string]::IsNullOrWhiteSpace($requested) -or
            $scope -isnot [string] -or -not $requested.Equals($scope, [StringComparison]::OrdinalIgnoreCase) -or
            $server -isnot [string] -or [string]::IsNullOrWhiteSpace($server) -or
            $mode -isnot [string] -or $mode -cnotin 'PSDrive', 'Direct') {
            return $invalid
        }

        $context = $Projector.GetValue($Snapshot, @('Context'))
        $contextScope = $Projector.GetValue($context, @('SearchBase'))
        $contextServer = $Projector.GetValue($context, @('Server'))
        if (($null -ne $contextScope -and
                ($contextScope -isnot [string] -or -not $scope.Equals($contextScope, [StringComparison]::OrdinalIgnoreCase))) -or
            ($null -ne $contextServer -and
                ($contextServer -isnot [string] -or -not $server.Equals($contextServer, [StringComparison]::OrdinalIgnoreCase)))) {
            return $invalid
        }

        $connection = $Projector.GetValue($directory, @('DirectoryConnection'))
        $boundMode = $Projector.GetValue($connection, @('Mode'))
        $boundServer = $Projector.GetValue($connection, @('Server'))
        $directoryServer = $Projector.GetValue($directory, @('Server'))
        $connectionStatus = $Projector.GetValue($connection, @('Status'))
        $expectedStatus = if ($mode -ceq 'PSDrive') {
            'Connected'
        }
        else {
            'Direct'
        }
        if ($boundMode -isnot [string] -or $boundMode -cne $mode -or
            $connectionStatus -isnot [string] -or $connectionStatus -cne $expectedStatus -or
            $boundServer -isnot [string] -or -not $server.Equals($boundServer, [StringComparison]::OrdinalIgnoreCase) -or
            $directoryServer -isnot [string] -or -not $server.Equals($directoryServer, [StringComparison]::OrdinalIgnoreCase)) {
            return $invalid
        }

        $time = $this.ReadDirectoryObservationTime($Projector.GetValue($evidence, @('ObservedAt')))
        $users = $Projector.GetValue($directory, @('Users'))
        if ($null -eq $time -or $users -isnot [Collections.IList]) {
            return $invalid
        }

        $index = New-ADAnalyzerScopedAccountIndex
        foreach ($user in $users) {
            $identity = $Projector.GetValue($user, @('ObjectGuid'))
            $index.Add($identity, $user)
        }
        return @{
            Present = $true
            Scope = $scope
            Server = $server
            Mode = $mode
            Time = $time
            Users = $index.Rows
        }
    }

    hidden [bool] MatchesObservedPasswordFlag(
        [object]$Row,
        [object]$User,
        [bool]$Flag,
        [string]$Status,
        [string]$Scope,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        $rule = $Projector.GetValue($Row, @('RuleId'))
        $target = $Projector.GetValue($Row, @('Target'))
        $checkStatus = $Projector.GetValue($Row, @('Status'))
        $observed = $Projector.GetValue($Row, @('Observed'))
        $allowed = $Projector.GetValue($Row, @('Expected'))
        $kind = $Projector.GetValue($User, @('ObjectClass'))
        $dn = $Projector.GetValue($User, @('DistinguishedName'))
        $recorded = @{
            Value = $Projector.GetValue($User, @('UserAccountControl'))
            Enabled = $Projector.GetValue($User, @('Enabled'))
            ExpirationFlag = $Projector.GetValue($User, @('PasswordNeverExpires'))
        }
        $control = Get-ADAnalyzerAccountControlObservation @recorded
        return (
            $rule -is [string] -and $rule -ieq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and
            $checkStatus -is [string] -and $checkStatus -ceq $Status -and
            $observed -is [bool] -and $observed -eq $Flag -and $allowed -is [bool] -and -not $allowed -and
            $kind -is [string] -and $kind -ieq 'User' -and
            $null -ne $control -and $control.Consistent -and $control.Enabled -and
            $control.PasswordNeverExpires -eq $Flag -and
            $target -is [string] -and $dn -is [string] -and
            $dn.Equals($target, [StringComparison]::OrdinalIgnoreCase) -and
            (Test-ADAnalyzerDirectorySubjectInScope $dn $Scope)
        )
    }

    hidden [void] QualifyDirectoryPasswordExpirationResolution(
        [string]$Key,
        [object[]]$Before,
        [object[]]$After,
        [hashtable]$Observation,
        [hashtable]$State,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        if ($Observation.Change -notin 'Resolved', 'Changed' -or
            -not $Key.StartsWith(('ACCOUNT.PASSWORD_NEVER_EXPIRES' + [char]0), [StringComparison]::Ordinal)) {
            return
        }

        if ($Observation.Change -eq 'Changed') {
            if ($null -eq $Observation.Reason -and $Before.Count -eq 1 -and $After.Count -eq 1) {
                $priorStatus = $this.GetRecordedEvidenceMember($Before[0], 'Status', $Projector, $null)
                $currentStatus = $this.GetRecordedEvidenceMember($After[0], 'Status', $Projector, $null)
                if ($priorStatus -is [string] -and $priorStatus -ceq 'Fail' -and
                    $currentStatus -is [string] -and $currentStatus -ceq 'Unknown') {
                    if (-not $State.ContainsKey('HasUsersObservation')) {
                        $State['HasUsersObservation'] = (
                            $this.HasRecordedUsersObservation($State.Reference, $Projector) -or
                            $this.HasRecordedUsersObservation($State.Difference, $Projector)
                        )
                    }
                    if ($State.HasUsersObservation) {
                        $Observation.Reason = 'DirectoryEvidenceInsufficient'
                    }
                }
            }
            return
        }

        if (-not $State.ContainsKey('Before')) {
            $State['Before'] = $this.GetDirectoryUsersEvidence($State.Reference, $Projector)
            $State['After'] = $this.GetDirectoryUsersEvidence($State.Difference, $Projector)
        }
        $oldEvidence = $State.Before
        $newEvidence = $State.After
        if (-not $oldEvidence.Present -and -not $newEvidence.Present) {
            return
        }

        $Observation.Change = 'Changed'
        $Observation.Reason = 'DirectoryEvidenceInsufficient'
        if (-not $State.ReferenceDomainSid -or $State.ReferenceDomainSid -cne $State.DifferenceDomainSid -or
            $null -eq $oldEvidence['Time'] -or $null -eq $newEvidence['Time'] -or
            -not $oldEvidence.Scope.Equals($newEvidence.Scope, [StringComparison]::OrdinalIgnoreCase) -or
            -not $oldEvidence.Server.Equals($newEvidence.Server, [StringComparison]::OrdinalIgnoreCase) -or
            $oldEvidence.Mode -cne $newEvidence.Mode -or $Before.Count -ne 1 -or $After.Count -ne 1) {
            return
        }
        if ($newEvidence.Time -le $oldEvidence.Time) {
            $Observation.Reason = 'DirectoryObservationNotNewer'
            return
        }

        $oldGuid = ConvertTo-ADAnalyzerDirectorySubjectGuid ($Projector.GetValue($Before[0], @('ObjectGuid')))
        $newGuid = ConvertTo-ADAnalyzerDirectorySubjectGuid ($Projector.GetValue($After[0], @('ObjectGuid')))
        $oldUser = $null
        $newUser = $null
        if ($oldGuid -ne [guid]::Empty -and $oldGuid -eq $newGuid -and
            $oldEvidence.Users.TryGetValue($oldGuid, [ref]$oldUser) -and
            $newEvidence.Users.TryGetValue($newGuid, [ref]$newUser) -and
            $this.MatchesObservedPasswordFlag($Before[0], $oldUser, $true, 'Fail', $oldEvidence.Scope, $Projector) -and
            $this.MatchesObservedPasswordFlag($After[0], $newUser, $false, 'Pass', $newEvidence.Scope, $Projector)) {
            $Observation.Change = 'Resolved'
            $Observation.Reason = $null
        }
    }

    hidden [void] QualifyProjectedPolicyTransition(
        [string]$Key,
        [object[]]$Before,
        [object[]]$After,
        [hashtable]$Observation,
        [hashtable]$ReferenceIndex,
        [hashtable]$DifferenceIndex,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        if ($Observation.Change -in 'Resolved', 'New' -and
            $Key.StartsWith(('DOMAIN.MACHINE_ACCOUNT_QUOTA' + [char]0), [StringComparison]::Ordinal) -and
            $Before.Count -eq 1 -and $After.Count -eq 1) {
            $this.QualifyQuotaTransition($Before[0], $After[0], $Observation, $Projector)
            return
        }
        $this.QualifyHostServiceTransition($Key, $Before, $After, $Observation, $Projector)
        $this.QualifyHostRegistryTransition($Key, $Before, $After, $Observation, $Projector)

        # A changed predicate takes precedence over version evidence for the same rule.
        $this.QualifyGpoRuleTransition($Key, $Before, $After, $Observation)
        $this.QualifyGpoVersionTransition($Key, $ReferenceIndex, $DifferenceIndex, $Observation, $Projector)
    }

    hidden [void] QualifyQuotaTransition(
        [object]$Before,
        [object]$After,
        [hashtable]$Observation,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        $prior = $null
        foreach ($row in $Before, $After) {
            $observed = $this.GetRecordedEvidenceMember($row, 'Observed', $Projector, $null)
            $expected = $this.GetRecordedEvidenceMember($row, 'Expected', $Projector, $null)
            $status = $this.GetRecordedEvidenceMember($row, 'Status', $Projector, $null)
            if (-not $this.IsRecordedInteger($observed) -or $observed -lt 0 -or $observed -gt [int]::MaxValue -or
                -not $this.IsRecordedInteger($expected) -or $expected -lt 0 -or $expected -gt [int]::MaxValue -or
                $status -isnot [string] -or $status -cnotin 'Pass', 'Fail' -or
                (($observed -gt $expected) -ne ($status -ceq 'Fail'))) {
                return
            }
            if ($null -ne $prior -and $observed -ne $prior) {
                return
            }
            $prior = $observed
        }
        # Opposite, substantiated verdicts on the same quota require different limits.
        $Observation.Change = 'Changed'
        $Observation.Reason = 'RulePredicateChanged'
    }

    hidden [void] QualifyHostServiceTransition(
        [string]$Key,
        [object[]]$Before,
        [object[]]$After,
        [hashtable]$Observation,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        if ($Observation.Change -notin 'Resolved', 'New' -or
            -not $Key.StartsWith(('HOST.SERVICE' + [char]0), [StringComparison]::Ordinal) -or
            $Before.Count -ne 1 -or $After.Count -ne 1) {
            return
        }

        $previous = $this.ReadHostServiceDecision($Before[0], $Key, $Projector)
        $current = $this.ReadHostServiceDecision($After[0], $Key, $Projector)
        if ($null -eq $previous -or $null -eq $current -or $previous.Status -ceq $current.Status -or
            $previous.ObservedState -ine $current.ObservedState) {
            return
        }
        if (($previous.ExpectedMode -or $current.ExpectedMode) -and
            ($previous.ObservedMode -isnot [string] -or $current.ObservedMode -isnot [string] -or
                $previous.ObservedMode -ine $current.ObservedMode)) {
            return
        }

        if ($previous.ExpectedState -ine $current.ExpectedState -or $previous.ExpectedMode -ine $current.ExpectedMode) {
            $Observation.Change = 'Changed'
            $Observation.Reason = 'RulePredicateChanged'
        }
    }

    hidden [hashtable] ReadHostServiceDecision(
        [object]$Row,
        [string]$Key,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        $rule = $this.GetRecordedEvidenceMember($Row, 'RuleId', $Projector, $null)
        $status = $this.GetRecordedEvidenceMember($Row, 'Status', $Projector, $null)
        $observed = $this.GetRecordedEvidenceMember($Row, 'Observed', $Projector, $null)
        if ($rule -isnot [string] -or $rule -ine 'HOST.SERVICE' -or
            $status -isnot [string] -or $status -cnotin 'Pass', 'Fail' -or
            $observed -isnot [object[]] -or $observed.Length -ne 1) {
            return $null
        }

        $expected = $this.GetRecordedEvidenceMember($Row, 'Expected', $Projector, $null)
        $evidence = $this.GetRecordedEvidenceMember($Row, 'Evidence', $Projector, $null)
        $service = $observed[0]
        foreach ($record in $expected, $evidence, $service) {
            if ($null -eq $record -or $record.PSObject.BaseObject.GetType() -ne [Management.Automation.PSCustomObject]) {
                return $null
            }
        }

        $id = $Projector.GetValue($evidence, @('ProfileRuleId'))
        $expectedId = $Projector.GetValue($expected, @('Id'))
        $expectedName = $Projector.GetValue($expected, @('Name'))
        $serviceName = $Projector.GetValue($service, @('Name'))
        $target = $this.GetRecordedEvidenceMember($Row, 'Target', $Projector, $null)
        if ($id -isnot [string] -or [string]::IsNullOrWhiteSpace($id) -or $id.IndexOf([char]0) -ge 0 -or
            $expectedId -isnot [string] -or $id -ine $expectedId -or
            $expectedName -isnot [string] -or [string]::IsNullOrWhiteSpace($expectedName) -or
            $expectedName.IndexOf([char]0) -ge 0 -or $serviceName -isnot [string] -or $serviceName -ine $expectedName -or
            $target -isnot [string]) {
            return $null
        }

        $suffix = '/Service/' + $expectedName
        if ($target.Length -le $suffix.Length -or -not $target.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) {
            return $null
        }
        # Retain the bucket's identity even when a legacy getter supplied its raw target.
        $identity = Get-ADAnalyzerHostRuleIdentity -Rule @{ Id = $id } -Target $target
        $recordedKey = 'HOST.SERVICE' + [char]0 + $identity.ToUpperInvariant()
        if (-not $Key.Equals($recordedKey, [StringComparison]::Ordinal)) {
            return $null
        }

        $expectedState = $Projector.GetValue($expected, @('State'))
        $expectedMode = $Projector.GetValue($expected, @('StartMode'))
        $observedState = $Projector.GetValue($service, @('State'))
        $observedMode = $Projector.GetValue($service, @('StartMode'))
        if ($expectedState -isnot [string] -or [string]::IsNullOrWhiteSpace($expectedState) -or
            $observedState -isnot [string] -or
            ($null -ne $expectedMode -and $expectedMode -isnot [string]) -or
            ($expectedMode -and $observedMode -isnot [string])) {
            return $null
        }

        $passes = $observedState -ieq $expectedState -and (-not $expectedMode -or $observedMode -ieq $expectedMode)
        if ($passes -ne ($status -ceq 'Pass')) {
            return $null
        }
        return @{
            Status = $status
            ExpectedState = $expectedState
            ExpectedMode = [string]$expectedMode
            ObservedState = $observedState
            ObservedMode = $observedMode
        }
    }

    hidden [void] QualifyHostRegistryTransition(
        [string]$Key,
        [object[]]$Before,
        [object[]]$After,
        [hashtable]$Observation,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        if ($Observation.Change -notin 'Resolved', 'New' -or
            -not $Key.StartsWith(('HOST.REGISTRY' + [char]0), [StringComparison]::Ordinal) -or
            $Before.Count -ne 1 -or $After.Count -ne 1) {
            return
        }

        $semantics = New-ADAnalyzerPolicyValueSemantics
        $previous = $this.ReadHostRegistryDecision($Before[0], $Key, $Projector, $semantics)
        $current = $this.ReadHostRegistryDecision($After[0], $Key, $Projector, $semantics)
        if ($null -eq $previous -or $null -eq $current -or $previous.Status -ceq $current.Status -or
            $previous.Type -ne $current.Type -or $previous.Observed -cne $current.Observed) {
            return
        }

        if ($previous.Operator -cne $current.Operator -or $previous.Expected -ine $current.Expected) {
            $Observation.Change = 'Changed'
            $Observation.Reason = 'RulePredicateChanged'
        }
    }

    hidden [hashtable] ReadHostRegistryDecision(
        [object]$Row,
        [string]$Key,
        [ADAnalyzerEvidenceProjector]$Projector,
        [object]$Semantics
    ) {
        $ruleId = $this.GetRecordedEvidenceMember($Row, 'RuleId', $Projector, $null)
        $status = $this.GetRecordedEvidenceMember($Row, 'Status', $Projector, $null)
        $evidence = $this.GetRecordedEvidenceMember($Row, 'Evidence', $Projector, $null)
        if ($ruleId -isnot [string] -or $ruleId -ine 'HOST.REGISTRY' -or
            $status -isnot [string] -or $status -cnotin 'Pass', 'Fail' -or
            $null -eq $evidence -or $evidence.PSObject.BaseObject.GetType() -ne [Management.Automation.PSCustomObject] -or
            -not $this.MatchesHostRegistryKey($Row, $evidence, $Key, $Projector)) {
            return $null
        }

        $registryType = $Projector.GetValue($evidence, @('RegistryType'))
        $declaredType = $Projector.GetValue($evidence, @('ExpectedRegistryType'))
        $operatorText = $Projector.GetValue($evidence, @('RegistryOperator'))
        if (-not $this.IsRecordedRegistryType($registryType) -or $registryType -notin 1, 2, 4, 11 -or
            ($null -ne $declaredType -and
                (-not $this.IsRecordedRegistryType($declaredType) -or $declaredType -ne $registryType)) -or
            $operatorText -isnot [string]) {
            return $null
        }

        $operator = $Semantics.ResolveOperator($operatorText)
        $observed = $this.GetRecordedEvidenceMember($Row, 'Observed', $Projector, $null)
        $expected = $this.GetRecordedEvidenceMember($Row, 'Expected', $Projector, $null)
        if ($registryType -in 1, 2) {
            if ($observed -isnot [string] -or $expected -isnot [string] -or $operator -notin 'Equals', 'NotEquals') {
                return $null
            }
        }
        elseif (-not $this.IsRecordedInteger($observed) -or -not $this.IsRecordedInteger($expected) -or
            [long]$observed -lt 0 -or ($registryType -eq 4 -and [long]$observed -gt [uint32]::MaxValue) -or
            $operator -notin 'Equals', 'NotEquals', 'Minimum', 'Maximum') {
            return $null
        }

        try {
            if ($Semantics.Compare($observed, $expected, $operator) -ne ($status -ceq 'Pass')) {
                return $null
            }
        }
        catch {
            return $null
        }

        if ($registryType -in 4, 11) {
            $observed = [long]$observed
            $expected = [long]$expected
        }
        return @{
            Status = $status
            Type = [int]$registryType
            Operator = $operator
            Observed = $observed
            Expected = $expected
        }
    }

    hidden [bool] MatchesHostRegistryKey(
        [object]$Row,
        [object]$Evidence,
        [string]$Key,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        $id = $Projector.GetValue($Evidence, @('ProfileRuleId'))
        $path = $Projector.GetValue($Evidence, @('RegistryPath'))
        $name = $Projector.GetValue($Evidence, @('ValueName'))
        $target = $this.GetRecordedEvidenceMember($Row, 'Target', $Projector, $null)
        if ($id -isnot [string] -or [string]::IsNullOrWhiteSpace($id) -or $id.IndexOf([char]0) -ge 0 -or
            -not $this.HasLiteralRegistryIdentity($path, $name) -or [string]::IsNullOrWhiteSpace($path) -or
            $path.IndexOf([char]0) -ge 0 -or $name.IndexOf([char]0) -ge 0 -or $target -isnot [string]) {
            return $false
        }

        $suffix = '/Registry/' + $path + '/' + $name
        if ($target.Length -le $suffix.Length -or -not $target.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) {
            return $false
        }
        $identity = Get-ADAnalyzerHostRuleIdentity -Rule @{ Id = $id } -Target $target -Parts @($path, $name)
        $recordedKey = 'HOST.REGISTRY' + [char]0 + $identity.ToUpperInvariant()
        return $Key.Equals($recordedKey, [StringComparison]::Ordinal)
    }

    hidden [void] QualifyGpoRuleTransition(
        [string]$Key,
        [object[]]$Before,
        [object[]]$After,
        [hashtable]$Observation
    ) {
        if ($Observation.Change -notin 'Resolved', 'New' -or
            -not $Key.StartsWith('GPO.EXPECTED.', [StringComparison]::Ordinal) -or
            $Before.Count -ne 1 -or $After.Count -ne 1) {
            return
        }

        $projector = [ADAnalyzerEvidenceProjector]::new()
        $oldEvidence = $projector.GetValue($Before[0], @('Evidence'))
        $newEvidence = $projector.GetValue($After[0], @('Evidence'))
        $oldOperator = $projector.GetValue($oldEvidence, @('Operator'))
        $newOperator = $projector.GetValue($newEvidence, @('Operator'))
        $operators = @('Equals', 'NotEquals', 'In', 'NotIn', 'Minimum', 'Maximum')
        if ($oldOperator -isnot [string] -or $newOperator -isnot [string] -or
            $oldOperator -notin $operators -or $newOperator -notin $operators) {
            return
        }

        # Read projected fields without flattening arrays or conflating null with absence.
        $missing = [object]::new()
        $oldExpected = $projector.GetValue($Before[0], @('Expected'), $missing)
        $newExpected = $projector.GetValue($After[0], @('Expected'), $missing)
        if ([object]::ReferenceEquals($oldExpected, $missing) -or
            [object]::ReferenceEquals($newExpected, $missing)) {
            return
        }

        $predicateChanged = $oldOperator -ine $newOperator
        if (-not $predicateChanged -and
            $oldOperator -in 'Minimum', 'Maximum', 'Equals', 'NotEquals' -and
            $this.IsRecordedInteger($oldExpected) -and
            $this.IsRecordedInteger($newExpected) -and
            [decimal]$oldExpected -ne [decimal]$newExpected) {
            $predicateChanged = $oldOperator -in 'Minimum', 'Maximum'
            if ($oldOperator -in 'Equals', 'NotEquals' -and
                $projector.GetValue($oldEvidence, @('Aggregate')) -ne $true -and
                $projector.GetValue($newEvidence, @('Aggregate')) -ne $true) {
                # Numeric equality is comparable here only for recorded scalar observations.
                $oldObserved = $projector.GetValue($Before[0], @('Observed'))
                $newObserved = $projector.GetValue($After[0], @('Observed'))
                $predicateChanged = $this.IsRecordedInteger($oldObserved) -and $this.IsRecordedInteger($newObserved)
            }
        }
        if ($predicateChanged -or
            $this.RegistryTypePredicateChanged($oldEvidence, $newEvidence, $projector, $missing) -or
            $this.RegistrySelectorPredicateChanged($oldEvidence, $newEvidence, $projector)) {
            $Observation.Change = 'Changed'
            $Observation.Reason = 'RulePredicateChanged'
        }
    }

    hidden [void] QualifyGpoVersionTransition(
        [string]$Key,
        [hashtable]$Reference,
        [hashtable]$Difference,
        [hashtable]$Observation,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        if ($Observation.Change -notin 'New', 'Resolved' -or
            -not $Key.StartsWith('GPO.EXPECTED.', [StringComparison]::Ordinal) -or
            $Reference[$Key].Count -ne 1 -or $Difference[$Key].Count -ne 1) {
            return
        }

        $first = $Reference[$Key][0]
        $second = $Difference[$Key][0]
        $rule = $Projector.GetValue($first, @('RuleId'))
        $otherRule = $Projector.GetValue($second, @('RuleId'))
        $target = $Projector.GetValue($first, @('Target'))
        $otherTarget = $Projector.GetValue($second, @('Target'))
        if ($rule -isnot [string] -or $otherRule -isnot [string] -or
            -not $rule.StartsWith('GPO.Expected.', [StringComparison]::OrdinalIgnoreCase) -or
            $rule.IndexOf([char]0) -ge 0 -or
            -not $rule.Equals($otherRule, [StringComparison]::OrdinalIgnoreCase) -or
            $target -isnot [string] -or $otherTarget -isnot [string] -or
            -not $target.Equals($otherTarget, [StringComparison]::OrdinalIgnoreCase)) {
            return
        }

        $identity = [regex]::Match(
            $target.ToUpperInvariant(),
            '\AGPO:([0-9A-F]{8}-(?:[0-9A-F]{4}-){3}[0-9A-F]{12})/EXPECTED/'
        )
        if (-not $identity.Success) {
            return
        }

        $before = $Projector.GetValue($first, @('Evidence'))
        $after = $Projector.GetValue($second, @('Evidence'))
        $scope = $Projector.GetValue($before, @('Scope'))
        $otherScope = $Projector.GetValue($after, @('Scope'))
        if ($scope -isnot [string] -or $otherScope -isnot [string] -or $scope -ne $otherScope) {
            return
        }

        # Group Policy versions store the User version above the Computer version.
        if ($scope -eq 'Computer') {
            $path = 'Machine/Registry.pol'
            $mask = [long]65535
        }
        elseif ($scope -eq 'User') {
            $path = 'User/Registry.pol'
            $mask = [long]4294901760
        }
        else {
            return
        }

        $beforePath = $Projector.GetValue($before, @('Path'))
        $afterPath = $Projector.GetValue($after, @('Path'))
        if ($beforePath -isnot [string] -or $afterPath -isnot [string] -or
            $beforePath -ne $path -or $afterPath -ne $path) {
            return
        }

        $versionKey = 'GPO.VERSION_CONSISTENCY' + [char]0 + $identity.Groups[1].Value + '/VERSION'
        if ($this.HasRecordedGpoVersionMismatch($Reference[$versionKey], $mask, $Projector) -or
            $this.HasRecordedGpoVersionMismatch($Difference[$versionKey], $mask, $Projector)) {
            $Observation.Change = 'Changed'
            $Observation.Reason = 'PolicyVersionMismatch'
        }
    }

    hidden [bool] HasRecordedGpoVersionMismatch(
        [object[]]$Rows,
        [long]$Mask,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        if ($null -eq $Rows -or $Rows.Count -ne 1) {
            return $false
        }
        $status = $Projector.GetValue($Rows[0], @('Status'))
        if ($status -isnot [string] -or $status -ne 'Fail') {
            return $false
        }

        $observed = $Projector.GetValue($Rows[0], @('Observed'))
        $expected = $Projector.GetValue($Rows[0], @('Expected'))
        if (-not $this.IsRecordedInteger($observed) -or -not $this.IsRecordedInteger($expected)) {
            return $false
        }

        $observedVersion = [long]$observed
        $expectedVersion = [long]$expected
        if ($observedVersion -lt 0 -or $observedVersion -gt [uint32]::MaxValue -or
            $expectedVersion -lt [int]::MinValue -or $expectedVersion -gt [uint32]::MaxValue) {
            return $false
        }

        return ($observedVersion -band $Mask) -ne ($expectedVersion -band $Mask)
    }

    hidden [object[]] GetComparableChecks(
        [string]$Key,
        [object[]]$Rows,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        $hostRegistry = $Key.StartsWith(('HOST.REGISTRY' + [char]0), [StringComparison]::Ordinal)
        if (-not $hostRegistry -and -not $Key.StartsWith('GPO.EXPECTED.', [StringComparison]::Ordinal)) {
            return $Rows
        }

        return @(
            foreach ($row in $Rows) {
                $evidence = $Projector.GetValue($row, @('Evidence'))
                $predicateField = if ($hostRegistry) {
                    if ($null -ne $evidence -and $evidence.PSObject.Properties['RegistryOperator'] -is [Management.Automation.PSNoteProperty]) {
                        'RegistryOperator'
                    }
                }
                elseif ($null -ne $this.GetRecordedRegistrySelector($evidence, $Projector)) {
                    'RegistrySelector'
                }
                if (-not $predicateField) {
                    $row
                    continue
                }

                # Compare predicate metadata separately to preserve legacy comparison results.
                $comparableEvidence = $evidence.PSObject.Copy()
                $comparableEvidence.PSObject.Properties.Remove($predicateField)
                $comparableRow = $row.PSObject.Copy()
                $comparableRow.PSObject.Properties['Evidence'].Value = $comparableEvidence
                $comparableRow
            }
        )
    }

    hidden [object] GetRecordedRegistrySelector([object]$Evidence, [ADAnalyzerEvidenceProjector]$Projector) {
        $selector = $Projector.GetValue($Evidence, @('RegistrySelector'))
        if ($null -eq $selector) {
            return $null
        }

        $aggregate = $Projector.GetValue($Evidence, @('Aggregate'))
        $scope = $Projector.GetValue($Evidence, @('Scope'))
        $path = $Projector.GetValue($Evidence, @('Path'))
        $hive = $Projector.GetValue($selector, @('Hive'))
        $key = $Projector.GetValue($selector, @('Key'))
        $valueName = $Projector.GetValue($selector, @('ValueName'))
        if ($aggregate -isnot [bool] -or -not $aggregate -or $scope -isnot [string] -or
            $path -isnot [string] -or $hive -isnot [string] -or $key -isnot [string] -or
            $key.Length -lt 2 -or $valueName -isnot [string] -or
            -not $key.StartsWith(':', [StringComparison]::Ordinal) -or
            -not $valueName.StartsWith(':', [StringComparison]::Ordinal) -or
            -not (($scope -eq 'Computer' -and $path -eq 'Machine/Registry.pol' -and $hive -eq 'HKLM') -or
                ($scope -eq 'User' -and $path -eq 'User/Registry.pol' -and $hive -eq 'HKCU'))) {
            return $null
        }

        return $selector
    }

    hidden [bool] RegistrySelectorPredicateChanged(
        [object]$Before,
        [object]$After,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        $oldSelector = $this.GetRecordedRegistrySelector($Before, $Projector)
        $newSelector = $this.GetRecordedRegistrySelector($After, $Projector)
        if ($null -eq $oldSelector -or $null -eq $newSelector) {
            return $false
        }
        return $oldSelector.Hive -ine $newSelector.Hive -or
            $oldSelector.Key.Substring(1) -ine $newSelector.Key.Substring(1) -or
            $oldSelector.ValueName.Substring(1) -ine $newSelector.ValueName.Substring(1)
    }

    hidden [bool] RegistryTypePredicateChanged(
        [object]$Before,
        [object]$After,
        [ADAnalyzerEvidenceProjector]$Projector,
        [object]$Missing
    ) {
        $oldType = $this.NormalizeExpectedRegistryType($Projector.GetValue($Before, @('ExpectedRegistryType'), $Missing), $Missing)
        $newType = $this.NormalizeExpectedRegistryType($Projector.GetValue($After, @('ExpectedRegistryType'), $Missing), $Missing)
        if ([object]::ReferenceEquals($oldType, $Missing) -or
            [object]::ReferenceEquals($newType, $Missing) -or
            [object]::Equals($oldType, $newType)) {
            return $false
        }

        foreach ($evidence in @($Before, $After)) {
            if ($Projector.GetValue($evidence, @('Aggregate')) -eq $true -or
                -not $this.IsRecordedRegistryType($Projector.GetValue($evidence, @('RegistryType')))) {
                return $false
            }

            # A scalar Registry.pol observation identifies where the expected type was applied.
            $path = $Projector.GetValue($evidence, @('Path'))
            $scope = $Projector.GetValue($evidence, @('Scope'))
            if ($path -isnot [string] -or $scope -isnot [string] -or
                -not (($scope -eq 'Computer' -and $path -eq 'Machine/Registry.pol') -or
                    ($scope -eq 'User' -and $path -eq 'User/Registry.pol'))) {
                return $false
            }
        }
        return $true
    }

    hidden [object] NormalizeExpectedRegistryType([object]$Value, [object]$Missing) {
        if ($null -eq $Value) {
            return $null
        }

        # The evaluator accepts invariant integer text and may preserve that spelling in evidence.
        if ($Value -is [string]) {
            $numericType = 0L
            if (-not [long]::TryParse(
                $Value,
                [Globalization.NumberStyles]::Integer,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$numericType
            )) {
                return $Missing
            }
            $Value = $numericType
        }
        if ($this.IsRecordedRegistryType($Value)) {
            return [uint32]$Value
        }
        return $Missing
    }

    hidden [bool] IsRecordedRegistryType([object]$Value) {
        return $this.IsRecordedInteger($Value) -and
            [decimal]$Value -ge 0 -and [decimal]$Value -le [uint32]::MaxValue
    }

    hidden [bool] IsRecordedInteger([object]$Value) {
        if ($null -eq $Value -or $Value -is [Enum]) {
            return $false
        }
        $code = [Type]::GetTypeCode($Value.GetType())
        if ($code -notin @(
                [TypeCode]::SByte,
                [TypeCode]::Byte,
                [TypeCode]::Int16,
                [TypeCode]::UInt16,
                [TypeCode]::Int32,
                [TypeCode]::UInt32,
                [TypeCode]::Int64,
                [TypeCode]::UInt64
            )) {
            return $false
        }
        return [decimal]$Value -le [long]::MaxValue
    }

    hidden [object] SelectSample([object[]]$Before, [object[]]$After) {
        if ($After.Count -and $null -ne $After[0]) {
            return $After[0]
        }
        return $Before[0]
    }

    hidden [object] BuildChange([string]$Key, [object]$Target, [object[]]$Before, [object[]]$After, [hashtable]$Observation) {
        return [pscustomobject]@{
            RuleId = $Key.Split([char]0)[0]
            Target = $Target
            Change = $Observation.Change
            Reason = $Observation.Reason
            Reference = $Before
            Difference = $After
        }
    }

    hidden [string] CreateTimestamp() {
        return [datetimeoffset]::UtcNow.ToString('o')
    }

    hidden [hashtable] CountChanges([object[]]$Changes) {
        return @{
            New = @($Changes | Where-Object Change -eq 'New').Count
            Resolved = @($Changes | Where-Object Change -eq 'Resolved').Count
            Changed = @($Changes | Where-Object Change -eq 'Changed').Count
            Unchanged = @($Changes | Where-Object Change -eq 'Unchanged').Count
        }
    }

    hidden [object] BuildResult(
        [object]$ReferenceRunId,
        [object]$DifferenceRunId,
        [string]$Timestamp,
        [object[]]$Changes,
        [hashtable]$Counts
    ) {
        return [pscustomobject][ordered]@{
            SchemaVersion = 1
            ComparisonType = 'ADAnalyzerAssessmentComparison'
            ReferenceRunId = $ReferenceRunId
            DifferenceRunId = $DifferenceRunId
            Timestamp = $Timestamp
            Changes = $Changes
            Summary = [pscustomobject]@{
                New = $Counts.New
                Resolved = $Counts.Resolved
                Changed = $Counts.Changed
                Unchanged = $Counts.Unchanged
            }
        }
    }

    hidden [string] GetValueKind([object]$Value) {
        if ($null -eq $Value -or $Value -is [string] -or $Value -is [ValueType]) {
            return 'Scalar'
        }
        if ($Value -is [Collections.IEnumerable] -and $Value -isnot [Collections.IDictionary] -and $Value -isnot [pscustomobject]) {
            return 'Collection'
        }
        return 'Record'
    }

    hidden [bool] IsMultiset([string]$Field) {
        return ($Field -eq '' -or
            $Field -in @(
                'Members'
                'MemberOf'
                'TransitiveGroups'
                'EffectiveSids'
                'DirectSids'
                'PrivilegedSids'
                'Unresolved'
                'Cycles'
                'SIDHistory'
                'ServicePrincipalNames'
            ))
    }

    hidden [bool] IncludeField([object]$Name) {
        return $Name -notin @(
            'Timestamp'
            'CollectedAt'
            'ObservedAt'
            'RunId'
            'ScanId'
            'StartedAt'
            'CompletedAt'
            'Duration'
            'Elapsed'
            'CheckId'
        )
    }

    hidden [object[]] OrderSerializedMultiset([string[]]$Members) {
        # Bind serializer output as strings and use the final comparison's collation.
        [array]::Sort($Members, [Collections.IComparer][StringComparer]::InvariantCulture)
        # Desktop can preserve a typed array through an array subexpression.
        $ordered = [Array]::CreateInstance([object], $Members.Length)
        [Array]::Copy($Members, $ordered, $Members.Length)
        return $ordered
    }

    hidden [object] NormalizeValue([object]$Value, [string]$Field) {
        $kind = $this.GetValueKind($Value)
        if ($kind -eq 'Scalar') {
            return $Value
        }
        if ($kind -eq 'Collection') {
            $items = @(
                foreach ($item in $Value) {
                    , $this.NormalizeValue($item, $Field)
                }
            )
            if ($this.IsMultiset($Field)) {
                $serialized = @(
                    $items | ForEach-Object {
                        ConvertTo-Json -InputObject $_ -Depth 100 -Compress
                    }
                )
                return $this.OrderSerializedMultiset($serialized)
            }
            return $items
        }

        $output = [ordered]@{}
        $names = if ($Value -is [Collections.IDictionary]) {
            @(([Collections.IDictionary].GetProperty('Keys')).GetValue($Value, $null))
        }
        else {
            foreach ($property in $Value.PSObject.Properties) {
                $property.Name
            }
        }
        foreach ($name in @($names | Sort-Object)) {
            if (-not $this.IncludeField($name)) {
                continue
            }
            $child = if ($Value -is [Collections.IDictionary]) {
                , $Value[$name]
            }
            else {
                , $Value.PSObject.Properties[$name].Value
            }
            $output[[string]$name] = $this.NormalizeValue($child, [string]$name)
        }
        return [pscustomobject]$output
    }
}

function ConvertTo-ADAnalyzerComparableValue {
    param(
        [AllowNull()]$Value,
        [string]$Field = ''

    )

    # Keep the recursive native observations and output cardinality in this command's scope.
    $comparer = [ADAnalyzerAssessmentComparer]::new()
    $kind = $comparer.GetValueKind($Value)
    if ($kind -eq 'Scalar') {
        return $Value
    }
    if ($kind -eq 'Collection') {
        $items = @(
            foreach ($item in $Value) {
                if ($item -is [string] -or $item -is [bool] -or
                    $item -is [long] -or $item -is [double]) {
                    $item
                }
                else {
                    ConvertTo-ADAnalyzerComparableValue $item $Field
                }
            }
        )
        if ($comparer.IsMultiset($Field)) {
            # Preserve native serializer error capture before imposing an ordinal order.
            return , @(
                foreach ($serialized in $comparer.OrderSerializedMultiset(@(
                            $items | ForEach-Object {
                                ConvertTo-Json -InputObject $_ -Depth 100 -Compress
                            } | Sort-Object
                        ))) {
                    $serialized
                }
            )
        }
        return , $items
    }

    $output = [ordered]@{}
    $names = if ($Value -is [Collections.IDictionary]) {
        @(([Collections.IDictionary].GetProperty('Keys')).GetValue($Value, $null))
    }
    else {
        foreach ($property in $Value.PSObject.Properties) {
            $property.Name
        }
    }
    foreach ($name in @($names | Sort-Object)) {
        if (-not $comparer.IncludeField($name)) {
            continue
        }
        if ($Value -is [Collections.IDictionary]) {
            $child = $Value[$name]
        }
        else {
            $child = $Value.PSObject.Properties[$name].Value
        }
        # Common JSON scalars need no normalization. Keep key conversions for other names.
        if ($name -is [string] -and
            ($child -is [string] -or $child -is [bool] -or $child -is [long] -or $child -is [double])) {
            $output[[string]$name] = $child
        }
        else {
            $output[[string]$name] = ConvertTo-ADAnalyzerComparableValue -Value $child -Field ([string]$name)
        }
    }
    return [pscustomobject]$output
}

function Compare-ADAnalyzerAssessment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Reference,
        [Parameter(Mandatory)]$Difference

    )

    $before = Read-ADAnalyzerOperationDocument $Reference
    $after = Read-ADAnalyzerOperationDocument $Difference
    $comparer = [ADAnalyzerAssessmentComparer]::new()
    $oldTarget = [string](Get-ADAnalyzerOperationValue $before @('Target'))
    $newTarget = [string](Get-ADAnalyzerOperationValue $after @('Target'))
    if (-not $comparer.TargetsMatch($oldTarget, $newTarget)) {
        throw 'Cannot compare different directory targets as configuration drift'
    }

    $oldScope = [string](Get-ADAnalyzerOperationValue (Get-ADAnalyzerOperationValue $before @('Context')) @('SearchBase'))
    $newScope = [string](Get-ADAnalyzerOperationValue (Get-ADAnalyzerOperationValue $after @('Context')) @('SearchBase'))
    if (-not $comparer.SearchBasesMatch($oldScope, $newScope)) {
        throw 'Cannot compare different search-base scopes as configuration drift'
    }
    $projector = [ADAnalyzerEvidenceProjector]::new()
    $referenceSid = $comparer.GetRecordedDomainSid($before, $projector)
    $differenceSid = $comparer.GetRecordedDomainSid($after, $projector)
    if (-not $comparer.DirectoryDomainSidsMatch($referenceSid, $differenceSid)) {
        throw 'Cannot compare different recorded directory domain SIDs as configuration drift'
    }

    $maps = @(
        $comparer.NewComparisonIndex()
        $comparer.NewComparisonIndex()
    )
    foreach ($pair in @(@($before, 0), @($after, 1))) {
        $rows = @(Get-ADAnalyzerOperationValue $pair[0] ($comparer.CheckNames()) @())
        foreach ($row in $rows) {
            if ($null -eq $row) {
                continue
            }

            $rule = [string](Get-ADAnalyzerOperationValue $row @('RuleId'))
            if (-not $rule) {
                $legacy = [string](Get-ADAnalyzerOperationValue $row @('Finding'))
                $rule = switch ($legacy) {
                    default {
                        $translated = $comparer.TranslateLegacyRule($legacy)
                        if ($translated) {
                            $translated
                        }
                        else {
                            throw 'A snapshot finding is missing RuleId'
                        }
                    }
                }
            }

            $target = [string](Get-ADAnalyzerOperationValue $row ($comparer.TargetNames()))
            if (-not $target) {
                throw 'A snapshot finding is missing its stable target'
            }
            if ($comparer.UsesNamedHostIdentity($rule)) {
                $evidence = Get-ADAnalyzerOperationValue $row @('Evidence')
                $profileRuleId = Get-ADAnalyzerOperationValue $evidence @('ProfileRuleId')
                if ($null -ne $profileRuleId) {
                    $parts = @()
                    if ($comparer.RequiresRegistryIdentity($rule)) {
                        $path = Get-ADAnalyzerOperationValue $evidence @('RegistryPath')
                        $valueName = Get-ADAnalyzerOperationValue $evidence @('ValueName')
                        if (-not $comparer.HasLiteralRegistryIdentity($path, $valueName)) {
                            throw 'A named host registry snapshot is missing its literal path/value identity'
                        }
                        $parts = @($path, $valueName)
                    }
                    $target = Get-ADAnalyzerHostRuleIdentity -Rule @{
                        Id = $profileRuleId
                    } -Target $target -Parts $parts
                }
            }

            $bucket = $comparer.GetOrCreateBucket($maps[$pair[1]], $rule, $target)
            $null = $bucket.Add((ConvertTo-ADAnalyzerSafeData -InputObject $row))
        }
    }

    $directoryEvidence = @{
        Reference = $before
        Difference = $after
        ReferenceDomainSid = $referenceSid
        DifferenceDomainSid = $differenceSid
    }
    $failureStatuses = $comparer.FailureStatuses()
    $adequateStatuses = $comparer.AdequateStatuses()
    $changes = @(
        foreach ($key in $comparer.GetComparisonKeys($maps[0], $maps[1])) {
            $old = @(
                if ($maps[0].ContainsKey($key)) {
                    $maps[0][$key]
                }
            )
            $new = @(
                if ($maps[1].ContainsKey($key)) {
                    $maps[1][$key]
                }
            )
            $observation = $comparer.ClassifyPresence($maps[0].ContainsKey($key), $maps[1].ContainsKey($key))
            if ($observation.CompareContents) {
                $oldComparable = $comparer.GetComparableChecks($key, $old, $projector)
                $newComparable = $comparer.GetComparableChecks($key, $new, $projector)
                $oldJson = ConvertTo-Json -InputObject (ConvertTo-ADAnalyzerComparableValue $oldComparable) -Depth 100 -Compress
                $newJson = ConvertTo-Json -InputObject (ConvertTo-ADAnalyzerComparableValue $newComparable) -Depth 100 -Compress
                # Inspect Status in command scope to retain native StrictMode error redirection.
                $oldFail = @($old | Where-Object Status -in $failureStatuses).Count -gt 0
                $newFail = @($new | Where-Object Status -in $failureStatuses).Count -gt 0
                $oldGood = @($old | Where-Object Status -in $adequateStatuses).Count -eq $old.Count
                $newGood = @($new | Where-Object Status -in $adequateStatuses).Count -eq $new.Count
                $observation.Change = $comparer.ClassifyStatus(($oldJson -cne $newJson), $oldFail, $newFail, $oldGood, $newGood)
                $comparer.QualifyPasswordExpirationTransition($key, $old, $new, $observation, $projector)
                $comparer.QualifyDirectoryPasswordExpirationResolution(
                    $key, $old, $new, $observation, $directoryEvidence, $projector
                )
                $comparer.QualifyProjectedPolicyTransition(
                    $key, $old, $new, $observation, $maps[0], $maps[1], $projector
                )
            }

            $sample = $comparer.SelectSample($old, $new)
            $target = Get-ADAnalyzerOperationValue $sample ($comparer.TargetNames())
            $comparer.BuildChange($key, $target, $old, $new, $observation)
        }
    )

    $referenceRunId = Get-ADAnalyzerOperationValue $before @('RunId')
    $differenceRunId = Get-ADAnalyzerOperationValue $after @('RunId')
    $referenceRunId = $projector.ProjectIdentityMetadata($referenceRunId)
    $differenceRunId = $projector.ProjectIdentityMetadata($differenceRunId)
    $timestamp = $comparer.CreateTimestamp()
    return $comparer.BuildResult(
        $referenceRunId, $differenceRunId, $timestamp, $changes, $comparer.CountChanges($changes)
    )
}
