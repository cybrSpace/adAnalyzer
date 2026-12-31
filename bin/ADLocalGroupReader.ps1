class ADAnalyzerLocalGroupReader {
    ADAnalyzerLocalGroupReader() {
    }

    [object[]] Read([string[]]$ComputerName) {
        return $this.Read($ComputerName, [pscredential]::Empty, $false)
    }

    [object[]] Read([string[]]$ComputerName, [pscredential]$Credential) {
        return $this.Read($ComputerName, $Credential, $false)
    }

    [object[]] Read([string[]]$ComputerName, [pscredential]$Credential, [bool]$IncludeName) {
        $ErrorActionPreference = 'Stop'
        if ($null -eq $ComputerName -or -not $ComputerName.Count) {
            throw 'Specify at least one computer.'
        }

        $computers = [string[]]$ComputerName.Clone()
        foreach ($computer in $computers) {
            if ($this.IsBlankComputer($computer)) {
                throw 'Computer names must be nonempty strings.'
            }
        }

        $framework = $this.LoadFramework()
        $identityType = $framework.IdentityType
        $framework['Sid'] = $identityType::Sid
        $framework['GetEnumerator'] = [Collections.IEnumerable].GetMethod('GetEnumerator')
        $framework['MoveNext'] = [Collections.IEnumerator].GetMethod('MoveNext')
        $framework['Current'] = [Collections.IEnumerator].GetProperty('Current')
        $framework['Dispose'] = [IDisposable].GetMethod('Dispose')

        $rows = [Collections.Generic.List[object]]::new()
        foreach ($computer in $computers) {
            $rows.AddRange($this.ReadHost($computer, $Credential, $IncludeName, $framework))
        }
        return $rows.ToArray()
    }

    # Both readers resolve AccountManagement only after validation. Each read owns
    # its type table, and the caller owns each returned machine context.
    hidden [hashtable] LoadFramework() {
        Add-Type -AssemblyName System.DirectoryServices.AccountManagement -ErrorAction Stop
        $contextType = [type]'System.DirectoryServices.AccountManagement.ContextType'
        return @{
            Machine = $contextType::Machine
            PrincipalContext = [type]'System.DirectoryServices.AccountManagement.PrincipalContext'
            GroupPrincipal = [type]'System.DirectoryServices.AccountManagement.GroupPrincipal'
            IdentityType = [type]'System.DirectoryServices.AccountManagement.IdentityType'
        }
    }

    hidden [object] OpenContext([hashtable]$Framework, [string]$Computer, [pscredential]$Credential) {
        $principalContext = $Framework.PrincipalContext
        if ($this.UsesCredential($Credential)) {
            return $principalContext::new(
                $Framework.Machine, $Computer, $Credential.UserName, $Credential.GetNetworkCredential().Password
            )
        }
        return $principalContext::new($Framework.Machine, $Computer)
    }

    hidden [object[]] ReadHost(
        [string]$Computer,
        [pscredential]$Credential,
        [bool]$IncludeName,
        [hashtable]$Framework
    ) {
        $context = $null
        $group = $null
        $result = $null
        $enumerator = $null
        $failure = $null
        $rows = [Collections.Generic.List[object]]::new()
        $cleanupErrors = [Collections.Generic.List[object]]::new()
        try {
            $context = $this.OpenContext($Framework, $Computer, $Credential)
            $groupPrincipal = $Framework.GroupPrincipal
            $group = $groupPrincipal::FindByIdentity($context, $Framework.Sid, 'S-1-5-32-544')
            if ($null -eq $group) {
                throw 'The local Administrators group was not found.'
            }

            $result = $group.GetMembers($false)
            if ($null -eq $result) {
                throw 'The group membership result is unavailable.'
            }

            $enumerator = $Framework.GetEnumerator.Invoke($result, $null)
            if ($null -eq $enumerator) {
                throw 'The group membership enumerator is unavailable.'
            }

            while ([bool]$Framework.MoveNext.Invoke($enumerator, $null)) {
                $member = $null
                try {
                    $member = $Framework.Current.GetValue($enumerator, $null)
                    if ($null -eq $member) {
                        throw 'A group membership record is unavailable.'
                    }
                    $rows.Add($this.ProjectMember($Computer, $member, $IncludeName))
                }
                finally {
                    if ($null -ne $member) {
                        $this.DisposeResource($Framework.Dispose, $member, $cleanupErrors)
                    }
                }
                if ($cleanupErrors.Count) {
                    break
                }
            }
        }
        catch {
            $failure = $_
        }
        finally {
            if ($enumerator -is [IDisposable]) {
                $this.DisposeResource($Framework.Dispose, $enumerator, $cleanupErrors)
            }
            foreach ($resource in @($result, $group, $context)) {
                if ($null -ne $resource) {
                    $this.DisposeResource($Framework.Dispose, $resource, $cleanupErrors)
                }
            }
        }

        if ($null -ne $failure) {
            $this.RecordCleanup($failure, $cleanupErrors, 0)
            throw $failure
        }
        if ($cleanupErrors.Count) {
            $failure = $cleanupErrors[0]
            $this.RecordCleanup($failure, $cleanupErrors, 1)
            throw $failure
        }
        return $rows.ToArray()
    }

    hidden [object] ProjectMember([string]$Computer, [object]$Member, [bool]$IncludeName) {
        $memberType = $Member.GetType()
        $contextProperty = $memberType.GetProperty('Context')
        $samProperty = $memberType.GetProperty('SamAccountName')
        if ($null -eq $contextProperty -or $null -eq $samProperty) {
            throw 'A required member metadata getter is unavailable.'
        }

        $memberContext = $contextProperty.GetValue($Member, $null)
        $domain = $null
        if ($null -ne $memberContext) {
            $nameProperty = $memberContext.GetType().GetProperty('Name')
            if ($null -eq $nameProperty) {
                throw 'The member context name getter is unavailable.'
            }
            $domain = $nameProperty.GetValue($memberContext, $null)
        }

        $sam = $samProperty.GetValue($Member, $null)
        $row = $this.NewRow($Computer, $domain, $sam)
        if ($IncludeName) {
            $memberNameProperty = $memberType.GetProperty('Name')
            if ($null -eq $memberNameProperty) {
                throw 'The member name getter is unavailable.'
            }
            $memberName = $memberNameProperty.GetValue($Member, $null)
            if ($this.IsMissingMemberName($memberName)) {
                throw 'The member name is unavailable.'
            }
            $row.Name = $memberName
        }
        return [pscustomobject]$row
    }

    hidden [void] DisposeResource(
        [Reflection.MethodInfo]$Dispose,
        [object]$Resource,
        [Collections.Generic.List[object]]$Errors
    ) {
        try {
            $null = $Dispose.Invoke($Resource, $null)
        }
        catch {
            $Errors.Add($_)
        }
    }

    hidden [void] RecordCleanup(
        [Management.Automation.ErrorRecord]$Primary,
        [Collections.Generic.List[object]]$Errors,
        [int]$Start
    ) {
        if ($Start -lt $Errors.Count) {
            $messages = [Collections.Generic.List[object]]::new()
            for ($index = $Start; $index -lt $Errors.Count; $index++) {
                $messages.Add($Errors[$index].Exception.Message)
            }
            $Primary.Exception.Data['ADAnalyzerCleanupErrors'] = $messages.ToArray()
        }
    }

    hidden [bool] IsBlankComputer([string]$Computer) {
        return [string]::IsNullOrWhiteSpace($Computer)
    }

    hidden [bool] UsesCredential([pscredential]$Credential) {
        return $null -ne $Credential -and $Credential -ne [pscredential]::Empty
    }

    hidden [bool] IsMissingMemberName([object]$Name) {
        return [string]::IsNullOrEmpty([string]$Name)
    }

    hidden [Collections.Specialized.OrderedDictionary] NewRow(
        [string]$Computer,
        [object]$Domain,
        [object]$Sam
    ) {
        return [ordered]@{
            Computer = $Computer
            Domain = $Domain
            samaccountname = $Sam
        }
    }
}

class ADAnalyzerPrincipalGroupReader {
    ADAnalyzerPrincipalGroupReader() {
    }

    [object] Read([string]$Computer, [string]$Target) {
        return $this.Read($Computer, $Target, [pscredential]::Empty)
    }

    [object] Read([string]$Computer, [string]$Target, [pscredential]$Credential) {
        $ErrorActionPreference = 'Stop'
        if ($this.MissingTarget($Computer, $Target)) {
            throw 'Specify a computer and group target.'
        }

        $reader = [ADAnalyzerLocalGroupReader]::new()
        $context = $null
        $principal = $null
        $snapshot = $null
        $failure = $null
        $cleanupErrors = [Collections.Generic.List[object]]::new()
        try {
            $framework = $reader.LoadFramework()
            $context = $reader.OpenContext($framework, $Computer, $Credential)
            $groupPrincipal = $framework.GroupPrincipal
            $identityType = $framework.IdentityType
            $principal = $groupPrincipal::FindByIdentity($context, $identityType::SamAccountName, $Target)
            if ($null -eq $principal) {
                throw 'The requested host group was not found.'
            }
            $metadata = @{}
            $principalType = $principal.GetType()
            foreach ($name in $this.MetadataFields()) {
                $property = $principalType.GetProperty($name)
                if ($null -eq $property) {
                    throw 'A required host group metadata getter is unavailable.'
                }
                $metadata[$name] = $property.GetValue($principal, $null)
            }
            $sid = $metadata.Sid
            $sidValue = if ($null -ne $sid) {
                [string]$sid.Value
            }
            else {
                $null
            }
            $snapshot = $this.Snapshot($Computer, $metadata, $sidValue)
        }
        catch {
            $failure = $_
        }
        finally {
            if ($null -ne $principal) {
                try {
                    $principal.Dispose()
                }
                catch {
                    $cleanupErrors.Add($_)
                }
            }
            if ($null -ne $context) {
                try {
                    $context.Dispose()
                }
                catch {
                    $cleanupErrors.Add($_)
                }
            }
        }
        if ($null -ne $failure) {
            $reader.RecordCleanup($failure, $cleanupErrors, 0)
            throw $failure
        }
        if ($cleanupErrors.Count) {
            $failure = $cleanupErrors[0]
            $reader.RecordCleanup($failure, $cleanupErrors, 1)
            throw $failure
        }
        return $snapshot
    }

    hidden [bool] MissingTarget([string]$Computer, [string]$Target) {
        return [string]::IsNullOrWhiteSpace($Computer) -or [string]::IsNullOrWhiteSpace($Target)
    }

    hidden [bool] UsesCredential([pscredential]$Credential) {
        return $null -ne $Credential -and $Credential -ne [pscredential]::Empty
    }

    hidden [string[]] MetadataFields() {
        return @('Name', 'SamAccountName', 'Sid', 'Description')
    }

    hidden [object] Snapshot([string]$Computer, [hashtable]$Metadata, [object]$Sid) {
        return [pscustomobject][ordered]@{
            Computer = $Computer
            Name = $Metadata.Name
            SamAccountName = $Metadata.SamAccountName
            SID = $Sid
            Description = $Metadata.Description
        }
    }

    hidden [void] RecordCleanup([Exception]$Primary, [object[]]$Messages) {
        $Primary.Data['ADAnalyzerCleanupErrors'] = $Messages
    }
}

# Host group readers and worker error formatting share this class-only source.
class ADAnalyzerHostScanState {
    ADAnalyzerHostScanState() {
    }

    [string] Format(
        [object]$Value,
        [Collections.IDictionary]$Rules,
        [object]$Limit,
        [Collections.IDictionary]$State
    ) {
        $message = $null
        $limits = @{
            limit = $Limit
        }
        $categories = [Collections.IDictionary].GetProperty('Keys').GetValue($Rules, $null)
        foreach ($category in $categories) {
            $rule = $Rules[$category]
            if ($this.Matches($Value, $rule['value'])) {
                if ($this.IsAttemptCategory($category) -and $this.RecordAttempt($State, $limits)) {
                    throw 'exceeded invalid attempt limit'
                }
                $message = $rule['msg']
            }
        }
        return $this.Render($Value, $message)
    }

    hidden [bool] Matches([object]$Value, [object]$Patterns) {
        $pattern = '({0})' -f ($Patterns -join '|')
        return [bool]($Value -match $pattern)
    }

    hidden [bool] IsAttemptCategory([string]$Category) {
        return $Category -in 'bad.user', 'locked'
    }

    hidden [bool] RecordAttempt([Collections.IDictionary]$State, [Collections.IDictionary]$Limits) {
        $syncRoot = [Collections.ICollection].GetProperty('SyncRoot').GetValue($State, $null)
        [Threading.Monitor]::Enter($syncRoot)
        try {
            $State['attempt']++
            return $State['attempt'] -ge $Limits['limit']
        }
        finally {
            [Threading.Monitor]::Exit($syncRoot)
        }
    }

    hidden [string] Render([object]$Value, [object]$Message) {
        if ([string]::IsNullOrEmpty($Message)) {
            $Message = '{0} ({1})' -f 'unknown exception', $Value
        }
        return '{0}({1})' -f 'server_exception', $Message
    }
}
