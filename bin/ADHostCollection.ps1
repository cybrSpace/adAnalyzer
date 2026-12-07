class ADAnalyzerHostCollectionTiming {
    hidden [uint32] $OperationTimeoutSeconds
    hidden [Diagnostics.Stopwatch] $Clock
    hidden [string] $Phase
    hidden [string] $Operation
    hidden [string] $LocalCleanup = 'NotAttempted'
    hidden [Collections.Generic.List[object]] $TimedOutOperations

    ADAnalyzerHostCollectionTiming([uint32]$OperationTimeoutSeconds) {
        $this.OperationTimeoutSeconds = $OperationTimeoutSeconds
        $this.Clock = [Diagnostics.Stopwatch]::new()
    }

    hidden [void] StartOperation([string]$Phase, [string]$Operation) {
        $this.Phase = $Phase
        $this.Operation = $Operation
        $this.Clock.Restart()
    }

    hidden [void] CompleteOperation() {
        $this.Clock.Reset()
    }

    hidden [bool] IsTimeout([Management.Automation.ErrorRecord]$Failure) {
        if ($Failure.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::OperationTimeout) {
            return $true
        }
        for ($cause = $Failure.Exception; $null -ne $cause; $cause = $cause.InnerException) {
            if ($cause -is [TimeoutException]) {
                return $true
            }
        }
        return $false
    }

    hidden [void] RecordFailure([Management.Automation.ErrorRecord]$Failure) {
        if (-not $this.Clock.IsRunning) {
            return
        }
        $this.Clock.Stop()
        if (-not $this.IsTimeout($Failure)) {
            return
        }
        if ($null -eq $this.TimedOutOperations) {
            $this.TimedOutOperations = [Collections.Generic.List[object]]::new()
        }
        $this.TimedOutOperations.Add([pscustomobject][ordered]@{
                Phase = $this.Phase
                Operation = $this.Operation
                Elapsed = $this.Clock.ElapsedMilliseconds
            })
    }

    hidden [bool] HasTimeouts() {
        return $null -ne $this.TimedOutOperations
    }

    hidden [void] RecordCleanup([bool]$ReportedErrors) {
        $this.LocalCleanup = if ($ReportedErrors) {
            'ReportedFailure'
        }
        else {
            'Completed'
        }
    }

    hidden [void] AddToReport([Collections.Specialized.OrderedDictionary]$Report) {
        if ($this.HasTimeouts()) {
            $Report['CollectionTiming'] = [pscustomobject][ordered]@{
                OperationTimeoutSeconds = $this.OperationTimeoutSeconds
                TimedOutOperations = $this.TimedOutOperations.ToArray()
                LocalCleanup = $this.LocalCleanup
                RemoteSettlement = 'Unknown'
            }
        }
    }
}

class ADAnalyzerHostCollector {
    ADAnalyzerHostCollector() {
    }

    [pscustomobject] Collect([string[]]$ComputerNames) {
        return $this.Collect($ComputerNames, [pscredential]::Empty, 30, $null)
    }

    [pscustomobject] Collect(
        [string[]]$ComputerNames,
        [pscredential]$Credential,
        [uint32]$TimeoutSeconds,
        [hashtable]$Profile
    ) {
        if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 3600) {
            throw [ArgumentOutOfRangeException]::new('TimeoutSeconds')
        }

        $profileType = [type]'ADAnalyzerProfile'
        $configuration = $profileType::new($Profile).ToHashtable()
        $plan = $this.CreatePlan($configuration)
        $hosts = [Collections.Generic.List[object]]::new()
        $errors = [Collections.Generic.List[object]]::new()
        foreach ($computer in $this.SelectComputers($ComputerNames)) {
            $hosts.Add($this.CollectHost($computer, $Credential, $TimeoutSeconds, $plan, $errors))
        }
        return [pscustomobject][ordered]@{
            Hosts = $hosts.ToArray()
            Errors = $errors.ToArray()
        }
    }

    hidden [string[]] SelectComputers([string[]]$ComputerNames) {
        return @($ComputerNames | Where-Object { $_ } | Select-Object -Unique)
    }

    hidden [pscustomobject] CreatePlan([hashtable]$Configuration) {
        $serviceNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $serviceFilters = [Collections.Generic.List[string]]::new()
        foreach ($name in @('Spooler', 'W32Time') + @($Configuration.Host.Services | ForEach-Object Name)) {
            if ($serviceNames.Add($name)) {
                $escaped = $name.Replace('\', '\\').Replace("'", "\'").Replace('"', '\"')
                $serviceFilters.Add("Name='$escaped'")
            }
        }

        $queries = @(
            @{
                Key = 'Services'
                ClassName = 'Win32_Service'
                Filter = ($serviceFilters -join ' OR ')
            },
            @{
                Key = 'OperatingSystem'
                ClassName = 'Win32_OperatingSystem'
            },
            @{
                Key = 'Patches'
                ClassName = 'Win32_QuickFixEngineering'
            },
            @{
                Key = 'Dns'
                ClassName = 'Win32_NetworkAdapterConfiguration'
                Filter = 'IPEnabled=True'
            },
            @{
                Key = 'Smb'
                ClassName = 'MSFT_SmbServerConfiguration'
                Namespace = 'root/Microsoft/Windows/SMB'
            }
        )
        $settings = [Collections.Generic.List[hashtable]]::new()
        $settings.Add(@{
                Path = 'SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
                Name = 'NtpServer'
                Method = 'GetStringValue'
                Type = 1
            })
        $settings.Add(@{
                Path = 'SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
                Name = 'Type'
                Method = 'GetStringValue'
                Type = 1
            })
        $settings.Add(@{
                Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
                Name = 'SMB1'
                Method = 'GetDWORDValue'
                Type = 4
            })
        foreach ($version in @('TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3')) {
            foreach ($side in @('Client', 'Server')) {
                $settings.Add(@{
                        Path = ('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\' + $version + '\' + $side)
                        Name = 'Enabled'
                        Method = 'GetDWORDValue'
                        Type = 4
                    })
            }
        }

        $seenSettings = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($setting in $settings) {
            $null = $seenSettings.Add($setting.Path + [char]0 + $setting.Name)
        }
        foreach ($rule in @($Configuration.Host.RegistryRules)) {
            if ($seenSettings.Add($rule.Key + [char]0 + $rule.ValueName)) {
                $settings.Add(@{
                        Path = $rule.Key
                        Name = $rule.ValueName
                        Type = $rule['Type']
                        Method = $null
                    })
            }
        }
        return [pscustomobject]@{
            Queries = $queries
            RegistrySettings = $settings.ToArray()
        }
    }

    hidden [Collections.Specialized.OrderedDictionary] CreateReport([string]$ComputerName) {
        return [ordered]@{
            ComputerName = $ComputerName
            Status = 'Unknown'
            Services = @()
            OperatingSystem = $null
            Patches = @()
            Dns = @()
            Smb = $null
            Registry = @()
            AuditPolicy = [pscustomobject]@{
                Status = 'Unknown'
                Reason = 'Effective audit policy is not available from this CIM inventory'
            }
            Certificates = [pscustomobject]@{
                Status = 'Unknown'
                Reason = 'Certificate validation requires explicit endpoints and trust policy'
            }
        }
    }

    hidden [hashtable] SessionArguments([string]$ComputerName, [pscredential]$Credential, [uint32]$TimeoutSeconds) {
        $parameters = @{
            ComputerName = $ComputerName
            OperationTimeoutSec = $TimeoutSeconds
            ErrorAction = 'Stop'
        }
        if ($null -ne $Credential -and $Credential -ne [pscredential]::Empty) {
            $parameters.Credential = $Credential
        }
        return $parameters
    }

    hidden [hashtable] QueryArguments([object]$Session, [hashtable]$Query, [uint32]$TimeoutSeconds) {
        $parameters = @{
            CimSession = $Session
            ClassName = $Query.ClassName
            OperationTimeoutSec = $TimeoutSeconds
            ErrorAction = 'Stop'
        }
        if ($Query.ContainsKey('Filter')) {
            $parameters.Filter = $Query.Filter
        }
        if ($Query.ContainsKey('Namespace')) {
            $parameters.Namespace = $Query.Namespace
        }
        return $parameters
    }

    hidden [hashtable] RegistryArguments(
        [object]$Session,
        [hashtable]$Setting,
        [string]$Method,
        [uint32]$TimeoutSeconds
    ) {
        $providerArguments = @{
            hDefKey = [uint32]2147483650
            sSubKeyName = $Setting.Path
        }
        if ($Method -ne 'EnumValues') {
            $providerArguments.sValueName = $Setting.Name
        }
        return @{
            CimSession = $Session
            Namespace = 'root/default'
            ClassName = 'StdRegProv'
            MethodName = $Method
            Arguments = $providerArguments
            OperationTimeoutSec = $TimeoutSeconds
            ErrorAction = 'Stop'
        }
    }

    hidden [hashtable] RegistryMetadataArguments(
        [hashtable]$TypeCache,
        [object]$Session,
        [hashtable]$Setting,
        [uint32]$TimeoutSeconds
    ) {
        if ($TypeCache.ContainsKey($Setting.Path)) {
            return $null
        }
        return $this.RegistryArguments($Session, $Setting, 'EnumValues', $TimeoutSeconds)
    }

    hidden [int] FindRegistryValue([object[]]$Names, [int]$TypeCount, [string]$Name) {
        for ($index = 0; $index -lt $Names.Count; $index++) {
            if ($Names[$index] -ieq $Name -and $index -lt $TypeCount) {
                return $index
            }
        }
        return -1
    }

    hidden [string] RegistryMethod([int]$Type) {
        switch ($Type) {
            1 {
                return 'GetStringValue'
            }
            2 {
                return 'GetExpandedStringValue'
            }
            3 {
                return 'GetBinaryValue'
            }
            4 {
                return 'GetDWORDValue'
            }
            7 {
                return 'GetMultiStringValue'
            }
            11 {
                return 'GetQWORDValue'
            }
        }
        return ''
    }

    hidden [bool] CanUseDeclaredRegistryType([hashtable]$Setting) {
        # StdRegProv can omit the metadata arrays when only the default value exists.
        return $Setting.Name -eq '' -and $null -ne $Setting.Type
    }

    hidden [string] RegistryValueProperty([object]$Type) {
        if ($Type -in 1, 2, 7) {
            return 'sValue'
        }
        return 'uValue'
    }

    hidden [bool] RegistryReturnCodeIs([object]$Value, [uint32]$Expected) {
        if ($Value -isnot [ValueType] -or $Value -is [Enum] -or [type]::GetTypeCode($Value.GetType()) -notin @(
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
        return [decimal]$Value -eq $Expected
    }

    hidden [pscustomobject] RegistryObservation(
        [hashtable]$Setting,
        [object]$Type,
        [object]$Result
    ) {
        $returnCode = Get-ADAnalyzerDirectoryObservationField $Result 'ReturnValue'
        $status = 'Unknown'
        $value = $null
        if ($this.RegistryReturnCodeIs($returnCode, 0)) {
            $property = $this.RegistryValueProperty($Type)
            if ($Type -in 4, 11) {
                # DWORD and QWORD getters return their data separately from the status code.
                $value = Get-ADAnalyzerDirectoryObservationField $Result $property
                if ($null -ne $value) {
                    $status = 'Observed'
                }
            }
            else {
                $value = $Result.$property
                $status = 'Observed'
            }
        }
        return [pscustomobject]@{
            Path = $Setting.Path
            Name = $Setting.Name
            Type = $Type
            Status = $status
            Value = $value
            ReturnValue = $returnCode
        }
    }

    hidden [pscustomobject] RegistryFailure([hashtable]$Setting, [object]$Type, [string]$Message) {
        return [pscustomobject]@{
            Path = $Setting.Path
            Name = $Setting.Name
            Type = $Type
            Status = 'Unknown'
            Value = $null
            Message = $Message
        }
    }

    hidden [pscustomobject] CollectorFailure([string]$Collector, [string]$ComputerName, [string]$Message) {
        return [pscustomobject]@{
            Collector = $Collector
            Target = $ComputerName
            Status = 'Unknown'
            Message = $Message
        }
    }

    hidden [void] RecordCleanupFailures(
        [object]$Errors,
        [string]$ComputerName,
        [Management.Automation.ErrorRecord[]]$CleanupErrors
    ) {
        if ($null -eq $Errors) {
            return
        }

        foreach ($cleanupError in $CleanupErrors) {
            $failure = $this.CollectorFailure('Host.Cleanup', $ComputerName, $cleanupError.Exception.Message)
            [void]$Errors.Add($failure)
        }
    }

    hidden [void] CompleteReport(
        [Collections.Specialized.OrderedDictionary]$Report,
        [object[]]$Registry,
        [bool]$HasErrors
    ) {
        $Report['Registry'] = $Registry
        $Report['Status'] = if ($HasErrors) {
            'Partial'
        }
        else {
            'Observed'
        }
    }

    hidden [pscustomobject] CollectHost(
        [string]$ComputerName,
        [pscredential]$Credential,
        [uint32]$TimeoutSeconds,
        [pscustomobject]$Plan,
        [Collections.Generic.List[object]]$Errors
    ) {
        $session = $null
        $initialErrorCount = $Errors.Count
        $report = $this.CreateReport($ComputerName)
        $timing = [ADAnalyzerHostCollectionTiming]::new($TimeoutSeconds)
        try {
            $arguments = $this.SessionArguments($ComputerName, $Credential, $TimeoutSeconds)
            $timing.StartOperation('Session', 'New-CimSession')
            $session = New-CimSession @arguments
            $timing.CompleteOperation()
            foreach ($query in $Plan.Queries) {
                try {
                    $arguments = $this.QueryArguments($session, $query, $TimeoutSeconds)
                    $timing.StartOperation('Query', $query.ClassName)
                    $report[$query.Key] = @(Get-CimInstance @arguments)
                    $timing.CompleteOperation()
                }
                catch {
                    $timing.RecordFailure($_)
                    $Errors.Add($this.CollectorFailure(('Host.' + $query.Key), $ComputerName, $_.Exception.Message))
                }
            }
            $registry = $this.CollectRegistry($session, $Plan.RegistrySettings, $TimeoutSeconds, $timing)
            $this.CompleteReport($report, $registry, ($Errors.Count -gt $initialErrorCount -or $timing.HasTimeouts()))
        }
        catch {
            $timing.RecordFailure($_)
            $Errors.Add($this.CollectorFailure('Host', $ComputerName, $_.Exception.Message))
        }
        finally {
            if ($null -ne $session) {
                $cleanupErrors = $null
                Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue -ErrorVariable cleanupErrors
                $timing.RecordCleanup([bool]$cleanupErrors)
                if ($cleanupErrors) {
                    $this.RecordCleanupFailures($Errors, $ComputerName, $cleanupErrors)
                }
            }
        }
        $timing.AddToReport($report)
        return [pscustomobject]$report
    }

    hidden [object[]] CollectRegistry([object]$Session, [hashtable[]]$Settings, [uint32]$TimeoutSeconds) {
        $timing = [ADAnalyzerHostCollectionTiming]::new($TimeoutSeconds)
        return $this.CollectRegistry($Session, $Settings, $TimeoutSeconds, $timing)
    }

    hidden [object[]] CollectRegistry(
        [object]$Session,
        [hashtable[]]$Settings,
        [uint32]$TimeoutSeconds,
        [ADAnalyzerHostCollectionTiming]$Timing
    ) {
        $registry = [Collections.Generic.List[object]]::new()
        $typeCache = @{}
        foreach ($setting in $Settings) {
            $type = $setting.Type
            $method = $setting.Method
            try {
                if (-not $method) {
                    $arguments = $this.RegistryMetadataArguments($typeCache, $Session, $setting, $TimeoutSeconds)
                    if ($null -ne $arguments) {
                        $Timing.StartOperation('Registry', 'EnumValues')
                        $typeCache[$setting.Path] = Invoke-CimMethod @arguments
                        $Timing.CompleteOperation()
                    }
                    $metadata = $typeCache[$setting.Path]
                    $metadataCode = Get-ADAnalyzerDirectoryObservationField $metadata 'ReturnValue'
                    if (-not $this.RegistryReturnCodeIs($metadataCode, 0)) {
                        throw 'Registry value type metadata is unavailable'
                    }
                    $names = @($metadata.sNames)
                    $types = @($metadata.Types)
                    $index = $this.FindRegistryValue($names, $types.Count, $setting.Name)
                    if ($index -ge 0) {
                        $type = [int]$types[$index]
                    }
                    elseif (-not $this.CanUseDeclaredRegistryType($setting)) {
                        throw 'Registry value type is unavailable'
                    }
                    $method = $this.RegistryMethod([int]$type)
                    if (-not $method) {
                        throw 'Registry value type is unsupported'
                    }
                }

                $arguments = $this.RegistryArguments($Session, $setting, $method, $TimeoutSeconds)
                $Timing.StartOperation('Registry', $method)
                $value = Invoke-CimMethod @arguments
                $Timing.CompleteOperation()
                $registry.Add($this.RegistryObservation($setting, $type, $value))
            }
            catch {
                $Timing.RecordFailure($_)
                $registry.Add($this.RegistryFailure($setting, $type, $_.Exception.Message))
            }
        }
        return $registry.ToArray()
    }
}

function Get-ADAnalyzerHostData {
    param(
        [string[]]$ComputerNames,
        [pscredential]$Credential = [pscredential]::Empty,
        $Errors,
        [ValidateRange(1, 3600)][uint32]$TimeoutSeconds = 30,
        [hashtable]$Profile

    )
    $configuration = Import-ADAnalyzerProfile -Profile $Profile
    $collector = [ADAnalyzerHostCollector]::new()
    $plan = $collector.CreatePlan($configuration)

    # Keep the native command sites and foreach scope for streaming and diagnostics.
    foreach ($computer in $collector.SelectComputers($ComputerNames)) {
        $session = $null
        $initialErrorCount = $Errors.Count
        $data = $collector.CreateReport($computer)
        $timing = [ADAnalyzerHostCollectionTiming]::new($TimeoutSeconds)
        try {
            $arguments = $collector.SessionArguments($computer, $Credential, $TimeoutSeconds)
            $timing.StartOperation('Session', 'New-CimSession')
            $session = New-CimSession @arguments
            $timing.CompleteOperation()
            foreach ($query in $plan.Queries) {
                try {
                    $splat = $collector.QueryArguments($session, $query, $TimeoutSeconds)
                    $timing.StartOperation('Query', $query.ClassName)
                    $data[$query.Key] = @(Get-CimInstance @splat)
                    $timing.CompleteOperation()
                }
                catch {
                    $timing.RecordFailure($_)
                    $Errors.Add($collector.CollectorFailure(('Host.' + $query.Key), $computer, $_.Exception.Message)) > $null
                }
            }

            $registry = [Collections.Generic.List[object]]::new()
            $typeCache = @{}
            foreach ($setting in $plan.RegistrySettings) {
                $type = $setting.Type
                $method = $setting.Method
                try {
                    if (-not $method) {
                        $splat = $collector.RegistryMetadataArguments($typeCache, $session, $setting, $TimeoutSeconds)
                        if ($null -ne $splat) {
                            $timing.StartOperation('Registry', 'EnumValues')
                            $typeCache[$setting.Path] = Invoke-CimMethod @splat
                            $timing.CompleteOperation()
                        }
                        $metadata = $typeCache[$setting.Path]
                        $metadataCode = Get-ADAnalyzerDirectoryObservationField $metadata 'ReturnValue'
                        if (-not $collector.RegistryReturnCodeIs($metadataCode, 0)) {
                            throw 'Registry value type metadata is unavailable'
                        }
                        $names = @($metadata.sNames)
                        $types = @($metadata.Types)
                        $index = $collector.FindRegistryValue($names, $types.Count, $setting.Name)
                        if ($index -ge 0) {
                            $type = [int]$types[$index]
                        }
                        elseif (-not $collector.CanUseDeclaredRegistryType($setting)) {
                            throw 'Registry value type is unavailable'
                        }
                        $method = $collector.RegistryMethod([int]$type)
                        if (-not $method) {
                            throw 'Registry value type is unsupported'
                        }
                    }

                    $splat = $collector.RegistryArguments($session, $setting, $method, $TimeoutSeconds)
                    $timing.StartOperation('Registry', $method)
                    $value = Invoke-CimMethod @splat
                    $timing.CompleteOperation()
                    $registry.Add($collector.RegistryObservation($setting, $type, $value))
                }
                catch {
                    $timing.RecordFailure($_)
                    $registry.Add($collector.RegistryFailure($setting, $type, $_.Exception.Message))
                }
            }
            $collector.CompleteReport($data, $registry.ToArray(), ($Errors.Count -gt $initialErrorCount -or $timing.HasTimeouts()))
        }
        catch {
            $timing.RecordFailure($_)
            $Errors.Add($collector.CollectorFailure('Host', $computer, $_.Exception.Message)) > $null
        }
        finally {
            if ($null -ne $session) {
                $cleanupErrors = $null
                Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue -ErrorVariable cleanupErrors
                $timing.RecordCleanup([bool]$cleanupErrors)
                if ($cleanupErrors) {
                    $collector.RecordCleanupFailures($Errors, $computer, $cleanupErrors)
                }
            }
        }
        $timing.AddToReport($data)
        [pscustomobject]$data
    }
}
