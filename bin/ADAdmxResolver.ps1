class ADAnalyzerAdmxResolver {
    ADAnalyzerAdmxResolver() {
    }

    [pscustomobject] ReadValue([Xml.XmlNode]$Node) {
        if (-not $Node) {
            return [pscustomobject]@{
                Valid = $false
                Value = $null
                Deleted = $false
            }
        }
        $value = $Node.SelectSingleNode('./*[1]')
        if (-not $value) {
            return [pscustomobject]@{
                Valid = $false
                Value = $null
                Deleted = $false
            }
        }
        switch ($value.PSBase.LocalName) {
            'decimal' {
                $n = (New-ADAnalyzerPolicyValueSemantics).ParseNumber((Get-ADAnalyzerXmlAttribute $value value))
                return [pscustomobject]@{
                    Valid = $n.Valid
                    Value = $n.Value
                    Deleted = $false
                }
            }
            'longDecimal' {
                $n = (New-ADAnalyzerPolicyValueSemantics).ParseNumber((Get-ADAnalyzerXmlAttribute $value value))
                return [pscustomobject]@{
                    Valid = $n.Valid
                    Value = $n.Value
                    Deleted = $false
                }
            }
            'string' {
                return [pscustomobject]@{
                    Valid = $true
                    Value = $value.PSBase.InnerText
                    Deleted = $false
                }
            }
            'delete' {
                return [pscustomobject]@{
                    Valid = $true
                    Value = $null
                    Deleted = $true
                }
            }
        }
        return [pscustomobject]@{
            Valid = $false
            Value = $null
            Deleted = $false
        }
    }

    [object[]] Resolve([object[]]$RegistrySettings) {
        return $this.Resolve($RegistrySettings, '', 'en-US')
    }

    [object[]] Resolve([object[]]$RegistrySettings, [string]$TemplatePath) {
        return $this.Resolve($RegistrySettings, $TemplatePath, 'en-US')
    }

    [object[]] Resolve([object[]]$RegistrySettings, [string]$TemplatePath, [string]$Language) {
        if ($null -eq $RegistrySettings -or $RegistrySettings -contains $null) {
            throw [ArgumentException]::new('Registry records must be supplied and cannot contain null entries.', 'RegistrySettings')
        }

        $catalogue = $this.LoadCatalogue($TemplatePath, $Language)
        $keyLookup = $this.NewKeyLookup($RegistrySettings.Length, $catalogue)
        $results = [Collections.Generic.List[object]]::new()
        foreach ($row in $RegistrySettings) {
            $selection = $this.SelectResolution(@{
                    Record = $row
                    KeyLookup = $keyLookup
                }, $catalogue)
            if ($null -ne $selection.PresenceRecord) {
                $results.Add($selection.PresenceRecord)
                continue
            }

            $results.Add($this.BuildRecord(@{
                Scope = $row.Scope
                Hive = $row.Hive
                Key = $row.Key
                ValueName = $row.ValueName
                Type = $row.Type
                Value = $row.Value
                RawData = $(if (Test-ADAnalyzerAdmxOptionalField $row RawData) {
                    , $row.RawData
                }
                else {
                    $null
                })
                Source = $row.Source
                KeyOnly = $(if (Test-ADAnalyzerAdmxOptionalField $row KeyOnly) {
                    , $row.KeyOnly
                }
                else {
                    $null
                })
                DeletionDirective = $(if (Test-ADAnalyzerAdmxOptionalField $row DeletionDirective) {
                    , $row.DeletionDirective
                }
                else {
                    $null
                })
                Deleted = $(if (Test-ADAnalyzerAdmxOptionalField $row Deleted) {
                    , $row.Deleted
                }
                else {
                    $null
                })
            }, $selection))
        }
        return $results.ToArray()
    }

    hidden [hashtable] LoadCatalogue([string]$TemplatePath, [string]$Language) {
        $templateMissing = -not $TemplatePath -or -not (Test-Path -LiteralPath $TemplatePath -PathType Container)
        $files = @()
        if (-not $templateMissing) {
            $files = @(Get-ChildItem -LiteralPath $TemplatePath -Filter '*.admx' -File -ErrorAction Stop)
        }
        return $this.BuildCatalogue($TemplatePath, $Language, $templateMissing, $files)
    }

    hidden [string] ReadCatalogueAttribute([Xml.XmlNode]$Node, [string]$Name, [string]$Default) {
        if ($Node) {
            # Preserve the first case-insensitive local-name match, even when namespaces differ.
            $attributes = $Node.PSBase.Attributes
            for ($index = 0; $index -lt $attributes.Count; $index++) {
                $attribute = $attributes[$index]
                if ($attribute.PSBase.LocalName -ieq $Name) {
                    return $attribute.PSBase.Value
                }
            }
        }
        return $Default
    }

    hidden [hashtable] BuildCatalogue(
        [string]$TemplatePath,
        [string]$Language,
        [bool]$TemplateMissing,
        [object[]]$Files
    ) {
        # Build in template order and materialize the array once for catalogue consumers.
        $definitions = [Collections.Generic.List[object]]::new()
        $errors = @()
        $unresolvedDefinition = @{
            Common = @{
                PolicyId = $null
                PolicyNamespace = $null
                DisplayName = $null
            }
            Kind = $null
            ElementId = $null
        }
        if (-not $TemplateMissing) {
            foreach ($file in $Files) {
                try {
                    $xml = Read-AnalyzerPolicyXml $file.FullName
                    $resources = @{}
                    $resourceFileMissing = $false
                    $resourcePath = Join-Path (Join-Path $TemplatePath $Language) ($file.BaseName + '.adml')
                    if (Test-Path -LiteralPath $resourcePath -PathType Leaf) {
                        $adml = Read-AnalyzerPolicyXml $resourcePath
                        foreach ($resource in @($adml.SelectNodes('//*[local-name()="stringTable"]/*[local-name()="string"]'))) {
                            $resources[($this.ReadCatalogueAttribute($resource, 'id', ''))] = $resource.PSBase.InnerText
                        }
                    }
                    else {
                        $resourceFileMissing = $true
                    }
                    $namespace = $this.ReadCatalogueAttribute(
                        $xml.SelectSingleNode('//*[local-name()="policyNamespaces"]/*[local-name()="target"]'),
                        'namespace',
                        ''
                    )
                    foreach ($policy in @($xml.SelectNodes('//*[local-name()="policies"]/*[local-name()="policy"]'))) {
                        $languageMissing = $resourceFileMissing
                        $key = $this.ReadCatalogueAttribute($policy, 'key', '')
                        $valueName = $this.ReadCatalogueAttribute($policy, 'valueName', '')
                        $name = $this.ReadCatalogueAttribute($policy, 'name', '')
                        $display = $this.ReadCatalogueAttribute($policy, 'displayName', '')
                        if ($display -match '^\$\(string\.(.+)\)$') {
                            if ($resources.ContainsKey($Matches[1])) {
                                $display = $resources[$Matches[1]]
                            }
                            else {
                                $languageMissing = $true
                                $display = $name
                            }
                        }
                        $common = @{
                            PolicyId = $name
                            PolicyNamespace = $namespace
                            DisplayName = $display
                            Class = $this.ReadCatalogueAttribute($policy, 'class', '')
                            Template = $file.Name
                            LanguageMissing = $languageMissing
                            Resources = $resources
                        }
                        if ($valueName) {
                            $definitions.Add([pscustomobject]@{
                                    Common = $common
                                    Kind = 'Policy'
                                    Key = $key
                                    ValueName = $valueName
                                    ElementId = $null
                                    Node = $policy
                                })
                        }
                        foreach ($element in @($policy.SelectNodes('./*[local-name()="elements"]/*'))) {
                            $elementKey = $this.ReadCatalogueAttribute($element, 'key', $key)
                            $elementName = $this.ReadCatalogueAttribute($element, 'valueName', '')
                            $definitions.Add([pscustomobject]@{
                                    Common = $common
                                    Kind = $element.PSBase.LocalName
                                    Key = $elementKey
                                    ValueName = $elementName
                                    ElementId = $this.ReadCatalogueAttribute($element, 'id', '')
                                    Node = $element
                                })
                        }
                        foreach ($list in @($policy.SelectNodes('./*[local-name()="enabledList" or local-name()="disabledList"]'))) {
                            foreach ($item in @($list.SelectNodes('./*[local-name()="item"]'))) {
                                $definitions.Add([pscustomobject]@{
                                        Common = $common
                                        Kind = 'PolicyValueList'
                                        Key = $this.ReadCatalogueAttribute($item, 'key', $key)
                                        ValueName = $this.ReadCatalogueAttribute($item, 'valueName', '')
                                        ElementId = $null
                                        Node = $item
                                    })
                            }
                        }
                    }
                }
                catch {
                    $errors += $file.Name
                }
            }
        }
        return @{
            Definitions = $definitions.ToArray()
            Errors = $errors
            TemplateMissing = $TemplateMissing
            UnresolvedDefinition = $unresolvedDefinition
        }
    }

    hidden [hashtable] NewKeyLookup([int]$RecordCount, [hashtable]$Catalogue) {
        # A small batch does less work by scanning directly.
        if ($RecordCount -ge 8 -and $null -ne $Catalogue -and
            $Catalogue['Definitions'] -is [object[]] -and $Catalogue['Definitions'].Length -ge 128) {
            return @{}
        }
        return $null
    }

    hidden [object] BuildKeyIndex([object[]]$Definitions) {
        $index = [Collections.Generic.Dictionary[string, Collections.Generic.List[object]]]::new(
            [StringComparer]::InvariantCultureIgnoreCase
        )
        foreach ($definition in $Definitions) {
            if ($definition -isnot [System.Management.Automation.PSCustomObject]) {
                return $null
            }
            $fields = $definition.PSObject.Properties
            $key = $fields['Key']
            $common = $fields['Common']
            if ($key -isnot [System.Management.Automation.PSNoteProperty] -or $key.Value -isnot [string] -or
                $common -isnot [System.Management.Automation.PSNoteProperty] -or $common.Value -isnot [hashtable] -or
                $common.Value['Class'] -isnot [string]) {
                return $null
            }

            $bucket = $null
            if (-not $index.TryGetValue($key.Value, [ref]$bucket)) {
                $bucket = [Collections.Generic.List[object]]::new()
                $index.Add($key.Value, $bucket)
            }
            $bucket.Add($definition)
        }
        return $index
    }

    hidden [object] GetKeyCandidates([object]$Row, [object[]]$Definitions, [hashtable]$Lookup) {
        if ($Row -isnot [System.Management.Automation.PSCustomObject]) {
            return $Definitions
        }

        # Inspect metadata before reading a value. A getter can mutate another
        # field between comparisons, so dynamic or adapted rows still scan.
        $fields = $Row.PSObject.Properties
        $key = $fields['Key']
        $name = $fields['ValueName']
        $hive = $fields['Hive']
        if ($key -isnot [System.Management.Automation.PSNoteProperty] -or $key.Value -isnot [string] -or
            $name -isnot [System.Management.Automation.PSNoteProperty] -or $name.Value -isnot [string] -or
            $hive -isnot [System.Management.Automation.PSNoteProperty] -or $hive.Value -isnot [string]) {
            return $Definitions
        }

        if (-not $Lookup.ContainsKey('ByKey')) {
            $Lookup['ByKey'] = $this.BuildKeyIndex($Definitions)
        }
        $index = $Lookup['ByKey']
        if ($null -eq $index) {
            return $Definitions
        }

        $bucket = $null
        if ($index.TryGetValue($key.Value, [ref]$bucket)) {
            return $bucket
        }
        return @()
    }

    hidden [hashtable] SelectResolution([hashtable]$InputFrame, [hashtable]$Catalogue) {
        $row = $InputFrame.Record
        $definitions = $Catalogue.Definitions
        $errors = $Catalogue.Errors
        $templateMissing = $Catalogue.TemplateMissing
        $unresolvedDefinition = $Catalogue.UnresolvedDefinition

        if (Test-ADAnalyzerSecretName $row.ValueName) {
            $safe = ConvertTo-ADAnalyzerSecretRecord $row
            $safe | Add-Member NoteProperty MetadataStatus 'PresenceOnly' -Force
            $safe | Add-Member NoteProperty State 'Unknown' -Force
            return @{
                PresenceRecord = $safe
            }
        }
        $class = if ($row.Hive -ieq 'HKCU') {
            'User'
        }
        else {
            'Machine'
        }
        $keyLookup = $InputFrame['KeyLookup']
        if ($null -ne $keyLookup) {
            $definitions = $this.GetKeyCandidates($row, $definitions, $keyLookup)
        }
        $matches = @($definitions | Where-Object { $_.Common.Class -in $class,
                'Both' -and
                $_.Key -ieq $row.Key -and
                ($_.ValueName -ieq $row.ValueName -or
                ($_.Kind -eq 'list' -and
                ([string]$row.ValueName).StartsWith((Get-ADAnalyzerXmlAttribute $_.Node valuePrefix),
                    [StringComparison]::OrdinalIgnoreCase))) })
        $status = if ($templateMissing) {
            'TemplateNotFound'
        }
        elseif (-not $matches.Count -and $errors.Count) {
            'InvalidTemplate'
        }
        elseif (-not $matches.Count) {
            'NoMatch'
        }
        elseif ($matches.Count -gt 1) {
            'Ambiguous'
        }
        else {
            'Resolved'
        }
        $definition = $null
        $state = 'Unknown'
        $options = @()
        if ($matches.Count -eq 1) {
            $definition = $matches[0]
            if ($definition.Common.LanguageMissing) {
                $status = 'LanguageResourceMissing'
            }
            switch ($definition.Kind) {
                'Policy' {
                    foreach ($pair in @(@('enabledValue', 'Enabled'), @('disabledValue', 'Disabled'))) {
                        $value = $this.ReadValue($definition.Node.SelectSingleNode('./*[local-name()="' + $pair[0] + '"]'))
                        if ($value.Valid -and
                            (($value.Deleted -and
                                (Test-ADAnalyzerAdmxOptionalField $row Deleted) -and
                                $row.Deleted) -or
                            (-not $value.Deleted -and
                            $row.Value -eq $value.Value))) {
                            $state = $pair[1]
                        }
                    }
                }
                'boolean' {
                    foreach ($pair in @(@('trueValue', 'True'), @('falseValue', 'False'))) {
                        $value = $this.ReadValue($definition.Node.SelectSingleNode('./*[local-name()="' + $pair[0] + '"]'))
                        if ($value.Valid -and $row.Value -eq $value.Value) {
                            $state = $pair[1]
                        }
                    }
                }
                'enum' {
                    foreach ($item in @($definition.Node.SelectNodes('./*[local-name()="item"]'))) {
                        $value = $this.ReadValue($item.SelectSingleNode('./*[local-name()="value"]'))
                        $label = Get-ADAnalyzerXmlAttribute $item displayName
                        if ($label -match '^\$\(string\.(.+)\)$') {
                            if ($definition.Common.Resources.ContainsKey($Matches[1])) {
                                $label = $definition.Common.Resources[$Matches[1]]
                            }
                            else {
                                $status = 'LanguageResourceMissing'
                            }
                        }
                        $options += [pscustomobject]@{
                            Label = $label
                            Value = $value.Value
                        }
                        if ($value.Valid -and $row.Value -eq $value.Value) {
                            $state = 'Configured'
                        }
                    }
                }
                'list' {
                    $state = 'Configured'
                }
                'PolicyValueList' {
                    $state = 'Unknown'
                }
                default {
                    $status = 'UnsupportedDefinition'
                }
            }
        }
        $reportDefinition = $definition
        if ($null -eq $reportDefinition) {
            $reportDefinition = $unresolvedDefinition
        }
        return @{
            PresenceRecord = $null
            Status = $status
            State = $state
            Definition = $reportDefinition
            Options = $options
            Errors = $errors
        }
    }

    hidden [pscustomobject] BuildRecord([hashtable]$Raw, [hashtable]$Selection) {
        $state = $Selection.State
        # Replay still identifies the list definition after a named deletion.
        if ($Selection.Definition.Kind -eq 'list' -and $Raw.Deleted -is [bool] -and $Raw.Deleted) {
            $state = 'Unknown'
        }
        return [pscustomobject]@{
            Scope = $Raw.Scope
            Hive = $Raw.Hive
            Key = $Raw.Key
            ValueName = $Raw.ValueName
            Type = $Raw.Type
            Value = $Raw.Value
            RawData = $Raw.RawData
            Source = $Raw.Source
            KeyOnly = $Raw.KeyOnly
            DeletionDirective = $Raw.DeletionDirective
            Deleted = $Raw.Deleted
            MetadataStatus = $Selection.Status
            State = $state
            PolicyId = $Selection.Definition.Common.PolicyId
            PolicyNamespace = $Selection.Definition.Common.PolicyNamespace
            DisplayName = $Selection.Definition.Common.DisplayName
            DefinitionType = $Selection.Definition.Kind
            ElementId = $Selection.Definition.ElementId
            Options = $Selection.Options
            TemplateErrors = $Selection.Errors
        }
    }
}

function Get-ADAnalyzerAdmxValue {
    param([Xml.XmlNode]$Node)
    return [ADAnalyzerAdmxResolver]::new().ReadValue($Node)
}

function Test-ADAnalyzerAdmxOptionalField {
    param(
        $Record,
        [string]$Name
    )
    if ($Record -is [Collections.IDictionary]) {
        $type = $Record.GetType()
        $isGenericDictionary = $type.IsGenericType -and
            $type.GetGenericTypeDefinition() -eq [Collections.Generic.Dictionary[string, object]].GetGenericTypeDefinition()
        if ($type -notin [hashtable], [Collections.Specialized.OrderedDictionary] -and
            -not $isGenericDictionary) {
            # Let PowerShell perform the only lookup on custom dictionary implementations.
            return $true
        }
        if (([Collections.IDictionary]$Record).Contains($Name)) {
            return $true
        }
    }
    elseif ($Record -is [Collections.IEnumerable] -and $Record -isnot [string]) {
        # Let PowerShell enumerate members of collection-shaped records.
        return $true
    }
    return $null -ne $Record.PSObject.Properties[$Name]
}

function Resolve-ADAnalyzerRegistryPolicy {
    <# .SYNOPSIS Adds optional offline ADMX/ADML metadata while preserving raw policy records.
       .DESCRIPTION Supports policy enabled/disabled values and boolean, enum and list elements.
       Complex multi-key definitions retain explicit Unknown state; no template is required for parsing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$RegistrySettings,
        [string]$TemplatePath,
        [string]$Language = 'en-US'

    )
    $resolver = [ADAnalyzerAdmxResolver]::new()
    $templateMissing = -not $TemplatePath -or -not (Test-Path -LiteralPath $TemplatePath -PathType Container)
    $files = @()
    if (-not $templateMissing) {
        $files = @(Get-ChildItem -LiteralPath $TemplatePath -Filter '*.admx' -File -ErrorAction Stop)
    }
    $catalogue = $null
    $catalogue = $resolver.BuildCatalogue($TemplatePath, $Language, $templateMissing, $files)
    if ($null -eq $catalogue) {
        return
    }

    $keyLookup = $resolver.NewKeyLookup($RegistrySettings.Length, $catalogue)
    foreach ($row in @($RegistrySettings)) {
        $selection = $null
        $selection = $resolver.SelectResolution(@{
                Record = $row
                KeyLookup = $keyLookup
            }, $catalogue)
        if ($null -eq $selection) {
            continue
        }
        if ($null -ne $selection.PresenceRecord) {
            $selection.PresenceRecord
            continue
        }

        # Observe source properties in their original native row scope.
        $resolver.BuildRecord(@{
            Scope = $row.Scope
            Hive = $row.Hive
            Key = $row.Key
            ValueName = $row.ValueName
            Type = $row.Type
            Value = $row.Value
            RawData = $(if (Test-ADAnalyzerAdmxOptionalField $row RawData) {
                , $row.RawData
            }
            else {
                $null
            })
            Source = $row.Source
            KeyOnly = $(if (Test-ADAnalyzerAdmxOptionalField $row KeyOnly) {
                , $row.KeyOnly
            }
            else {
                $null
            })
            DeletionDirective = $(if (Test-ADAnalyzerAdmxOptionalField $row DeletionDirective) {
                , $row.DeletionDirective
            }
            else {
                $null
            })
            Deleted = $(if (Test-ADAnalyzerAdmxOptionalField $row Deleted) {
                , $row.Deleted
            }
            else {
                $null
            })
        }, $selection)
    }
}
