# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'group.privileged.foreign.member'
            'applies' = @{
                'field' = 'privilegedGroup'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'field' = 'foreignSecurityPrincipalMembers.count'
                'op' = 'gt'
                'value' = 0
            }
            'requires' = @('SID', 'domainSid', 'rootDomainSid', 'Get-ADAnalyzerPrivilegedSids', 'Policy.PrivilegedSids', 'members')
            'parameters' = @{
                'Policy.PrivilegedSids' = @()
            }
            'family' = 'Group'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review independent ownership and the membership path with the group owner.'
            'facts' = @('foreignSecurityPrincipalMembers.count', 'privilegedGroup')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'group.privileged.foreign.member'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'group.builtin.operators.members'
            'applies' = @{
                'field' = 'sid'
                'op' = 'in'
                'value' = @('S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')
            }
            'when' = @{
                'field' = 'members.count'
                'op' = 'gt'
                'value' = 0
            }
            'requires' = @('SID', 'members')
            'family' = 'Group'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review independent ownership and the membership path with the group owner.'
            'facts' = @('members.count', 'sid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'group.builtin.operators.members'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'group.nested'
            'applies' = @{
                'field' = 'orgUnit.L0'
                'op' = 'ne'
                'value' = 'Builtin'
            }
            'when' = @{
                'field' = 'memberOf.count'
                'op' = 'gt'
                'value' = 0
            }
            'requires' = @('distinguishedName', 'memberOf')
            'family' = 'Group'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review independent ownership and the membership path with the group owner.'
            'facts' = @('memberOf.count', 'orgUnit.L0')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'group.nested'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'group.empty'
            'applies' = @{
                'field' = 'orgUnit.L0'
                'op' = 'ne'
                'value' = 'Builtin'
            }
            'when' = @{
                'field' = 'members.count'
                'op' = 'eq'
                'value' = 0
            }
            'requires' = @('distinguishedName', 'members')
            'family' = 'Group'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review independent ownership and the membership path with the group owner.'
            'facts' = @('members.count', 'orgUnit.L0')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'group.empty'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'computer.disabled.stale'
            'applies' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $false
            }
            'when' = @{
                'field' = 'days.whenChanged'
                'op' = 'gte'
                'value' = 30
            }
            'requires' = @('enabled', 'whenChanged', 'assessmentTime')
            'family' = 'Computer'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify lifecycle dates, use and dependencies independently. No deletion or disablement follows from this observation.'
            'facts' = @('days.whenChanged', 'enabled')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'computer.disabled.stale'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'computer.inactivity.logon'
            'applies' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.whenCreated'
                        'op' = 'gte'
                        'value' = @{
                            'parameter' = 'Policy.ComputerInactivityDays'
                        }
                    }
                    @{
                        'any' = @(
                            @{
                                'field' = 'days.lastlogon'
                                'op' = 'gte'
                                'value' = @{
                                    'parameter' = 'Policy.ComputerInactivityDays'
                                }
                            }
                            @{
                                'field' = 'range.lastlogon'
                                'op' = 'eq'
                                'value' = 'never'
                            }
                        )
                    }
                )
            }
            'requires' = @('enabled', 'whenCreated', 'lastLogonDate', 'assessmentTime')
            'parameters' = @{
                'Policy.ComputerInactivityDays' = 60
            }
            'family' = 'Computer'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify lifecycle dates, use and dependencies independently. No deletion or disablement follows from this observation.'
            'facts' = @('days.lastlogon', 'days.whenCreated', 'enabled', 'range.lastlogon')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'computer.inactivity.logon'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'computer.inactivity.password'
            'applies' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.whenCreated'
                        'op' = 'gte'
                        'value' = @{
                            'parameter' = 'Policy.ComputerInactivityDays'
                        }
                    }
                    @{
                        'any' = @(
                            @{
                                'field' = 'days.pwdLastSet'
                                'op' = 'gte'
                                'value' = @{
                                    'parameter' = 'Policy.ComputerInactivityDays'
                                }
                            }
                            @{
                                'field' = 'range.pwdLastSet'
                                'op' = 'eq'
                                'value' = 'never'
                            }
                        )
                    }
                )
            }
            'requires' = @('enabled', 'whenCreated', 'passwordLastSet', 'assessmentTime')
            'parameters' = @{
                'Policy.ComputerInactivityDays' = 60
            }
            'family' = 'Computer'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify lifecycle dates, use and dependencies independently. No deletion or disablement follows from this observation.'
            'facts' = @('days.pwdLastSet', 'days.whenCreated', 'enabled', 'range.pwdLastSet')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'computer.inactivity.password'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'computer.os.lifecycle'
            'applies' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'field' = 'operatingSystem.empty'
                'op' = 'eq'
                'value' = $false
            }
            'requires' = @('enabled', 'operatingSystem')
            'family' = 'Computer'
            'severity' = 'Unknown'
            'kind' = 'evidenceGap'
            'guidance' = 'Obtain a versioned product and build lifecycle reference. Keep the verdict Unknown.'
            'facts' = @('enabled', 'operatingSystem.empty')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'computer.os.lifecycle'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.report.unreadable'
            'applies' = $true
            'when' = @{
                'field' = 'readErrorPresent'
                'op' = 'eq'
                'value' = $true
            }
            'requires' = @('GPO identity', 'qualified read disposition', 'sanitized diagnostic code')
            'family' = 'GroupPolicy'
            'severity' = 'Error'
            'kind' = 'collectionDiagnostic'
            'guidance' = 'Check the admitted policy source and reader coverage before requesting a new authorized observation.'
            'facts' = @('readErrorPresent')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.report.unreadable'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.setting.invalid'
            'applies' = $true
            'when' = @{
                'field' = 'property.setting.valid'
                'op' = 'eq'
                'value' = $false
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid')
            'family' = 'GroupPolicySetting'
            'severity' = 'Validate'
            'kind' = 'validationDiagnostic'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('property.setting.valid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.setting.invalid'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.setting.secret'
            'applies' = @{
                'field' = 'property.setting.valid'
                'op' = 'ne'
                'value' = $false
            }
            'when' = @{
                'field' = 'property.setting.secretPresent'
                'op' = 'eq'
                'value' = $true
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent')
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Refer the presence indicator to the authorized policy owner. Keep sensitive content out of findings.'
            'facts' = @('property.setting.secretPresent', 'property.setting.valid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.setting.secret'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.account.password.maximum.age'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'Account'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'MaximumPasswordAge'
                    }
                    @{
                        'field' = 'property.setting.valid'
                        'op' = 'ne'
                        'value' = $false
                    }
                    @{
                        'field' = 'property.setting.secretPresent'
                        'op' = 'eq'
                        'value' = $null
                    }
                )
            }
            'when' = @{
                'any' = @(
                    @{
                        'all' = @(
                            @{
                                'field' = 'property.setting.value'
                                'op' = 'eq'
                                'value' = -1
                            }
                            @{
                                'field' = 'Policy.AllowPasswordNeverExpires'
                                'op' = 'eq'
                                'value' = $false
                            }
                        )
                    }
                    @{
                        'field' = 'property.setting.value'
                        'op' = 'gt'
                        'value' = @{
                            'parameter' = 'Policy.MaximumPasswordAgeDays'
                        }
                    }
                )
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (age in days)')
            'parameters' = @{
                'Policy.AllowPasswordNeverExpires' = $false
                'Policy.MaximumPasswordAgeDays' = 90
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.account.password.maximum.age'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.account.password.minimum.age'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'Account'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'MinimumPasswordAge'
                    }
                    @{
                        'field' = 'property.setting.valid'
                        'op' = 'ne'
                        'value' = $false
                    }
                    @{
                        'field' = 'property.setting.secretPresent'
                        'op' = 'eq'
                        'value' = $null
                    }
                )
            }
            'when' = @{
                'field' = 'property.setting.value'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'Policy.MinimumPasswordAgeDays'
                }
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (age in days)')
            'parameters' = @{
                'Policy.MinimumPasswordAgeDays' = 1
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.account.password.minimum.age'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.account.password.minimum.length'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'Account'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'MinimumPasswordLength'
                    }
                    @{
                        'field' = 'property.setting.valid'
                        'op' = 'ne'
                        'value' = $false
                    }
                    @{
                        'field' = 'property.setting.secretPresent'
                        'op' = 'eq'
                        'value' = $null
                    }
                )
            }
            'when' = @{
                'field' = 'property.setting.value'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'Policy.MinimumPasswordLength'
                }
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (length in characters)')
            'parameters' = @{
                'Policy.MinimumPasswordLength' = 12
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.account.password.minimum.length'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'unit' = 'characters'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.account.password.complexity'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'Account'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'PasswordComplexity'
                    }
                    @{
                        'field' = 'property.setting.valid'
                        'op' = 'ne'
                        'value' = $false
                    }
                    @{
                        'field' = 'property.setting.secretPresent'
                        'op' = 'eq'
                        'value' = $null
                    }
                )
            }
            'when' = @{
                'field' = 'property.setting.value'
                'op' = 'eq'
                'value' = $false
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (Boolean)')
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.account.password.complexity'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.account.password.history'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'Account'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'PasswordHistorySize'
                    }
                    @{
                        'field' = 'property.setting.valid'
                        'op' = 'ne'
                        'value' = $false
                    }
                    @{
                        'field' = 'property.setting.secretPresent'
                        'op' = 'eq'
                        'value' = $null
                    }
                )
            }
            'when' = @{
                'field' = 'property.setting.value'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'Policy.PasswordHistorySize'
                }
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (history count)')
            'parameters' = @{
                'Policy.PasswordHistorySize' = 10
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.account.password.history'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'unit' = 'previous passwords'
            'catalog' = 'ADEnvironment'
        }
    )
}
