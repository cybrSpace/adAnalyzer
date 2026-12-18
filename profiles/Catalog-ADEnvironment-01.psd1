# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'policy.setting.invalid'
            'applies' = $true
            'when' = @{
                'field' = 'property.setting.valid'
                'op' = 'eq'
                'value' = $false
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid')
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Validate'
            'kind' = 'validationDiagnostic'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'enabled' = $true
            'facts' = @('property.setting.valid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.setting.invalid'
            'each' = @('policyIdentity', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'policy.setting.secret'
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
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Refer the presence indicator to the authorized policy owner. Keep sensitive content out of findings.'
            'enabled' = $true
            'facts' = @('property.setting.secretPresent', 'property.setting.valid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.setting.secret'
            'each' = @('policyIdentity', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'policy.lockout.threshold'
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
                        'value' = 'LockoutBadCount'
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
                'all' = @(
                    @{
                        'field' = 'Policy.LockoutThreshold'
                        'op' = 'gt'
                        'value' = 0
                    }
                    @{
                        'any' = @(
                            @{
                                'field' = 'property.setting.value'
                                'op' = 'eq'
                                'value' = 0
                            }
                            @{
                                'field' = 'property.setting.value'
                                'op' = 'gt'
                                'value' = @{
                                    'parameter' = 'Policy.LockoutThreshold'
                                }
                            }
                        )
                    }
                )
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (attempt count)')
            'parameters' = @{
                'Policy.LockoutThreshold' = 6
            }
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'enabled' = $true
            'disabledWhen' = @{
                'field' = 'Policy.LockoutThreshold'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.lockout.threshold'
            'each' = @('policyIdentity', 'settingPosition')
            'unit' = 'failed attempts'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'policy.lockout.duration'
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
                        'value' = 'LockoutDuration'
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
                'all' = @(
                    @{
                        'field' = 'property.setting.value'
                        'op' = 'ne'
                        'value' = -1
                    }
                    @{
                        'field' = 'property.setting.value'
                        'op' = 'lt'
                        'value' = @{
                            'parameter' = 'Policy.LockoutDurationMinutes'
                        }
                    }
                )
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (duration in minutes)')
            'parameters' = @{
                'Policy.LockoutDurationMinutes' = 30
            }
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'enabled' = $true
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.lockout.duration'
            'each' = @('policyIdentity', 'settingPosition')
            'unit' = 'minutes with named sentinel where applicable'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'policy.lockout.reset'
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
                        'value' = 'ResetLockoutCount'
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
                    'parameter' = 'Policy.ResetLockoutMinutes'
                }
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (reset interval in minutes)')
            'parameters' = @{
                'Policy.ResetLockoutMinutes' = 30
            }
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'enabled' = $true
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.lockout.reset'
            'each' = @('policyIdentity', 'settingPosition')
            'unit' = 'minutes with named sentinel where applicable'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'policy.password.reversible'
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
                        'value' = 'ClearTextPassword'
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
                'value' = $true
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (Boolean)')
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'enabled' = $true
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.password.reversible'
            'each' = @('policyIdentity', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'policy.password.maximum.age'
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
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'enabled' = $true
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.password.maximum.age'
            'each' = @('policyIdentity', 'settingPosition')
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'policy.password.minimum.age'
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
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'enabled' = $true
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.password.minimum.age'
            'each' = @('policyIdentity', 'settingPosition')
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'policy.password.minimum.length'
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
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'enabled' = $true
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.password.minimum.length'
            'each' = @('policyIdentity', 'settingPosition')
            'unit' = 'characters'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'policy.password.history'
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
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'enabled' = $true
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.password.history'
            'each' = @('policyIdentity', 'settingPosition')
            'unit' = 'previous passwords'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'policy.password.complexity'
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
            'family' = 'StoredAccountPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'enabled' = $true
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'configuredCheckId' = 'policy.password.complexity'
            'each' = @('policyIdentity', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.disabled.stale'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'enabled'
                        'op' = 'eq'
                        'value' = $false
                    }
                    @{
                        'field' = 'wellKnownSid'
                        'op' = 'eq'
                        'value' = $false
                    }
                )
            }
            'when' = @{
                'field' = 'days.whenChanged'
                'op' = 'gte'
                'value' = 30
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime')
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify lifecycle dates, use and dependencies independently. No deletion or disablement follows from this observation.'
            'facts' = @('days.whenChanged', 'enabled', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.disabled.stale'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.personal.expiration.remaining.1'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'enabled'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'acctType'
                        'op' = 'eq'
                        'value' = 'personal'
                    }
                    @{
                        'field' = 'Policy.UserPasswordAgeDays'
                        'op' = 'gt'
                        'value' = 0
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.pwdLastSet'
                        'op' = 'gte'
                        'value' = 0
                    }
                    @{
                        'field' = 'personalRemainingDays'
                        'op' = 'eq'
                        'value' = 1
                    }
                )
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordLastSet', 'assessmentTime')
            'parameters' = @{
                'Policy.UserPasswordAgeDays' = 90
            }
            'family' = 'User'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'disabledWhen' = @{
                'field' = 'Policy.UserPasswordAgeDays'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('acctType', 'days.pwdLastSet', 'enabled', 'personalRemainingDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.personal.expiration.remaining.1'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
    )
}
