# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'gpo.account.password.reversible'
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
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.account.password.reversible'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.account.lockout.threshold'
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
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'disabledWhen' = @{
                'field' = 'Policy.LockoutThreshold'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.account.lockout.threshold'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'unit' = 'failed attempts'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.account.lockout.duration'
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
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.account.lockout.duration'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'unit' = 'minutes with named sentinel where applicable'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.account.lockout.reset'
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
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.account.lockout.reset'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'unit' = 'minutes with named sentinel where applicable'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.lm.compatibility'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'SecurityOptions'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'Network security: LAN Manager authentication level'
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
                'field' = 'lmLevel'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'Policy.MinimumLmCompatibilityLevel'
                }
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (LM display text)', 'lmLevel derived from property.setting.value')
            'parameters' = @{
                'Policy.MinimumLmCompatibilityLevel' = 5
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'lmLevel', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.lm.compatibility'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.smb.server.sign.negotiated'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'SecurityOptions'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'Microsoft network server: Digitally sign communications (if client agrees)'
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
            'configuredCheckId' = 'gpo.smb.server.sign.negotiated'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.smb.server.sign.always'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'SecurityOptions'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'Microsoft network server: Digitally sign communications (always)'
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
            'configuredCheckId' = 'gpo.smb.server.sign.always'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.smb.client.unencrypted'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'SecurityOptions'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'Microsoft network client: Send unencrypted password to third-party SMB servers'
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
                        'field' = 'property.setting.value'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'property.setting.value'
                        'op' = 'in'
                        'value' = @($null, '')
                    }
                )
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (Boolean or explicit empty)')
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.smb.client.unencrypted'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.anonymous.sid.translation'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'SecurityOptions'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'Network access: Allow anonymous SID/Name translation'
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
                        'field' = 'property.setting.value'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'property.setting.value'
                        'op' = 'in'
                        'value' = @($null, '')
                    }
                )
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (Boolean or explicit empty)')
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.anonymous.sid.translation'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.anonymous.everyone'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'SecurityOptions'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'Network access: Let Everyone permissions apply to anonymous users'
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
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.anonymous.everyone'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.anonymous.pipe'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'SecurityOptions'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'Network access: Named Pipes that can be accessed anonymously'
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
                        'op' = 'notIn'
                        'value' = @($null, '')
                    }
                    @{
                        'field' = 'property.setting.value'
                        'op' = 'notIn'
                        'value' = @{
                            'parameter' = 'Policy.AllowedAnonymousPipes'
                        }
                    }
                )
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (pipe entry or explicit empty)')
            'parameters' = @{
                'Policy.AllowedAnonymousPipes' = @('LSARPC', 'NETLOGON', 'SAMR')
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.anonymous.pipe'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.anonymous.share'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'SecurityOptions'
                    }
                    @{
                        'field' = 'property.setting.name'
                        'op' = 'eq'
                        'value' = 'Network access: Shares that can be access anonymously'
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
                'op' = 'notIn'
                'value' = @($null, '')
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (share entry or explicit empty)')
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.anonymous.share'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
    )
}
