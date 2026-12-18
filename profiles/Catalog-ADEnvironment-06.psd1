# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'gpo.anonymous.restriction'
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
                        'value' = 'Network access: Restrict anonymous access to Named Pipes and Shares'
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
            'configuredCheckId' = 'gpo.anonymous.restriction'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.anonymous.sam'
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
                        'value' = 'Network access: Do not allow anonymous enumeration of SAM accounts'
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
                        'value' = $false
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
            'configuredCheckId' = 'gpo.anonymous.sam'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.anonymous.sam.shares'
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
                        'value' = 'Network access: Do not allow anonymous enumeration of SAM accounts and shares'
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
                        'value' = $false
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
            'configuredCheckId' = 'gpo.anonymous.sam.shares'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.smb.client.sign.negotiated'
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
                        'value' = 'Microsoft network client: Digitally sign communications (if server agrees)'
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
            'configuredCheckId' = 'gpo.smb.client.sign.negotiated'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.smb.client.sign.always'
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
                        'value' = 'Microsoft network client: Digitally sign communications (always)'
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
            'configuredCheckId' = 'gpo.smb.client.sign.always'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.channel.sign.or.encrypt'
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
                        'value' = 'Domain member: Digitally encrypt or sign secure channel data (always)'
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
            'configuredCheckId' = 'gpo.channel.sign.or.encrypt'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.channel.encrypt.possible'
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
                        'value' = 'Domain member: Digitally encrypt secure channel data (when possible)'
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
            'configuredCheckId' = 'gpo.channel.encrypt.possible'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.ldap.server.sign'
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
                        'value' = 'Domain controller: LDAP server signing requirements'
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
                    @{
                        'field' = 'Policy.RequireLdapServerSigning'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'when' = @{
                'field' = 'property.setting.value'
                'op' = 'notIn'
                'value' = @('Require signature')
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (LDAP server mode)')
            'parameters' = @{
                'Policy.RequireLdapServerSigning' = $true
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'disabledWhen' = @{
                'field' = 'Policy.RequireLdapServerSigning'
                'op' = 'eq'
                'value' = $false
            }
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.ldap.server.sign'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.ldap.client.sign'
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
                        'value' = 'Network security: LDAP client signing requirements'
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
                    @{
                        'field' = 'Policy.RequireLdapClientSigning'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'when' = @{
                'field' = 'property.setting.value'
                'op' = 'ne'
                'value' = 'Require signing'
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (LDAP client mode)')
            'parameters' = @{
                'Policy.RequireLdapClientSigning' = $true
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'disabledWhen' = @{
                'field' = 'Policy.RequireLdapClientSigning'
                'op' = 'eq'
                'value' = $false
            }
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.ldap.client.sign'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.uac.builtin.approval'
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
                        'value' = 'User Account Control: Admin Approval Mode for the Built-in Administrator account'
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
            'configuredCheckId' = 'gpo.uac.builtin.approval'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.uac.uiaccess'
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
                        'value' = 'User Account Control: Allow UIAccess applications to prompt for elevation without using the secure desktop'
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
            'configuredCheckId' = 'gpo.uac.uiaccess'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.uac.elevation.prompt'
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
                        'value' = 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode'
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
                'op' = 'in'
                'value' = @('Elevate without prompting')
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'property.setting.value (elevation mode)')
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'property.setting.name', 'property.setting.secretPresent', 'property.setting.valid', 'property.setting.value')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.uac.elevation.prompt'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.uac.installer.detection'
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
                        'value' = 'User Account Control: Detect application installations and prompt for elevation'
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
            'configuredCheckId' = 'gpo.uac.installer.detection'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
    )
}
