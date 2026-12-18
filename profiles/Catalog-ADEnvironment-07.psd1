# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'gpo.uac.administrators.approval'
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
                        'value' = 'User Account Control: Run all administrators in Admin Approval Mode'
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
            'configuredCheckId' = 'gpo.uac.administrators.approval'
            'each' = @('policyIdentity', 'configuration', 'settingPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.right.unconfigured'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'UserRightsAssignment'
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
                        'field' = 'gpo.linked.ou'
                        'op' = 'contains'
                        'value' = 'Domain Controllers'
                    }
                )
            }
            'when' = @{
                'not' = @{
                    'field' = 'rightAllowlist.configured'
                    'op' = 'eq'
                    'value' = $true
                }
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'gpo.linked.ou', 'property.setting.right', 'rightAllowlist.configured from Policy.AllowedUserRightSids and property.setting.right')
            'parameters' = @{
                'Policy.AllowedUserRightSids' = @{}
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Validate'
            'kind' = 'validationDiagnostic'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'gpo.linked.ou', 'property.setting.secretPresent', 'property.setting.valid', 'rightAllowlist.configured')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.right.unconfigured'
            'each' = @('policyIdentity', 'configuration', 'settingPosition', 'right', 'assignmentPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.right.invalid'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'UserRightsAssignment'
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
                        'field' = 'gpo.linked.ou'
                        'op' = 'contains'
                        'value' = 'Domain Controllers'
                    }
                    @{
                        'field' = 'rightAllowlist.configured'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'when' = @{
                'not' = @{
                    'field' = 'rightAllowlist.valid'
                    'op' = 'eq'
                    'value' = $true
                }
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'gpo.linked.ou', 'property.setting.right', 'rightAllowlist.configured from Policy.AllowedUserRightSids and property.setting.right', 'rightAllowlist.valid for the selected key using IsUserRightSid')
            'parameters' = @{
                'Policy.AllowedUserRightSids' = @{}
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Validate'
            'kind' = 'validationDiagnostic'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'gpo.linked.ou', 'property.setting.secretPresent', 'property.setting.valid', 'rightAllowlist.configured', 'rightAllowlist.valid')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.right.invalid'
            'each' = @('policyIdentity', 'configuration', 'settingPosition', 'right', 'assignmentPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.right.sid.required'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'UserRightsAssignment'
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
                        'field' = 'gpo.linked.ou'
                        'op' = 'contains'
                        'value' = 'Domain Controllers'
                    }
                    @{
                        'field' = 'rightAllowlist.configured'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'rightAllowlist.valid'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'property.setting.empty'
                        'op' = 'ne'
                        'value' = $true
                    }
                )
            }
            'when' = @{
                'not' = @{
                    'field' = 'memberSid.valid'
                    'op' = 'eq'
                    'value' = $true
                }
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'gpo.linked.ou', 'property.setting.right', 'rightAllowlist.configured from Policy.AllowedUserRightSids and property.setting.right', 'rightAllowlist.valid for the selected key using IsUserRightSid', 'property.setting.empty', 'property.setting.sid', 'memberSid.valid from the trimmed SID using IsUserRightSid')
            'parameters' = @{
                'Policy.AllowedUserRightSids' = @{}
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Validate'
            'kind' = 'validationDiagnostic'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'gpo.linked.ou', 'memberSid.valid', 'property.setting.empty', 'property.setting.secretPresent', 'property.setting.valid', 'rightAllowlist.configured', 'rightAllowlist.valid')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.right.sid.required'
            'each' = @('policyIdentity', 'configuration', 'settingPosition', 'right', 'assignmentPosition')
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'gpo.right.member.unapproved'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'ext.property.name'
                        'op' = 'eq'
                        'value' = 'UserRightsAssignment'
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
                        'field' = 'gpo.linked.ou'
                        'op' = 'contains'
                        'value' = 'Domain Controllers'
                    }
                    @{
                        'field' = 'rightAllowlist.configured'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'rightAllowlist.valid'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'property.setting.empty'
                        'op' = 'ne'
                        'value' = $true
                    }
                    @{
                        'field' = 'memberSid.valid'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'when' = @{
                'field' = 'property.setting.sid'
                'op' = 'notIn'
                'value' = @{
                    'ref' = 'rightAllowlist.sids'
                }
            }
            'requires' = @('gpo.id', 'cfg.class', 'cfg.extension', 'ext.property.name', 'property.setting.name', 'property.setting.valid', 'property.setting.secretPresent', 'gpo.linked.ou', 'property.setting.right', 'rightAllowlist.configured from Policy.AllowedUserRightSids and property.setting.right', 'rightAllowlist.valid for the selected key using IsUserRightSid', 'property.setting.empty', 'property.setting.sid', 'memberSid.valid from the trimmed SID using IsUserRightSid', 'rightAllowlist.sids for this right with scalar entries wrapped as lists')
            'parameters' = @{
                'Policy.AllowedUserRightSids' = @{}
            }
            'family' = 'GroupPolicySetting'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify the exact reported setting and its source before assessing effective behavior.'
            'facts' = @('ext.property.name', 'gpo.linked.ou', 'memberSid.valid', 'property.setting.empty', 'property.setting.secretPresent', 'property.setting.sid', 'property.setting.valid', 'rightAllowlist.configured', 'rightAllowlist.sids', 'rightAllowlist.valid')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'gpo.right.member.unapproved'
            'each' = @('policyIdentity', 'configuration', 'settingPosition', 'right', 'assignmentPosition')
            'catalog' = 'ADEnvironment'
        }
    )
}
