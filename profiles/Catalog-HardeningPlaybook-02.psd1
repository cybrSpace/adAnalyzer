# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'playbook.tier.boundary'
            'family' = 'PrincipalAuthorization'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveSignInAllowed'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{
                'forbiddenRolesByTier' = @{
                    'T0' = @('MemberServer', 'Workstation')
                    'T1' = @('DomainController', 'Workstation')
                    'T2' = @('DomainController', 'MemberServer')
                    'T3' = @('DomainController', 'MemberServer', 'Workstation')
                }
                'channels' = $null
            }
            'each' = @('forbiddenRolesByTier', 'channels')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('effectiveSignInAllowed')
            'needsBinding' = @('channels')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.boundary'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.protected.users.user'
            'family' = 'PrivilegedUser'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'protectedUsersMember'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'each' = @('membershipScope')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('protectedUsersMember')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.protected.users.user'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.protected.users.group'
            'family' = 'PrivilegedGroup'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'requiredPlacementPresent'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'each' = @('membershipScope')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('requiredPlacementPresent')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.protected.users.group'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.internet'
            'family' = 'PrivilegedUser'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'internetPathAllowed'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'each' = @('coveredEgressPath')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('internetPathAllowed')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.internet'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.mail'
            'family' = 'PrivilegedUser'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'mailEnabled'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('mailEnabled')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.mail'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.gpo.deployment.configured'
            'family' = 'TargetRole'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredGroupIds'
                    'op' = 'contains'
                    'value' = @{
                        'ref' = 'requiredGroupId'
                    }
                }
            }
            'parameters' = @{}
            'each' = @('targetRole', 'requiredGroupId')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('configuredGroupIds')
            'needsBinding' = @('requiredGroupId')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.gpo.deployment.configured'
            'severity' = 'Review'
            'profileBindings' = @('requiredGroupId')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.gpo.deployment.effective'
            'family' = 'TargetRole'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'effectiveGroupIds'
                    'op' = 'contains'
                    'value' = @{
                        'ref' = 'requiredGroupId'
                    }
                }
            }
            'parameters' = @{}
            'each' = @('targetRole', 'requiredGroupId')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('effectiveGroupIds')
            'needsBinding' = @('requiredGroupId')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.gpo.deployment.effective'
            'severity' = 'Review'
            'profileBindings' = @('requiredGroupId')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.gpo.rights'
            'family' = 'GroupPolicySetting'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredDenyRightSids'
                    'op' = 'contains'
                    'value' = @{
                        'ref' = 'requiredTierGroupSid'
                    }
                }
            }
            'parameters' = @{}
            'each' = @('tier', 'targetRole', 'denyRight')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('configuredDenyRightSids')
            'needsBinding' = @('requiredTierGroupSid')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.gpo.rights'
            'severity' = 'Review'
            'profileBindings' = @('requiredTierGroupSid')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.fgpp.identity'
            'family' = 'PrivilegedUser'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.policyId'
                'op' = 'ne'
                'value' = @{
                    'ref' = 'requiredTierPolicyId'
                }
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('resultant.policyId')
            'needsBinding' = @('requiredTierPolicyId')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.fgpp.identity'
            'severity' = 'Review'
            'profileBindings' = @('requiredTierPolicyId')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.fgpp.exact.property'
            'family' = 'PrivilegedUser'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.propertyValue'
                'op' = 'ne'
                'value' = @{
                    'ref' = 'approvedTierPropertyValue'
                }
            }
            'parameters' = @{}
            'each' = @('exactTierProperty')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('resultant.propertyValue')
            'needsBinding' = @('approvedTierPropertyValue')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.fgpp.exact.property'
            'severity' = 'Review'
            'profileBindings' = @('approvedTierPropertyValue')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.role.service.identity.application'
            'family' = 'ServiceIdentity'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'distinctApplicationCount'
                'op' = 'gt'
                'value' = 1
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'qualified application and use-case inventory')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('distinctApplicationCount')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.role.service.identity.application'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.role.service.identity.use.case'
            'family' = 'ServiceIdentity'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'distinctUsesWithinApplication'
                'op' = 'gt'
                'value' = 1
            }
            'parameters' = @{}
            'each' = @('application')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'qualified application and use-case inventory')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('distinctUsesWithinApplication')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.role.service.identity.use.case'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.builtin.empty'
            'family' = 'BuiltinGroup'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'memberCount'
                'op' = 'gt'
                'value' = 0
            }
            'parameters' = @{
                'builtinSids' = @('S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')
            }
            'each' = @('builtinSids', 'membershipScope')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'membership scope and stable linked identities')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('memberCount')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.builtin.empty'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.builtin.empty.replacement'
            'family' = 'BuiltinGroup'
            'kind' = 'operatorReviewReadiness'
            'applies' = $true
            'when' = @{
                'field' = 'replacementWouldLoseRequiredAccess'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'each' = @('dependentWorkload')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'membership scope and stable linked identities')
            'guidance' = 'Review observed context only. No automatic action.'
            'facts' = @('replacementWouldLoseRequiredAccess')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.builtin.empty.replacement'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.daily.use.privilege'
            'family' = 'PrivilegedGroup'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'dailyUseMemberPresent'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{
                'groupBindings' = $null
            }
            'each' = @('groupBindings', 'membershipScope')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'separate identities for each of the six approved group scopes and an independent account classification', 'membership scope and stable linked identities')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('dailyUseMemberPresent')
            'needsBinding' = @('groupBindings')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.daily.use.privilege'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.rid500.identity.policy.rename'
            'family' = 'AdministratorAccount'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'retainsDisallowedAdministratorName'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'each' = @('authority', 'evidenceLevel')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('retainsDisallowedAdministratorName')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.rid500.identity.policy.rename'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.rid500.identity.policy.disabled'
            'family' = 'AdministratorAccount'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'each' = @('authority', 'evidenceLevel')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('enabled')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.rid500.identity.policy.disabled'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.rid500.nondc.rights'
            'family' = 'LocalAdministrator'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'denyRightSids'
                    'op' = 'contains'
                    'value' = @{
                        'ref' = 'localAdministratorSid'
                    }
                }
            }
            'parameters' = @{
                'channels' = @('Network', 'Batch', 'Service', 'RemoteDesktop')
            }
            'each' = @('channels', 'evidenceLevel')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('denyRightSids', 'localAdministratorSid')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.rid500.nondc.rights'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.rid500.domain.nondelegable'
            'family' = 'DomainAdministrator'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'sensitiveAndNondelegable'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'stable role-qualified identity of this exact principal')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('sensitiveAndNondelegable')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.rid500.domain.nondelegable'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.rid500.domain.aes'
            'family' = 'DomainAdministrator'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredEncryptionTypes'
                    'op' = 'contains'
                    'value' = 'AES256'
                }
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'stable role-qualified identity of this exact principal')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('configuredEncryptionTypes')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.rid500.domain.aes'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.rid500.domain.protected.users'
            'family' = 'DomainAdministrator'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'protectedUsersMember'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'each' = @('membershipScope')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'membership scope and stable linked identities', 'stable role-qualified identity of this exact principal')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('protectedUsersMember')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.rid500.domain.protected.users'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
    )
}
