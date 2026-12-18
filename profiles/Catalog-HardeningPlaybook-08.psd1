# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'playbook.attributes.stale.admincount'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'adminCount'
                        'op' = 'eq'
                        'value' = 1
                    }
                    @{
                        'field' = 'currentlyProtected'
                        'op' = 'eq'
                        'value' = $false
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent identity and negative-coverage proof')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('adminCount', 'currentlyProtected')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.stale.admincount'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.formerly.protected.user.inheritance'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'formerlyProtected'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'currentlyProtected'
                        'op' = 'eq'
                        'value' = $false
                    }
                )
            }
            'when' = @{
                'field' = 'daclInheritanceProtected'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('currentlyProtected', 'daclInheritanceProtected', 'formerlyProtected')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.formerly.protected.user.inheritance'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.formerly.protected.user.residual.access'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'formerlyProtected'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'currentlyProtected'
                        'op' = 'eq'
                        'value' = $false
                    }
                )
            }
            'when' = @{
                'not' = @{
                    'field' = 'qualifiedGrantSet'
                    'op' = 'subsetOf'
                    'value' = @{
                        'ref' = 'approvedGrantSet'
                    }
                }
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('currentlyProtected', 'formerlyProtected', 'qualifiedGrantSet')
            'needsBinding' = @('approvedGrantSet')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.formerly.protected.user.residual.access'
            'severity' = 'Review'
            'profileBindings' = @('approvedGrantSet')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.prew2k.anonymous.logon'
            'family' = 'BuiltinGroup'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'groupSid'
                'op' = 'eq'
                'value' = 'S-1-5-32-554'
            }
            'when' = @{
                'field' = 'directMemberSids'
                'op' = 'contains'
                'value' = 'S-1-5-7'
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'membership scope and stable linked identities')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('directMemberSids', 'groupSid')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.prew2k.anonymous.logon'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.prew2k.everyone'
            'family' = 'BuiltinGroup'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'groupSid'
                'op' = 'eq'
                'value' = 'S-1-5-32-554'
            }
            'when' = @{
                'field' = 'directMemberSids'
                'op' = 'contains'
                'value' = 'S-1-1-0'
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'membership scope and stable linked identities')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('directMemberSids', 'groupSid')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.prew2k.everyone'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.service.principal.name.inventory'
            'family' = 'User'
            'kind' = 'sharedEvidence'
            'applies' = $true
            'when' = @{
                'field' = 'distinctSpnCount'
                'op' = 'gt'
                'value' = 0
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review observed context only. No automatic action.'
            'facts' = @('distinctSpnCount')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.service.principal.name.inventory'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.service.principal.name.owner'
            'family' = 'ServiceRegistration'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'registeredAccountId'
                'op' = 'notIn'
                'value' = @{
                    'ref' = 'authorizedServiceAccountIds'
                }
            }
            'parameters' = @{}
            'each' = @('workload', 'servicePrincipalName')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('registeredAccountId')
            'needsBinding' = @('authorizedServiceAccountIds')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.service.principal.name.owner'
            'severity' = 'Review'
            'profileBindings' = @('authorizedServiceAccountIds')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.service.principal.name.removal.readiness'
            'family' = 'ServiceRegistration'
            'kind' = 'operatorReviewReadiness'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'registrationUnauthorized'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'allDependenciesMigrated'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'parameters' = @{}
            'each' = @('workload', 'servicePrincipalName')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review observed context only. No automatic action.'
            'facts' = @('allDependenciesMigrated', 'registrationUnauthorized')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.service.principal.name.removal.readiness'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.service.credential.complexity.policy'
            'family' = 'ServiceIdentity'
            'kind' = 'decision'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'manualServiceIdentity'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'approvedSpnInScope'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'when' = @{
                'field' = 'resultant.complexityRequired'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval', 'independently verified managed or manual service identity classification')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('approvedSpnInScope', 'manualServiceIdentity', 'resultant.complexityRequired')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.service.credential.complexity.policy'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.service.credential.minimum.length'
            'family' = 'ServiceIdentity'
            'kind' = 'decision'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'manualServiceIdentity'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'approvedSpnInScope'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'when' = @{
                'field' = 'resultant.minimumLengthCharacters'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'minimumCharacters'
                }
            }
            'parameters' = @{
                'minimumCharacters' = 25
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval', 'independently verified managed or manual service identity classification')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('approvedSpnInScope', 'manualServiceIdentity', 'resultant.minimumLengthCharacters')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.service.credential.minimum.length'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.service.fine.grained.password.policy'
            'family' = 'ServiceIdentity'
            'kind' = 'decision'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'manualServiceIdentity'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'manualFineGrainedRequirement'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'when' = @{
                'field' = 'resultant.policyId'
                'op' = 'ne'
                'value' = @{
                    'ref' = 'approvedServicePolicyId'
                }
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval', 'independently verified managed or manual service identity classification')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('manualFineGrainedRequirement', 'manualServiceIdentity', 'resultant.policyId')
            'needsBinding' = @('approvedServicePolicyId')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.service.fine.grained.password.policy'
            'severity' = 'Review'
            'profileBindings' = @('approvedServicePolicyId')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.gpo.preference.secret.marker'
            'family' = 'PreferenceArtifact'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'secretMarkerPresent'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent identity and negative-coverage proof', 'exact GPO version and admitted parsed artifact', 'setting and operation scope')
            'guidance' = 'Review the precise policy version, setting and applicability with its owner. Keep protected content out of reports.'
            'facts' = @('secretMarkerPresent')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.gpo.preference.secret.marker'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.gpo.uac.settings'
            'family' = 'GroupPolicySetting'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredValue'
                'op' = 'ne'
                'value' = @{
                    'ref' = 'requiredUacValue'
                }
            }
            'parameters' = @{}
            'each' = @('uacControl')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'exact GPO version and admitted parsed artifact', 'setting and operation scope', 'qualified controlling mode for each dependent setting, with disabled mode reported separately')
            'guidance' = 'Review the precise policy version, setting and applicability with its owner. Keep protected content out of reports.'
            'facts' = @('configuredValue', 'controllingModeForDependentSetting')
            'needsBinding' = @('requiredUacValue')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.gpo.uac.settings'
            'severity' = 'Review'
            'profileBindings' = @('requiredUacValue')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.gpo.restricted.groups.members'
            'family' = 'GroupPolicySetting'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'operation'
                'op' = 'eq'
                'value' = 'Members'
            }
            'when' = @{
                'not' = @{
                    'field' = 'configuredSids'
                    'op' = 'setEq'
                    'value' = @{
                        'ref' = 'expectedSidsForOperation'
                    }
                }
            }
            'parameters' = @{}
            'each' = @('group')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'exact GPO version and admitted parsed artifact', 'setting and operation scope')
            'guidance' = 'Review the precise policy version, setting and applicability with its owner. Keep protected content out of reports.'
            'facts' = @('configuredSids', 'operation')
            'needsBinding' = @('expectedSidsForOperation')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.gpo.restricted.groups.members'
            'severity' = 'Review'
            'profileBindings' = @('expectedSidsForOperation')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.gpo.restricted.groups.memberof'
            'family' = 'GroupPolicySetting'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'operation'
                'op' = 'eq'
                'value' = 'MemberOf'
            }
            'when' = @{
                'not' = @{
                    'field' = 'configuredSids'
                    'op' = 'setEq'
                    'value' = @{
                        'ref' = 'expectedSidsForOperation'
                    }
                }
            }
            'parameters' = @{}
            'each' = @('group')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'exact GPO version and admitted parsed artifact', 'setting and operation scope')
            'guidance' = 'Review the precise policy version, setting and applicability with its owner. Keep protected content out of reports.'
            'facts' = @('configuredSids', 'operation')
            'needsBinding' = @('expectedSidsForOperation')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.gpo.restricted.groups.memberof'
            'severity' = 'Review'
            'profileBindings' = @('expectedSidsForOperation')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.gpo.local.users.groups'
            'family' = 'GroupPolicySetting'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'configuredAction'
                        'op' = 'ne'
                        'value' = @{
                            'ref' = 'approvedAction'
                        }
                    }
                    @{
                        'not' = @{
                            'field' = 'membersAdded'
                            'op' = 'subsetOf'
                            'value' = @{
                                'ref' = 'approvedMembers'
                            }
                        }
                    }
                    @{
                        'not' = @{
                            'field' = 'membersRemoved'
                            'op' = 'subsetOf'
                            'value' = @{
                                'ref' = 'approvedRemovals'
                            }
                        }
                    }
                )
            }
            'parameters' = @{}
            'each' = @('localObject', 'operationPosition')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'exact GPO version and admitted parsed artifact', 'setting and operation scope')
            'guidance' = 'Review the precise policy version, setting and applicability with its owner. Keep protected content out of reports.'
            'facts' = @('configuredAction', 'membersAdded', 'membersRemoved')
            'needsBinding' = @('approvedAction', 'approvedMembers', 'approvedRemovals')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.gpo.local.users.groups'
            'severity' = 'Review'
            'profileBindings' = @('approvedAction', 'approvedMembers', 'approvedRemovals')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.gpo.user.rights'
            'family' = 'GroupPolicySetting'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'assignedSids'
                    'op' = 'setEq'
                    'value' = @{
                        'ref' = 'expectedSidsForRight'
                    }
                }
            }
            'parameters' = @{}
            'each' = @('right')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'exact GPO version and admitted parsed artifact', 'setting and operation scope')
            'guidance' = 'Review the precise policy version, setting and applicability with its owner. Keep protected content out of reports.'
            'facts' = @('assignedSids')
            'needsBinding' = @('expectedSidsForRight')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.gpo.user.rights'
            'severity' = 'Review'
            'profileBindings' = @('expectedSidsForRight')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.legacy.ssl'
            'family' = 'ServiceEndpoint'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'observedProtocols'
                'op' = 'contains'
                'value' = @{
                    'ref' = 'selectedVariant'
                }
            }
            'parameters' = @{
                'disallowedVariants' = $null
            }
            'each' = @('disallowedVariants', 'role', 'observationWindow')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent binding of service and role to the exact protocol or cipher variant')
            'guidance' = 'Confirm the affected service, version, role and time window. Keep configuration and observed use separate.'
            'facts' = @('observedProtocols', 'selectedVariant')
            'needsBinding' = @('disallowedVariants')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.legacy.ssl'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
    )
}
