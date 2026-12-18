# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'playbook.hygiene.terminated.ad.account'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'terminationConfirmed'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'observationUtc'
                        'op' = 'gt'
                        'value' = @{
                            'ref' = 'disableDueUtc'
                        }
                    }
                )
            }
            'when' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('enabled', 'observationUtc', 'terminationConfirmed')
            'needsBinding' = @('disableDueUtc')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.terminated.ad.account'
            'severity' = 'Review'
            'profileBindings' = @('disableDueUtc')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.lockout.threshold'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.lockoutThreshold'
                'op' = 'ne'
                'value' = @{
                    'parameter' = 'expectedAttempts'
                }
            }
            'parameters' = @{
                'expectedAttempts' = 6
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval', 'verified applicability and normalized lockout semantics')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('resultant.lockoutThreshold')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.lockout.threshold'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.lockout.auto.unlock'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'resultant.lockoutThreshold'
                'op' = 'gt'
                'value' = 0
            }
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'resultant.unlockMode'
                        'op' = 'eq'
                        'value' = 'AdministratorOnly'
                    }
                    @{
                        'all' = @(
                            @{
                                'field' = 'resultant.unlockMode'
                                'op' = 'eq'
                                'value' = 'Timed'
                            }
                            @{
                                'field' = 'resultant.durationMinutes'
                                'op' = 'ne'
                                'value' = @{
                                    'parameter' = 'expectedMinutes'
                                }
                            }
                        )
                    }
                )
            }
            'parameters' = @{
                'expectedMinutes' = 30
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval', 'verified applicability and normalized lockout semantics')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('resultant.durationMinutes', 'resultant.lockoutThreshold', 'resultant.unlockMode')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.lockout.auto.unlock'
            'severity' = 'Review'
            'profileBindings' = @()
            'evidenceGate' = 'Only proven AdministratorOnly and Timed modes are admissible. Timed requires its own duration. Preserve a missing threshold as Unknown.'
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.recorded.group.owner'
            'family' = 'Group'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'managerAssigned'
                        'op' = 'eq'
                        'value' = $false
                    }
                    @{
                        'field' = 'managerId'
                        'op' = 'notIn'
                        'value' = @{
                            'parameter' = 'approvedOwnerIds'
                        }
                    }
                )
            }
            'parameters' = @{
                'approvedOwnerIds' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('managerAssigned', 'managerId')
            'needsBinding' = @('approvedOwnerIds')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.recorded.group.owner'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.effective.group.delegation'
            'family' = 'GroupAuthorization'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'principalId'
                        'op' = 'notIn'
                        'value' = @{
                            'parameter' = 'approvedManagerIds'
                        }
                    }
                    @{
                        'field' = 'effectiveOperationAllowed'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'parameters' = @{
                'approvedManagerIds' = $null
            }
            'each' = @('operation', 'principal')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('effectiveOperationAllowed', 'principalId')
            'needsBinding' = @('approvedManagerIds')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.effective.group.delegation'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.nested.group.path'
            'family' = 'GroupPair'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'observedPathClasses'
                'op' = 'intersects'
                'value' = @{
                    'parameter' = 'prohibitedPathClasses'
                }
            }
            'parameters' = @{
                'prohibitedPathClasses' = $null
            }
            'each' = @('child', 'parent')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent identity and negative-coverage proof', 'membership scope and stable linked identities')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('observedPathClasses')
            'needsBinding' = @('prohibitedPathClasses')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.nested.group.path'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.foreign.principal.orphan'
            'family' = 'ForeignPrincipal'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'originAuthorityState'
                'op' = 'eq'
                'value' = 'ConfirmedRetired'
            }
            'parameters' = @{}
            'each' = @('originDomain', 'localReference')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('originAuthorityState')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.foreign.principal.orphan'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.unconstrained.delegation'
            'family' = 'DirectoryPrincipal'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'unconstrainedDelegationProhibited'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'field' = 'unconstrainedDelegation'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('unconstrainedDelegation', 'unconstrainedDelegationProhibited')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.unconstrained.delegation'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.membership.threshold'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'distinctQualifyingGroupLowerBound'
                'op' = 'gt'
                'value' = @{
                    'parameter' = 'maximumGroups'
                }
            }
            'parameters' = @{
                'maximumGroups' = 1000
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent identity and negative-coverage proof', 'membership scope and stable linked identities')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('distinctQualifyingGroupLowerBound', 'membershipComplete')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.membership.threshold'
            'severity' = 'Review'
            'profileBindings' = @()
            'evidenceGate' = 'For a nonfinding require every qualifying membership path to be covered. A proven lower bound may establish a positive independently.'
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.password.not.required'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'passwordNotRequired'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('passwordNotRequired')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.password.not.required'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.reversible.storage.account'
            'family' = 'DirectoryPrincipal'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'reversibleStorageAccountFlag'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('reversibleStorageAccountFlag')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.reversible.storage.account'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.reversible.storage.policy'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.reversibleStorageAllowed'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('resultant.reversibleStorageAllowed')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.reversible.storage.policy'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.kerberos.des.only'
            'family' = 'DirectoryPrincipal'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'desOnly'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('desOnly')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.kerberos.des.only'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.kerberos.preauth.not.required'
            'family' = 'DirectoryPrincipal'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'preauthenticationNotRequired'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('preauthenticationNotRequired')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.kerberos.preauth.not.required'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.machine.account.quota'
            'family' = 'Domain'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'machineAccountQuota'
                'op' = 'ne'
                'value' = @{
                    'parameter' = 'expectedQuota'
                }
            }
            'parameters' = @{
                'expectedQuota' = 0
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('machineAccountQuota')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.machine.account.quota'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.sid.history.approval'
            'family' = 'DirectoryPrincipal'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'historySids'
                    'op' = 'subsetOf'
                    'value' = @{
                        'ref' = 'approvedHistorySidsForSubject'
                    }
                }
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('historySids')
            'needsBinding' = @('approvedHistorySidsForSubject')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.sid.history.approval'
            'severity' = 'Review'
            'profileBindings' = @('approvedHistorySidsForSubject')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.sid.history.privilege'
            'family' = 'PrincipalAuthorization'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'historySidAccepted'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'capabilityWithHistorySid'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'capabilityWithoutHistorySid'
                        'op' = 'eq'
                        'value' = $false
                    }
                )
            }
            'parameters' = @{}
            'each' = @('historySid', 'trustBoundary', 'targetCapability')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('capabilityWithHistorySid', 'capabilityWithoutHistorySid', 'historySidAccepted')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.sid.history.privilege'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.repl.changes'
            'family' = 'NamingContextAuthorization'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'principalSid'
                        'op' = 'notIn'
                        'value' = @{
                            'parameter' = 'authorizedSids'
                        }
                    }
                    @{
                        'field' = 'effectiveRightGranted'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'parameters' = @{
                'authorizedSids' = $null
                'right' = 'Replicating Directory Changes'
            }
            'each' = @('right', 'principal', 'namingContext')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('effectiveRightGranted', 'principalSid')
            'needsBinding' = @('authorizedSids')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.repl.changes'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.attributes.repl.changes.all'
            'family' = 'NamingContextAuthorization'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'principalSid'
                        'op' = 'notIn'
                        'value' = @{
                            'parameter' = 'authorizedSids'
                        }
                    }
                    @{
                        'field' = 'effectiveRightGranted'
                        'op' = 'eq'
                        'value' = $true
                    }
                )
            }
            'parameters' = @{
                'authorizedSids' = $null
                'right' = 'Replicating Directory Changes All'
            }
            'each' = @('right', 'principal', 'namingContext')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('effectiveRightGranted', 'principalSid')
            'needsBinding' = @('authorizedSids')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.attributes.repl.changes.all'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
    )
}
