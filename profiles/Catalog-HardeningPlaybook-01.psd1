# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'playbook.forest.recycle.bin'
            'family' = 'Forest'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'enabledForestIds'
                    'op' = 'contains'
                    'value' = @{
                        'ref' = 'forestId'
                    }
                }
            }
            'parameters' = @{}
            'each' = @('forestId')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent identity and negative-coverage proof', 'one unique canonical feature bound to this forest', 'qualified enabled-scope inventory', 'complete qualified enabled-scope view for this forest before asserting absence')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('enabledForestIds', 'forestId')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $false
            'configuredCheckId' = 'playbook.forest.recycle.bin'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
            'held' = $true
        }
        @{
            'id' = 'playbook.backup.identity.role'
            'family' = 'BackupIdentity'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'qualifiedClassification'
                'op' = 'eq'
                'value' = 'Personal'
            }
            'parameters' = @{}
            'each' = @('controller', 'workload')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('qualifiedClassification')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.backup.identity.role'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.backup.identity.rights'
            'family' = 'BackupIdentity'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'requiredWorkloadRights'
                    'op' = 'subsetOf'
                    'value' = @{
                        'ref' = 'effectiveRights'
                    }
                }
            }
            'parameters' = @{}
            'each' = @('controller', 'workload')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('effectiveRights')
            'needsBinding' = @('requiredWorkloadRights')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.backup.identity.rights'
            'severity' = 'Review'
            'profileBindings' = @('requiredWorkloadRights')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.backup.identity.bound.role'
            'family' = 'BackupIdentity'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'parameters.roleRequirementApplies'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'not' = @{
                    'field' = 'qualifiedMembershipSids'
                    'op' = 'contains'
                    'value' = @{
                        'parameter' = 'requiredRoleSid'
                    }
                }
            }
            'parameters' = @{
                'requiredRoleSid' = $null
                'roleRequirementApplies' = $false
            }
            'each' = @('controller', 'workload')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('qualifiedMembershipSids')
            'needsBinding' = @('requiredRoleSid')
            'definitionVersion' = 1
            'enabled' = $false
            'configuredCheckId' = 'playbook.backup.identity.bound.role'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.backup.reciprocal'
            'family' = 'BackupDirection'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'assignmentPresent'
                        'op' = 'eq'
                        'value' = $false
                    }
                    @{
                        'field' = 'destinationId'
                        'op' = 'notIn'
                        'value' = @{
                            'parameter' = 'allowedDestinations'
                        }
                    }
                )
            }
            'parameters' = @{
                'allowedDestinations' = $null
            }
            'each' = @('sourceController', 'approvedDirection')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'one expected direction per bound job pair', 'verified assignment completeness before inferring absence')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('assignmentPresent', 'destinationId')
            'needsBinding' = @('allowedDestinations')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.backup.reciprocal'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.backup.proof.freshness'
            'family' = 'BackupJob'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'newestSuccessAtWindowEndUtc'
                'op' = 'lt'
                'value' = @{
                    'ref' = 'approvedWindowStartUtc'
                }
            }
            'parameters' = @{}
            'each' = @('sourceController', 'destination', 'approvedWindow')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'ordered window bounds', 'latest verified event as of the approved end, with later-only evidence insufficient')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('newestSuccessAtWindowEndUtc')
            'needsBinding' = @('approvedWindowEndUtc', 'approvedWindowStartUtc')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.backup.proof.freshness'
            'severity' = 'Review'
            'profileBindings' = @('approvedWindowStartUtc', 'approvedWindowEndUtc')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.backup.proof.isolation'
            'family' = 'BackupJob'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'sourceFailureDomain'
                'op' = 'eq'
                'value' = @{
                    'ref' = 'storageFailureDomain'
                }
            }
            'parameters' = @{}
            'each' = @('sourceController', 'destination')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('sourceFailureDomain', 'storageFailureDomain')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.backup.proof.isolation'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.backup.proof.restore'
            'family' = 'BackupArtifact'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'isolatedRestoreResult'
                'op' = 'eq'
                'value' = 'Failed'
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('isolatedRestoreResult')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.backup.proof.restore'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.backup.aes'
            'family' = 'BackupIdentity'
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
            'configuredCheckId' = 'playbook.backup.aes'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.backup.nondelegable'
            'family' = 'BackupIdentity'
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
            'configuredCheckId' = 'playbook.backup.nondelegable'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.backup.protected.users'
            'family' = 'BackupIdentity'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'protectedUsersMember'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'each' = @('membershipScope')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'membership scope and stable linked identities', 'stable role-qualified identity of this exact principal')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('protectedUsersMember')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.backup.protected.users'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.password.policy.length'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.minimumLengthCharacters'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'minimumCharacters'
                }
            }
            'parameters' = @{
                'minimumCharacters' = 14
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('resultant.minimumLengthCharacters')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.password.policy.length'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.password.policy.history'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.historyCount'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'minimumHistory'
                }
            }
            'parameters' = @{
                'minimumHistory' = 12
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('resultant.historyCount')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.password.policy.history'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.password.policy.complexity'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.complexityRequired'
                'op' = 'ne'
                'value' = @{
                    'parameter' = 'requireComplexity'
                }
            }
            'parameters' = @{
                'requireComplexity' = $true
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('resultant.complexityRequired')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.password.policy.complexity'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.password.policy.reuse'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'separateReuseProhibition'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'field' = 'reuseExemptionActive'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('reuseExemptionActive', 'separateReuseProhibition')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.password.policy.reuse'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dsrm.rotation'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'lastRotationAtWindowEndUtc'
                'op' = 'lt'
                'value' = @{
                    'ref' = 'approvedWindowStartUtc'
                }
            }
            'parameters' = @{}
            'each' = @('approvedWindow')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'ordered window bounds', 'latest verified event as of the approved end, with later-only evidence insufficient')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('lastRotationAtWindowEndUtc')
            'needsBinding' = @('approvedWindowEndUtc', 'approvedWindowStartUtc')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dsrm.rotation'
            'severity' = 'Review'
            'profileBindings' = @('approvedWindowStartUtc', 'approvedWindowEndUtc')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.krbtgt.rotation.stage'
            'family' = 'DomainRole'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'requiredRotationStageResult'
                'op' = 'eq'
                'value' = 'Failed'
            }
            'parameters' = @{}
            'each' = @('domain', 'credentialRole', 'requiredStage')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'approved rotation stages for each exact role', 'independently verified external stage evidence')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('requiredRotationStageResult')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.krbtgt.rotation.stage'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.krbtgt.rotation.replication'
            'family' = 'DomainRole'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'requiredReplicationResult'
                'op' = 'eq'
                'value' = 'Failed'
            }
            'parameters' = @{}
            'each' = @('domain', 'credentialRole', 'requiredController')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'approved rotation stages for each exact role', 'independently verified external stage evidence')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('requiredReplicationResult')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.krbtgt.rotation.replication'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.krbtgt.rotation.ticket.policy'
            'family' = 'DomainRole'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'ticketPolicyCriterionResult'
                'op' = 'eq'
                'value' = 'Failed'
            }
            'parameters' = @{}
            'each' = @('domain', 'credentialRole', 'ticketCriterion')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'approved rotation stages for each exact role', 'independently verified external stage evidence')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('ticketPolicyCriterionResult')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.krbtgt.rotation.ticket.policy'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.ou.placement'
            'family' = 'PrivilegedPrincipal'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'parentOuId'
                'op' = 'ne'
                'value' = @{
                    'ref' = 'approvedTierOuId'
                }
            }
            'parameters' = @{}
            'each' = @('tier', 'principalFamily')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('parentOuId')
            'needsBinding' = @('approvedTierOuId')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.ou.placement'
            'severity' = 'Review'
            'profileBindings' = @('approvedTierOuId')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.tier.ou.overlap'
            'family' = 'TierContainer'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'distinctTierAssignmentsToOu'
                'op' = 'gt'
                'value' = 1
            }
            'parameters' = @{}
            'each' = @('tier', 'principalFamily')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Have the control owner validate the exact binding and approved policy. Any correction requires separate authorization.'
            'facts' = @('distinctTierAssignmentsToOu')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.tier.ou.overlap'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
    )
}
