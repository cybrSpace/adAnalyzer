# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'playbook.dc.anonymous.actual.scope.exposure'
            'family' = 'ResourceAuthorization'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'all' = @(
                            @{
                                'field' = 'anonymousOperation'
                                'op' = 'eq'
                                'value' = 'ShareAccess'
                            }
                            @{
                                'field' = 'observedAnonymousShareAuthorization'
                                'op' = 'eq'
                                'value' = 'Allowed'
                            }
                        )
                    }
                    @{
                        'all' = @(
                            @{
                                'field' = 'anonymousOperation'
                                'op' = 'eq'
                                'value' = 'PipeAccess'
                            }
                            @{
                                'field' = 'observedAnonymousPipeAuthorization'
                                'op' = 'eq'
                                'value' = 'Allowed'
                            }
                        )
                    }
                    @{
                        'all' = @(
                            @{
                                'field' = 'anonymousOperation'
                                'op' = 'eq'
                                'value' = 'SidNameTranslation'
                            }
                            @{
                                'field' = 'observedAnonymousTranslationAuthorization'
                                'op' = 'eq'
                                'value' = 'Allowed'
                            }
                        )
                    }
                )
            }
            'parameters' = @{}
            'each' = @('anonymousOperation', 'resource')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('anonymousOperation', 'observedAnonymousPipeAuthorization', 'observedAnonymousShareAuthorization', 'observedAnonymousTranslationAuthorization')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.anonymous.actual.scope.exposure'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.anonymous.sid.name.translation'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredAnonymousSidNameTranslation'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredAnonymousSidNameTranslation')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.anonymous.sid.name.translation'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.anonymous.sam.and.shares.configured'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredRestrictAnonymousSamAndShares'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredRestrictAnonymousSamAndShares')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.anonymous.sam.and.shares.configured'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.anonymous.everyone.permissions'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredEveryoneIncludesAnonymous'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredEveryoneIncludesAnonymous')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.anonymous.everyone.permissions'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.anonymous.pipe.allowlist'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredAnonymousPipeNames'
                    'op' = 'setEq'
                    'value' = @{
                        'parameter' = 'approvedPipeNames'
                    }
                }
            }
            'parameters' = @{
                'approvedPipeNames' = @('LSARPC', 'NETLOGON', 'SAMR')
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredAnonymousPipeNames')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.anonymous.pipe.allowlist'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.anonymous.pipe.share.restriction'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredRestrictAnonymousPipesAndShares'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredRestrictAnonymousPipesAndShares')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.anonymous.pipe.share.restriction'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.server.operators.modern.task.authority'
            'family' = 'PrincipalAuthorization'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveServerOperatorMemberIds'
                'op' = 'intersects'
                'value' = @{
                    'ref' = 'authorizedTaskCreatorIds'
                }
            }
            'parameters' = @{}
            'each' = @('taskNamespace')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('authorizedTaskCreatorIds', 'effectiveServerOperatorMemberIds')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.server.operators.modern.task.authority'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.server.operators.legacy.at.policy'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredLegacyAtAllowsServerOperators'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredLegacyAtAllowsServerOperators')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.server.operators.legacy.at.policy'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.shared.printer.driver.restriction'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'applicableSharedPrinterAdminOnlyDriverInstall'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('applicableSharedPrinterAdminOnlyDriverInstall')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.shared.printer.driver.restriction'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.unapproved.non.directory.role'
            'family' = 'HostWorkload'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'selectedRoleInstallation'
                        'op' = 'eq'
                        'value' = 'Installed'
                    }
                    @{
                        'field' = 'workloadId'
                        'op' = 'notIn'
                        'value' = @{
                            'parameter' = 'approvedWorkloadIds'
                        }
                    }
                )
            }
            'parameters' = @{
                'approvedWorkloadIds' = $null
            }
            'each' = @('role', 'workload')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('selectedRoleInstallation', 'workloadId')
            'needsBinding' = @('approvedWorkloadIds')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.unapproved.non.directory.role'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.task.retirement'
            'family' = 'ScheduledTask'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'migrationRequiredForTask'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'field' = 'sourceTaskEnabled'
                'op' = 'eq'
                'value' = $true
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('migrationRequiredForTask', 'sourceTaskEnabled')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.task.retirement'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.task.utility.placement.and.identity'
            'family' = 'ScheduledTask'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'migrationRequiredForTask'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'destinationHostId'
                        'op' = 'ne'
                        'value' = @{
                            'parameter' = 'approvedHostId'
                        }
                    }
                    @{
                        'field' = 'destinationHostIsDomainController'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'destinationPrincipalId'
                        'op' = 'ne'
                        'value' = @{
                            'parameter' = 'approvedPrincipalId'
                        }
                    }
                    @{
                        'not' = @{
                            'field' = 'requiredDependencyIds'
                            'op' = 'subsetOf'
                            'value' = @{
                                'ref' = 'destinationDependencyIds'
                            }
                        }
                    }
                )
            }
            'parameters' = @{
                'approvedHostId' = $null
                'approvedPrincipalId' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('destinationDependencyIds', 'destinationHostId', 'destinationHostIsDomainController', 'destinationPrincipalId', 'migrationRequiredForTask', 'requiredDependencyIds')
            'needsBinding' = @('approvedHostId', 'approvedPrincipalId')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.task.utility.placement.and.identity'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.task.utility.run.evidence'
            'family' = 'ScheduledTask'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'migrationRequiredForTask'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'qualifiedFailureCountInWindow'
                        'op' = 'gt'
                        'value' = 0
                    }
                    @{
                        'field' = 'qualifiedSuccessCountInWindow'
                        'op' = 'eq'
                        'value' = 0
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('migrationRequiredForTask', 'qualifiedFailureCountInWindow', 'qualifiedSuccessCountInWindow')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.task.utility.run.evidence'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.remote.registry.configured.exact.paths'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredRemoteRegistryExactPaths'
                    'op' = 'subsetOf'
                    'value' = @{
                        'parameter' = 'approvedExactPaths'
                    }
                }
            }
            'parameters' = @{
                'approvedExactPaths' = @()
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredRemoteRegistryExactPaths')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.remote.registry.configured.exact.paths'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.remote.registry.configured.subpaths'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredRemoteRegistrySubtreeRoots'
                    'op' = 'subsetOf'
                    'value' = @{
                        'parameter' = 'approvedSubtreeRoots'
                    }
                }
            }
            'parameters' = @{
                'approvedSubtreeRoots' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredRemoteRegistrySubtreeRoots')
            'needsBinding' = @('approvedSubtreeRoots')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.remote.registry.configured.subpaths'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.remote.registry.effective.reachability'
            'family' = 'ResourceAuthorization'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'prohibitedAccessContext'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'observedRemoteRegistryRead'
                        'op' = 'eq'
                        'value' = 'Succeeded'
                    }
                    @{
                        'field' = 'effectiveReaderPathAuthorization'
                        'op' = 'eq'
                        'value' = 'Allowed'
                    }
                    @{
                        'field' = 'observedRemoteRegistryServiceState'
                        'op' = 'eq'
                        'value' = 'Running'
                    }
                )
            }
            'parameters' = @{}
            'each' = @('principal', 'registryPath')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveReaderPathAuthorization', 'observedRemoteRegistryRead', 'observedRemoteRegistryServiceState', 'prohibitedAccessContext')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.remote.registry.effective.reachability'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.trust.expected.relationship'
            'family' = 'DomainTrust'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'observedTrustType'
                        'op' = 'ne'
                        'value' = @{
                            'parameter' = 'approvedTrustType'
                        }
                    }
                    @{
                        'field' = 'observedTrustDirection'
                        'op' = 'ne'
                        'value' = @{
                            'parameter' = 'approvedDirection'
                        }
                    }
                )
            }
            'parameters' = @{
                'approvedTrustType' = 'Forest'
                'approvedDirection' = 'OutboundOnly'
            }
            'each' = @('trustSide')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('observedTrustDirection', 'observedTrustType')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.trust.expected.relationship'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.trust.sid.filtering'
            'family' = 'DomainTrust'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'observedSideFilteringMode'
                'op' = 'ne'
                'value' = @{
                    'parameter' = 'approvedFilteringMode'
                }
            }
            'parameters' = @{
                'approvedFilteringMode' = $null
            }
            'each' = @('trustSide')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('observedSideFilteringMode')
            'needsBinding' = @('approvedFilteringMode')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.trust.sid.filtering'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
    )
}
