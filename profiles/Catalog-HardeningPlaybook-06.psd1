# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'playbook.dc.patch.ownership.and.schedule'
            'family' = 'PatchPolicy'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'any' = @(
                            @{
                                'field' = 'accountableOwnerCount'
                                'op' = 'eq'
                                'value' = 0
                            }
                            @{
                                'field' = 'operatingCadence'
                                'op' = 'ne'
                                'value' = @{
                                    'parameter' = 'approvedCadence'
                                }
                            }
                            @{
                                'field' = 'operatingDeadlineDays'
                                'op' = 'gt'
                                'value' = @{
                                    'parameter' = 'maxDeadlineDays'
                                }
                            }
                        )
                    }
                    @{
                        'field' = 'applicableApprovedExceptionCount'
                        'op' = 'eq'
                        'value' = 0
                    }
                )
            }
            'parameters' = @{
                'approvedCadence' = 'Monthly'
                'maxDeadlineDays' = 14
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('accountableOwnerCount', 'applicableApprovedExceptionCount', 'operatingCadence', 'operatingDeadlineDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.patch.ownership.and.schedule'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.installed.update.deadline'
            'family' = 'HostUpdate'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'inventoryAsOfUtc'
                        'op' = 'gt'
                        'value' = @{
                            'ref' = 'requiredUpdateDeadlineUtc'
                        }
                    }
                    @{
                        'field' = 'requiredUpdateInstallState'
                        'op' = 'eq'
                        'value' = 'Missing'
                    }
                    @{
                        'field' = 'installedApprovedSupersederCount'
                        'op' = 'eq'
                        'value' = 0
                    }
                    @{
                        'field' = 'applicableApprovedExceptionCount'
                        'op' = 'eq'
                        'value' = 0
                    }
                )
            }
            'parameters' = @{}
            'each' = @('requiredUpdate')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('applicableApprovedExceptionCount', 'installedApprovedSupersederCount', 'inventoryAsOfUtc', 'requiredUpdateInstallState')
            'needsBinding' = @('requiredUpdateDeadlineUtc')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.installed.update.deadline'
            'severity' = 'Review'
            'profileBindings' = @('requiredUpdateDeadlineUtc')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.patch.lifecycle.state'
            'family' = 'HostBuild'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'any' = @(
                            @{
                                'field' = 'assessmentUtc'
                                'op' = 'lt'
                                'value' = @{
                                    'ref' = 'approvedSupportStartUtc'
                                }
                            }
                            @{
                                'field' = 'assessmentUtc'
                                'op' = 'gt'
                                'value' = @{
                                    'ref' = 'approvedSupportLastUtc'
                                }
                            }
                        )
                    }
                    @{
                        'field' = 'applicableSupportedExceptionCount'
                        'op' = 'eq'
                        'value' = 0
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('applicableSupportedExceptionCount', 'assessmentUtc')
            'needsBinding' = @('approvedSupportLastUtc', 'approvedSupportStartUtc')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.patch.lifecycle.state'
            'severity' = 'Review'
            'profileBindings' = @('approvedSupportLastUtc', 'approvedSupportStartUtc')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.pending.reboot'
            'family' = 'HostUpdate'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'observedRestartDisposition'
                        'op' = 'eq'
                        'value' = 'Pending'
                    }
                    @{
                        'field' = 'restartObservationUtc'
                        'op' = 'gt'
                        'value' = @{
                            'ref' = 'restartDeadlineUtc'
                        }
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('observedRestartDisposition', 'restartObservationUtc')
            'needsBinding' = @('restartDeadlineUtc')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.pending.reboot'
            'severity' = 'Review'
            'profileBindings' = @('restartDeadlineUtc')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ntp.source.hierarchy'
            'family' = 'TimeSource'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'all' = @(
                            @{
                                'field' = 'provenTimeRole'
                                'op' = 'eq'
                                'value' = 'ForestRootPdc'
                            }
                            @{
                                'field' = 'effectiveConfiguredTimePeer'
                                'op' = 'ne'
                                'value' = @{
                                    'parameter' = 'requiredRootPeer'
                                }
                            }
                        )
                    }
                    @{
                        'all' = @(
                            @{
                                'field' = 'provenTimeRole'
                                'op' = 'eq'
                                'value' = 'DomainMember'
                            }
                            @{
                                'field' = 'effectiveConfiguredTimeMode'
                                'op' = 'ne'
                                'value' = @{
                                    'parameter' = 'requiredMemberMode'
                                }
                            }
                        )
                    }
                )
            }
            'parameters' = @{
                'requiredRootPeer' = $null
                'requiredMemberMode' = 'DomainHierarchy'
            }
            'each' = @('provenTimeRole')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveConfiguredTimeMode', 'effectiveConfiguredTimePeer', 'provenTimeRole')
            'needsBinding' = @('requiredRootPeer')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ntp.source.hierarchy'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ntp.synchronization'
            'family' = 'TimeSample'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'observedSynchronizationState'
                'op' = 'eq'
                'value' = 'Unsynchronized'
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('observedSynchronizationState')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ntp.synchronization'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ntp.measured.offset'
            'family' = 'TimeSample'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'absoluteOffsetLowerBoundMs'
                'op' = 'gt'
                'value' = @{
                    'parameter' = 'maxAbsoluteOffsetMs'
                }
            }
            'parameters' = @{
                'maxAbsoluteOffsetMs' = 100
            }
            'each' = @('reference', 'sample')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'a measurement interval wholly on one side of the decision boundary', 'interval from authenticated compatible paired samples')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('absoluteOffsetLowerBoundMs', 'absoluteOffsetUpperBoundMs')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ntp.measured.offset'
            'severity' = 'Review'
            'profileBindings' = @()
            'evidenceGate' = 'For a nonfinding require absoluteOffsetUpperBoundMs within limit. Otherwise an undecided interval remains Unknown.'
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.pki.certificate.binding'
            'family' = 'EndpointCertificate'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'not' = @{
                            'field' = 'certificateValidatedEndpointIds'
                            'op' = 'contains'
                            'value' = @{
                                'ref' = 'expectedEndpointId'
                            }
                        }
                    }
                    @{
                        'field' = 'boundEndpointRole'
                        'op' = 'ne'
                        'value' = @{
                            'ref' = 'expectedEndpointRole'
                        }
                    }
                )
            }
            'parameters' = @{}
            'each' = @('endpoint', 'role')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('boundEndpointRole', 'certificateValidatedEndpointIds')
            'needsBinding' = @('expectedEndpointId', 'expectedEndpointRole')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.pki.certificate.binding'
            'severity' = 'Review'
            'profileBindings' = @('expectedEndpointId', 'expectedEndpointRole')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.pki.certificate.chain'
            'family' = 'EndpointCertificate'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'chainRootId'
                        'op' = 'notIn'
                        'value' = @{
                            'parameter' = 'approvedTrustRootIds'
                        }
                    }
                    @{
                        'field' = 'verifiedChainPolicyViolationCount'
                        'op' = 'gt'
                        'value' = 0
                    }
                )
            }
            'parameters' = @{
                'approvedTrustRootIds' = $null
            }
            'each' = @('endpoint', 'trustPolicy')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('chainRootId', 'verifiedChainPolicyViolationCount')
            'needsBinding' = @('approvedTrustRootIds')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.pki.certificate.chain'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.pki.certificate.usage'
            'family' = 'EndpointCertificate'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'authorizedCertificateUsages'
                    'op' = 'contains'
                    'value' = @{
                        'parameter' = 'requiredUsage'
                    }
                }
            }
            'parameters' = @{
                'requiredUsage' = 'ServerAuthentication'
            }
            'each' = @('endpoint', 'purpose')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('authorizedCertificateUsages')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.pki.certificate.usage'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.pki.certificate.expiry'
            'family' = 'EndpointCertificate'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'certificateNotBeforeUtc'
                        'op' = 'gt'
                        'value' = @{
                            'ref' = 'observationUtc'
                        }
                    }
                    @{
                        'field' = 'certificateNotAfterUtc'
                        'op' = 'lt'
                        'value' = @{
                            'ref' = 'observationUtc'
                        }
                    }
                    @{
                        'field' = 'remainingLifetimeSecondsAtReference'
                        'op' = 'lt'
                        'value' = @{
                            'parameter' = 'minimumRemainingSeconds'
                        }
                    }
                )
            }
            'parameters' = @{
                'minimumRemainingSeconds' = 1209600
            }
            'each' = @('endpoint', 'observationTime')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('certificateNotAfterUtc', 'certificateNotBeforeUtc', 'remainingLifetimeSecondsAtReference', 'observationUtc')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.pki.certificate.expiry'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.dormant.user'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'confirmedInactivityLowerBoundDays'
                'op' = 'gt'
                'value' = @{
                    'parameter' = 'limitDays'
                }
            }
            'parameters' = @{
                'limitDays' = 90
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'a measurement interval wholly on one side of the decision boundary')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('confirmedInactivityLowerBoundDays', 'confirmedInactivityUpperBoundDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.dormant.user'
            'severity' = 'Review'
            'profileBindings' = @()
            'evidenceGate' = 'For a nonfinding require recent activity or a qualified upper bound within the limit.'
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.dormant.computer'
            'family' = 'Computer'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'confirmedInactivityLowerBoundDays'
                'op' = 'gt'
                'value' = @{
                    'parameter' = 'limitDays'
                }
            }
            'parameters' = @{
                'limitDays' = 90
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'a measurement interval wholly on one side of the decision boundary')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('confirmedInactivityLowerBoundDays', 'confirmedInactivityUpperBoundDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.dormant.computer'
            'severity' = 'Review'
            'profileBindings' = @()
            'evidenceGate' = 'For a nonfinding require recent activity or a qualified upper bound within the limit.'
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.disabled.user'
            'family' = 'User'
            'kind' = 'stateObservation'
            'applies' = $true
            'when' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review observed context only. No automatic action.'
            'facts' = @('enabled')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.disabled.user'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.disabled.computer'
            'family' = 'Computer'
            'kind' = 'stateObservation'
            'applies' = $true
            'when' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review observed context only. No automatic action.'
            'facts' = @('enabled')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.disabled.computer'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.password.age'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'passwordAgeDays'
                'op' = 'gt'
                'value' = @{
                    'parameter' = 'limitDays'
                }
            }
            'parameters' = @{
                'limitDays' = 90
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('passwordAgeDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.password.age'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.hygiene.forced.password.reset'
            'family' = 'User'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'forcedChangeRequired'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'field' = 'changeRequiredAtNextLogon'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'subject-specific policy precedence', 'compatible effective interval')
            'guidance' = 'Have the identity owner review the specific account, group or relationship and its qualified dependencies.'
            'facts' = @('changeRequiredAtNextLogon', 'forcedChangeRequired')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.hygiene.forced.password.reset'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
    )
}
