# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'playbook.dc.effective.named.network.denial'
            'family' = 'PrincipalAuthorization'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'principalRequiresDenial'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'principalAllowTokenSids'
                        'op' = 'intersects'
                        'value' = @{
                            'ref' = 'effectiveNetworkAccessAllowSids'
                        }
                    }
                    @{
                        'not' = @{
                            'field' = 'principalDenyTokenSids'
                            'op' = 'intersects'
                            'value' = @{
                                'ref' = 'effectiveNetworkAccessDenySids'
                            }
                        }
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveNetworkAccessAllowSids', 'effectiveNetworkAccessDenySids', 'principalAllowTokenSids', 'principalDenyTokenSids', 'principalRequiresDenial')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.effective.named.network.denial'
            'severity' = 'Review'
            'profileBindings' = @()
            'evidenceGate' = 'Absence of a matching allow by itself cannot prove that the required denial is in force. Require the effective deny for a scoped nonfinding.'
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.right.batch.logon'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredBatchLogonSids'
                    'op' = 'setEq'
                    'value' = @{
                        'parameter' = 'approvedSids'
                    }
                }
            }
            'parameters' = @{
                'approvedSids' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredBatchLogonSids')
            'needsBinding' = @('approvedSids')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.right.batch.logon'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.effective.right.batch.logon'
            'family' = 'PrincipalAuthorization'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'principalOutsideApprovedScope'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'principalAllowTokenSids'
                        'op' = 'intersects'
                        'value' = @{
                            'ref' = 'effectiveBatchLogonAllowSids'
                        }
                    }
                    @{
                        'not' = @{
                            'field' = 'principalDenyTokenSids'
                            'op' = 'intersects'
                            'value' = @{
                                'ref' = 'effectiveBatchLogonDenySids'
                            }
                        }
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveBatchLogonAllowSids', 'effectiveBatchLogonDenySids', 'principalAllowTokenSids', 'principalDenyTokenSids', 'principalOutsideApprovedScope')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.effective.right.batch.logon'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.right.service.logon'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredServiceLogonSids'
                    'op' = 'setEq'
                    'value' = @{
                        'parameter' = 'approvedSids'
                    }
                }
            }
            'parameters' = @{
                'approvedSids' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredServiceLogonSids')
            'needsBinding' = @('approvedSids')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.right.service.logon'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.effective.right.service.logon'
            'family' = 'PrincipalAuthorization'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'principalOutsideApprovedScope'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'principalAllowTokenSids'
                        'op' = 'intersects'
                        'value' = @{
                            'ref' = 'effectiveServiceLogonAllowSids'
                        }
                    }
                    @{
                        'not' = @{
                            'field' = 'principalDenyTokenSids'
                            'op' = 'intersects'
                            'value' = @{
                                'ref' = 'effectiveServiceLogonDenySids'
                            }
                        }
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveServiceLogonAllowSids', 'effectiveServiceLogonDenySids', 'principalAllowTokenSids', 'principalDenyTokenSids', 'principalOutsideApprovedScope')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.effective.right.service.logon'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.right.local.logon'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredLocalLogonSids'
                    'op' = 'setEq'
                    'value' = @{
                        'parameter' = 'approvedSids'
                    }
                }
            }
            'parameters' = @{
                'approvedSids' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredLocalLogonSids')
            'needsBinding' = @('approvedSids')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.right.local.logon'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.effective.right.local.logon'
            'family' = 'PrincipalAuthorization'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'principalOutsideApprovedScope'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'principalAllowTokenSids'
                        'op' = 'intersects'
                        'value' = @{
                            'ref' = 'effectiveLocalLogonAllowSids'
                        }
                    }
                    @{
                        'not' = @{
                            'field' = 'principalDenyTokenSids'
                            'op' = 'intersects'
                            'value' = @{
                                'ref' = 'effectiveLocalLogonDenySids'
                            }
                        }
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveLocalLogonAllowSids', 'effectiveLocalLogonDenySids', 'principalAllowTokenSids', 'principalDenyTokenSids', 'principalOutsideApprovedScope')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.effective.right.local.logon'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.right.rdp.logon'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredRdpLogonSids'
                    'op' = 'setEq'
                    'value' = @{
                        'parameter' = 'approvedSids'
                    }
                }
            }
            'parameters' = @{
                'approvedSids' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredRdpLogonSids')
            'needsBinding' = @('approvedSids')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.right.rdp.logon'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.effective.right.rdp.logon'
            'family' = 'PrincipalAuthorization'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'principalOutsideApprovedScope'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'principalAllowTokenSids'
                        'op' = 'intersects'
                        'value' = @{
                            'ref' = 'effectiveRdpLogonAllowSids'
                        }
                    }
                    @{
                        'not' = @{
                            'field' = 'principalDenyTokenSids'
                            'op' = 'intersects'
                            'value' = @{
                                'ref' = 'effectiveRdpLogonDenySids'
                            }
                        }
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveRdpLogonAllowSids', 'effectiveRdpLogonDenySids', 'principalAllowTokenSids', 'principalDenyTokenSids', 'principalOutsideApprovedScope')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.effective.right.rdp.logon'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.uac.approval.mode'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveAdminApprovalMode'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveAdminApprovalMode')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.uac.approval.mode'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.uac.built.in.administrator.mode'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredBuiltInAdministratorApproval'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredBuiltInAdministratorApproval')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.uac.built.in.administrator.mode'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.uac.effective.subordinate.behavior'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'all' = @(
                            @{
                                'field' = 'elevationContext'
                                'op' = 'eq'
                                'value' = 'BuiltInAdministrator'
                            }
                            @{
                                'field' = 'observedApprovalBehavior'
                                'op' = 'ne'
                                'value' = @{
                                    'parameter' = 'expectedBuiltInBehavior'
                                }
                            }
                        )
                    }
                    @{
                        'all' = @(
                            @{
                                'field' = 'elevationContext'
                                'op' = 'eq'
                                'value' = 'AdministratorConsent'
                            }
                            @{
                                'field' = 'observedConsentBehavior'
                                'op' = 'ne'
                                'value' = @{
                                    'parameter' = 'expectedConsentBehavior'
                                }
                            }
                        )
                    }
                )
            }
            'parameters' = @{
                'expectedBuiltInBehavior' = 'ApprovalRequired'
                'expectedConsentBehavior' = 'PromptForConsent'
            }
            'each' = @('elevationContext')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'applicable controlling mode and qualified observed behavior')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('elevationContext', 'observedApprovalBehavior', 'observedConsentBehavior')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.uac.effective.subordinate.behavior'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.uac.admin.elevation.consent'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredAdminElevationPrompt'
                'op' = 'ne'
                'value' = 'PromptForConsent'
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredAdminElevationPrompt')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.uac.admin.elevation.consent'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.spooler.disabled.startup'
            'family' = 'HostService'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'spoolerInventoryState'
                        'op' = 'eq'
                        'value' = 'Present'
                    }
                    @{
                        'field' = 'configuredSpoolerStartMode'
                        'op' = 'ne'
                        'value' = 'Disabled'
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'an identified present service or independently proven absence', 'current decisive service field for any present service')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredSpoolerStartMode', 'spoolerInventoryState')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $false
            'configuredCheckId' = 'playbook.dc.spooler.disabled.startup'
            'severity' = 'Review'
            'profileBindings' = @()
            'evidenceGate' = 'Present requires its decisive field. Only Present or confirmed Absent qualify. Missing or partial service inventory cannot prove absence.'
            'catalog' = 'HardeningPlaybook'
            'held' = $true
        }
        @{
            'id' = 'playbook.dc.spooler.stopped.runtime'
            'family' = 'HostService'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'spoolerInventoryState'
                        'op' = 'eq'
                        'value' = 'Present'
                    }
                    @{
                        'field' = 'currentSpoolerState'
                        'op' = 'eq'
                        'value' = 'Running'
                    }
                )
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'an identified present service or independently proven absence', 'current decisive service field for any present service')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('currentSpoolerState', 'spoolerInventoryState')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $false
            'configuredCheckId' = 'playbook.dc.spooler.stopped.runtime'
            'severity' = 'Review'
            'profileBindings' = @()
            'evidenceGate' = 'Present requires its decisive field. Only Present or confirmed Absent qualify. Missing or partial service inventory cannot prove absence.'
            'catalog' = 'HardeningPlaybook'
            'held' = $true
        }
        @{
            'id' = 'playbook.dc.anonymous.sam.configured'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredRestrictAnonymousSam'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredRestrictAnonymousSam')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.anonymous.sam.configured'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.anonymous.sam.effective'
            'family' = 'Host'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'all' = @(
                            @{
                                'field' = 'enumerationScope'
                                'op' = 'eq'
                                'value' = 'SamOnly'
                            }
                            @{
                                'field' = 'observedAnonymousSamEnumeration'
                                'op' = 'eq'
                                'value' = 'Allowed'
                            }
                        )
                    }
                    @{
                        'all' = @(
                            @{
                                'field' = 'enumerationScope'
                                'op' = 'eq'
                                'value' = 'SamAndShares'
                            }
                            @{
                                'field' = 'observedAnonymousSamAndSharesEnumeration'
                                'op' = 'eq'
                                'value' = 'Allowed'
                            }
                        )
                    }
                )
            }
            'parameters' = @{}
            'each' = @('enumerationScope')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('enumerationScope', 'observedAnonymousSamAndSharesEnumeration', 'observedAnonymousSamEnumeration')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.anonymous.sam.effective'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.anonymous.shares.known.empty'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredAnonymousShareCount'
                'op' = 'gt'
                'value' = 0
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('configuredAnonymousShareCount')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.anonymous.shares.known.empty'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
    )
}
