# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'playbook.dc.audit.effective.subcategory'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveRequiredFlagEnabled'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{
                'requiredAuditFlag' = @('Success', 'Failure')
                'auditSubcategory' = @('Logon', 'CredentialValidation')
            }
            'each' = @('auditSubcategory', 'requiredAuditFlag')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveRequiredFlagEnabled')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.audit.effective.subcategory'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.audit.delivery'
            'family' = 'AuditEvent'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'all' = @(
                            @{
                                'field' = 'collectorMatch'
                                'op' = 'eq'
                                'value' = 'Delivered'
                            }
                            @{
                                'field' = 'deliveryDelaySeconds'
                                'op' = 'gt'
                                'value' = @{
                                    'parameter' = 'deliveryDeadlineSeconds'
                                }
                            }
                        )
                    }
                    @{
                        'all' = @(
                            @{
                                'field' = 'collectorMatch'
                                'op' = 'eq'
                                'value' = 'NoMatch'
                            }
                            @{
                                'field' = 'completeCollectorSecondsSinceSource'
                                'op' = 'gt'
                                'value' = @{
                                    'parameter' = 'deliveryDeadlineSeconds'
                                }
                            }
                        )
                    }
                )
            }
            'parameters' = @{
                'deliveryDeadlineSeconds' = 300
            }
            'each' = @('sourceEvent', 'collector')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('collectorMatch', 'completeCollectorSecondsSinceSource', 'deliveryDelaySeconds')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.audit.delivery'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.audit.retention.window'
            'family' = 'AuditCollector'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'verifiedRetainedSecondsInWindow'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'requiredWindowSeconds'
                }
            }
            'parameters' = @{
                'requiredWindowSeconds' = 86400
            }
            'each' = @('window')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('verifiedRetainedSecondsInWindow')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.audit.retention.window'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ntlm.refuse.lm.and.ntlmv1'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveServerAcceptedProtocols'
                'op' = 'contains'
                'value' = @{
                    'ref' = 'protocol'
                }
            }
            'parameters' = @{
                'protocol' = @('LM', 'NTLMv1')
            }
            'each' = @('protocol')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveServerAcceptedProtocols', 'protocol')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ntlm.refuse.lm.and.ntlmv1'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ntlm.client.v2.send'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveClientSendProtocols'
                'op' = 'contains'
                'value' = @{
                    'ref' = 'protocol'
                }
            }
            'parameters' = @{
                'protocol' = @('LM', 'NTLMv1')
            }
            'each' = @('protocol')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveClientSendProtocols', 'protocol')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ntlm.client.v2.send'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ntlm.observed.legacy.protocol'
            'family' = 'AuthenticationEvent'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'observedAuthenticationVersion'
                'op' = 'in'
                'value' = @('LM', 'NTLMv1')
            }
            'parameters' = @{}
            'each' = @('endpoint', 'role', 'window')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('observedAuthenticationVersion')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ntlm.observed.legacy.protocol'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ntlm.audit.incoming'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveIncomingNtlmAudit'
                'op' = 'ne'
                'value' = 'AllIncoming'
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveIncomingNtlmAudit')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ntlm.audit.incoming'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ntlm.audit.domain.authentication'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveDomainNtlmAudit'
                'op' = 'ne'
                'value' = 'AllDomainEvents'
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveDomainNtlmAudit')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ntlm.audit.domain.authentication'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.netlogon.opportunistic.encryption'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveMemberEncryptSecureChannelWhenPossible'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'each' = @('channel')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveMemberEncryptSecureChannelWhenPossible')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.netlogon.opportunistic.encryption'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.smb1.conditional.client.signing'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'applicableDialect'
                'op' = 'eq'
                'value' = 'SMB1'
            }
            'when' = @{
                'field' = 'effectiveSmb1ClientSignIfAgreed'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'each' = @('dialect')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('applicableDialect', 'effectiveSmb1ClientSignIfAgreed')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.smb1.conditional.client.signing'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.modern.smb.required.client.signing'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'applicableDialect'
                'op' = 'eq'
                'value' = 'ModernSMB'
            }
            'when' = @{
                'field' = 'effectiveModernSmbClientRequireSigning'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'each' = @('dialect')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('applicableDialect', 'effectiveModernSmbClientRequireSigning')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.modern.smb.required.client.signing'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.smb1.conditional.server.signing'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'applicableDialect'
                'op' = 'eq'
                'value' = 'SMB1'
            }
            'when' = @{
                'field' = 'effectiveSmb1ServerSignIfAgreed'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'each' = @('dialect')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('applicableDialect', 'effectiveSmb1ServerSignIfAgreed')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.smb1.conditional.server.signing'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.modern.smb.required.server.signing'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'applicableDialect'
                'op' = 'eq'
                'value' = 'ModernSMB'
            }
            'when' = @{
                'field' = 'effectiveModernSmbServerRequireSigning'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'each' = @('dialect')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('applicableDialect', 'effectiveModernSmbServerRequireSigning')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.modern.smb.required.server.signing'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ldap.channel.binding.when.supported'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveLdapServerChannelBinding'
                'op' = 'ne'
                'value' = 'WhenSupported'
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveLdapServerChannelBinding')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ldap.channel.binding.when.supported'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ldap.client.negotiate.signing'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveLdapClientSigning'
                'op' = 'ne'
                'value' = 'NegotiateSigning'
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveLdapClientSigning')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ldap.client.negotiate.signing'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.ldap.server.requires.signing'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'effectiveLdapServerSigning'
                'op' = 'ne'
                'value' = 'RequireSigning'
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review the named control on the applicable controller and evidence level. Do not infer runtime behavior from a policy setting.'
            'facts' = @('effectiveLdapServerSigning')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.ldap.server.requires.signing'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.right.network.access'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredNetworkAccessSids'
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
            'facts' = @('configuredNetworkAccessSids')
            'needsBinding' = @('approvedSids')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.right.network.access'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.effective.right.network.access'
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
            'facts' = @('effectiveNetworkAccessAllowSids', 'effectiveNetworkAccessDenySids', 'principalAllowTokenSids', 'principalDenyTokenSids', 'principalOutsideApprovedScope')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.effective.right.network.access'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.right.bypass.traverse'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredBypassTraverseSids'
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
            'facts' = @('configuredBypassTraverseSids')
            'needsBinding' = @('approvedSids')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.right.bypass.traverse'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dc.right.deny.network.access'
            'family' = 'DomainController'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'configuredDenyNetworkAccessSids'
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
            'facts' = @('configuredDenyNetworkAccessSids')
            'needsBinding' = @('approvedSids')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dc.right.deny.network.access'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
    )
}
