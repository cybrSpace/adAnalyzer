# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'playbook.legacy.configured.availability'
            'family' = 'ServiceEndpoint'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredProtocols'
                'op' = 'contains'
                'value' = @{
                    'ref' = 'selectedVariant'
                }
            }
            'parameters' = @{
                'disallowedVariants' = $null
            }
            'each' = @('disallowedVariants', 'role')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent binding of service and role to the exact protocol or cipher variant')
            'guidance' = 'Confirm the affected service, version, role and time window. Keep configuration and observed use separate.'
            'facts' = @('configuredProtocols', 'selectedVariant')
            'needsBinding' = @('disallowedVariants')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.legacy.configured.availability'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.legacy.tls10.11'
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
                'disallowedVariants' = @('TLS1.0', 'TLS1.1')
            }
            'each' = @('disallowedVariants', 'role', 'observationWindow')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent binding of service and role to the exact protocol or cipher variant')
            'guidance' = 'Confirm the affected service, version, role and time window. Keep configuration and observed use separate.'
            'facts' = @('observedProtocols', 'selectedVariant')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.legacy.tls10.11'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.legacy.ntlmv1'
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
                'disallowedVariants' = @('NTLMv1')
            }
            'each' = @('disallowedVariants', 'role', 'observationWindow')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent binding of service and role to the exact protocol or cipher variant')
            'guidance' = 'Confirm the affected service, version, role and time window. Keep configuration and observed use separate.'
            'facts' = @('observedProtocols', 'selectedVariant')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.legacy.ntlmv1'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.legacy.smbv1'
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
                'disallowedVariants' = @('SMBv1')
            }
            'each' = @('disallowedVariants', 'role', 'observationWindow')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent binding of service and role to the exact protocol or cipher variant')
            'guidance' = 'Confirm the affected service, version, role and time window. Keep configuration and observed use separate.'
            'facts' = @('observedProtocols', 'selectedVariant')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.legacy.smbv1'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.legacy.lm'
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
            'configuredCheckId' = 'playbook.legacy.lm'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.legacy.digest'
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
            'configuredCheckId' = 'playbook.legacy.digest'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.weak.cipher.des'
            'family' = 'ServiceEndpoint'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'observedCiphers'
                'op' = 'contains'
                'value' = @{
                    'ref' = 'selectedVariant'
                }
            }
            'parameters' = @{
                'disallowedVariants' = @('DES')
            }
            'each' = @('disallowedVariants', 'role', 'observationWindow', 'protocol')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent binding of service and role to the exact protocol or cipher variant')
            'guidance' = 'Confirm the affected service, version, role and time window. Keep configuration and observed use separate.'
            'facts' = @('observedCiphers', 'selectedVariant')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.weak.cipher.des'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.weak.cipher.configured.availability'
            'family' = 'ServiceEndpoint'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'configuredCiphers'
                'op' = 'contains'
                'value' = @{
                    'ref' = 'selectedVariant'
                }
            }
            'parameters' = @{
                'disallowedVariants' = @('DES', '3DES', 'RC4')
            }
            'each' = @('disallowedVariants', 'role', 'protocol')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent binding of service and role to the exact protocol or cipher variant')
            'guidance' = 'Confirm the affected service, version, role and time window. Keep configuration and observed use separate.'
            'facts' = @('configuredCiphers', 'selectedVariant')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.weak.cipher.configured.availability'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.weak.cipher.3des'
            'family' = 'ServiceEndpoint'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'observedCiphers'
                'op' = 'contains'
                'value' = @{
                    'ref' = 'selectedVariant'
                }
            }
            'parameters' = @{
                'disallowedVariants' = @('3DES')
            }
            'each' = @('disallowedVariants', 'role', 'observationWindow', 'protocol')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent binding of service and role to the exact protocol or cipher variant')
            'guidance' = 'Confirm the affected service, version, role and time window. Keep configuration and observed use separate.'
            'facts' = @('observedCiphers', 'selectedVariant')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.weak.cipher.3des'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.weak.cipher.rc4'
            'family' = 'ServiceEndpoint'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'observedCiphers'
                'op' = 'contains'
                'value' = @{
                    'ref' = 'selectedVariant'
                }
            }
            'parameters' = @{
                'disallowedVariants' = @('RC4')
            }
            'each' = @('disallowedVariants', 'role', 'observationWindow', 'protocol')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'independent binding of service and role to the exact protocol or cipher variant')
            'guidance' = 'Confirm the affected service, version, role and time window. Keep configuration and observed use separate.'
            'facts' = @('observedCiphers', 'selectedVariant')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.weak.cipher.rc4'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dns.name.servers.and.resolvers.nameservers'
            'family' = 'DnsZone'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'nameServers'
                    'op' = 'setEq'
                    'value' = @{
                        'parameter' = 'expected'
                    }
                }
            }
            'parameters' = @{
                'expected' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review this exact server or zone with the DNS owner. Preserve unverified replication and coverage as limitations.'
            'facts' = @('nameServers')
            'needsBinding' = @('expected')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dns.name.servers.and.resolvers.nameservers'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dns.name.servers.and.resolvers.roothints'
            'family' = 'DnsResolver'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'rootHints'
                    'op' = 'setEq'
                    'value' = @{
                        'parameter' = 'expected'
                    }
                }
            }
            'parameters' = @{
                'expected' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review this exact server or zone with the DNS owner. Preserve unverified replication and coverage as limitations.'
            'facts' = @('rootHints')
            'needsBinding' = @('expected')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dns.name.servers.and.resolvers.roothints'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dns.name.servers.and.resolvers.forwarders'
            'family' = 'DnsResolver'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'forwarders'
                    'op' = 'setEq'
                    'value' = @{
                        'parameter' = 'expected'
                    }
                }
            }
            'parameters' = @{
                'expected' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review this exact server or zone with the DNS owner. Preserve unverified replication and coverage as limitations.'
            'facts' = @('forwarders')
            'needsBinding' = @('expected')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dns.name.servers.and.resolvers.forwarders'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dns.name.servers.and.resolvers.fallbackenabled'
            'family' = 'DnsResolver'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'fallbackEnabled'
                'op' = 'ne'
                'value' = @{
                    'parameter' = 'expected'
                }
            }
            'parameters' = @{
                'expected' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review this exact server or zone with the DNS owner. Preserve unverified replication and coverage as limitations.'
            'facts' = @('fallbackEnabled')
            'needsBinding' = @('expected')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dns.name.servers.and.resolvers.fallbackenabled'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dns.aging.and.scavenging.serverscavengingenabled'
            'family' = 'DnsServer'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'serverScavengingEnabled'
                'op' = 'ne'
                'value' = @{
                    'parameter' = 'expected'
                }
            }
            'parameters' = @{
                'expected' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review this exact server or zone with the DNS owner. Preserve unverified replication and coverage as limitations.'
            'facts' = @('serverScavengingEnabled')
            'needsBinding' = @('expected')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dns.aging.and.scavenging.serverscavengingenabled'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dns.aging.and.scavenging.zoneagingenabled'
            'family' = 'DnsZone'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'zoneAgingEnabled'
                'op' = 'ne'
                'value' = @{
                    'parameter' = 'expected'
                }
            }
            'parameters' = @{
                'expected' = $null
            }
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review this exact server or zone with the DNS owner. Preserve unverified replication and coverage as limitations.'
            'facts' = @('zoneAgingEnabled')
            'needsBinding' = @('expected')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dns.aging.and.scavenging.zoneagingenabled'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dns.aging.and.scavenging.record'
            'family' = 'DnsRecord'
            'kind' = 'decision'
            'applies' = @{
                'field' = 'scavengingEligible'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'field' = 'recordAgeSeconds'
                'op' = 'gt'
                'value' = @{
                    'ref' = 'eligibleAgeLimitSeconds'
                }
            }
            'parameters' = @{}
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference')
            'guidance' = 'Review this exact server or zone with the DNS owner. Preserve unverified replication and coverage as limitations.'
            'facts' = @('recordAgeSeconds', 'scavengingEligible')
            'needsBinding' = @('eligibleAgeLimitSeconds')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dns.aging.and.scavenging.record'
            'severity' = 'Review'
            'profileBindings' = @('eligibleAgeLimitSeconds')
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dns.dynamic.update.mode'
            'family' = 'DnsZone'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'field' = 'updateMode'
                'op' = 'ne'
                'value' = @{
                    'parameter' = 'approvedMode'
                }
            }
            'parameters' = @{
                'approvedMode' = $null
            }
            'each' = @('server', 'replicationContext')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'qualified server and replication context for this zone')
            'guidance' = 'Review this exact server or zone with the DNS owner. Preserve unverified replication and coverage as limitations.'
            'facts' = @('updateMode')
            'needsBinding' = @('approvedMode')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dns.dynamic.update.mode'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
        @{
            'id' = 'playbook.dns.dynamic.update.authority'
            'family' = 'DnsZone'
            'kind' = 'decision'
            'applies' = $true
            'when' = @{
                'not' = @{
                    'field' = 'authorizedUpdaterIds'
                    'op' = 'subsetOf'
                    'value' = @{
                        'parameter' = 'approvedUpdaterIds'
                    }
                }
            }
            'parameters' = @{
                'approvedUpdaterIds' = $null
            }
            'each' = @('server', 'replicationContext')
            'requires' = @('stable scoped identity', 'current observation and reader authority', 'sufficient visibility for this inference', 'qualified server and replication context for this zone')
            'guidance' = 'Review this exact server or zone with the DNS owner. Preserve unverified replication and coverage as limitations.'
            'facts' = @('authorizedUpdaterIds')
            'needsBinding' = @('approvedUpdaterIds')
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'playbook.dns.dynamic.update.authority'
            'severity' = 'Review'
            'profileBindings' = @()
            'catalog' = 'HardeningPlaybook'
        }
    )
}
