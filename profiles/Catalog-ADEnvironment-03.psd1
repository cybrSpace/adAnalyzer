# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'user.encryption.des'
            'applies' = @{
                'not' = @{
                    'all' = @(
                        @{
                            'field' = 'enabled'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'wellKnownSid'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'days.whenChanged'
                            'op' = 'gte'
                            'value' = 30
                        }
                    )
                }
            }
            'when' = @{
                'field' = 'userAccountControl.flags'
                'op' = 'contains'
                'value' = 'USE_DES_KEY_ONLY'
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'userAccountControl')
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('days.whenChanged', 'enabled', 'userAccountControl.flags', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.encryption.des'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.password.optional'
            'applies' = @{
                'not' = @{
                    'all' = @(
                        @{
                            'field' = 'enabled'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'wellKnownSid'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'days.whenChanged'
                            'op' = 'gte'
                            'value' = 30
                        }
                    )
                }
            }
            'when' = @{
                'field' = 'userAccountControl.flags'
                'op' = 'contains'
                'value' = 'PASSWD_NOTREQD'
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'userAccountControl')
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('days.whenChanged', 'enabled', 'userAccountControl.flags', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.password.optional'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.kerberos.preauth.optional'
            'applies' = @{
                'not' = @{
                    'all' = @(
                        @{
                            'field' = 'enabled'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'wellKnownSid'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'days.whenChanged'
                            'op' = 'gte'
                            'value' = 30
                        }
                    )
                }
            }
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'userAccountControl.flags'
                        'op' = 'contains'
                        'value' = 'DONT_REQ_PREAUTH'
                    }
                    @{
                        'field' = 'userAccountControl.flags'
                        'op' = 'contains'
                        'value' = 'DONT_REQUIRE_PREAUTH'
                    }
                )
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'userAccountControl')
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('days.whenChanged', 'enabled', 'userAccountControl.flags', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.kerberos.preauth.optional'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.delegation.protocol.transition'
            'applies' = @{
                'not' = @{
                    'all' = @(
                        @{
                            'field' = 'enabled'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'wellKnownSid'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'days.whenChanged'
                            'op' = 'gte'
                            'value' = 30
                        }
                    )
                }
            }
            'when' = @{
                'field' = 'userAccountControl.flags'
                'op' = 'contains'
                'value' = 'TRUSTED_TO_AUTH_FOR_DELEGATION'
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'userAccountControl')
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('days.whenChanged', 'enabled', 'userAccountControl.flags', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.delegation.protocol.transition'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.delegation.unconstrained'
            'applies' = @{
                'not' = @{
                    'all' = @(
                        @{
                            'field' = 'enabled'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'wellKnownSid'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'days.whenChanged'
                            'op' = 'gte'
                            'value' = 30
                        }
                    )
                }
            }
            'when' = @{
                'field' = 'userAccountControl.flags'
                'op' = 'contains'
                'value' = 'TRUSTED_FOR_DELEGATION'
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'userAccountControl')
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('days.whenChanged', 'enabled', 'userAccountControl.flags', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.delegation.unconstrained'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.personal.privileged.membership'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'enabled'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'acctType'
                        'op' = 'eq'
                        'value' = 'personal'
                    }
                )
            }
            'when' = @{
                'field' = 'privilegedGroup.count'
                'op' = 'gt'
                'value' = 0
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'SID', 'primaryGroupID', 'group distinguishedName, objectSid and memberOf', 'membership resolution status', 'domainSid', 'rootDomainSid', 'Get-ADAnalyzerPrivilegedSids', 'Policy.PrivilegedSids')
            'parameters' = @{
                'Policy.PrivilegedSids' = @()
            }
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('acctType', 'enabled', 'privilegeResolution', 'privilegedGroup.count')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.personal.privileged.membership'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.service.privileged.membership'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'enabled'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'acctType'
                        'op' = 'eq'
                        'value' = 'non-personal'
                    }
                )
            }
            'when' = @{
                'field' = 'privilegedGroup.count'
                'op' = 'gt'
                'value' = 0
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'SID', 'primaryGroupID', 'group distinguishedName, objectSid and memberOf', 'membership resolution status', 'domainSid', 'rootDomainSid', 'Get-ADAnalyzerPrivilegedSids', 'Policy.PrivilegedSids')
            'parameters' = @{
                'Policy.PrivilegedSids' = @()
            }
            'family' = 'User'
            'severity' = 'Validate'
            'kind' = 'review'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('acctType', 'enabled', 'privilegeResolution', 'privilegedGroup.count')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.service.privileged.membership'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.admincount.without.privileged.membership'
            'applies' = @{
                'all' = @(
                    @{
                        'not' = @{
                            'all' = @(
                                @{
                                    'field' = 'enabled'
                                    'op' = 'eq'
                                    'value' = $false
                                }
                                @{
                                    'field' = 'wellKnownSid'
                                    'op' = 'eq'
                                    'value' = $false
                                }
                                @{
                                    'field' = 'days.whenChanged'
                                    'op' = 'gte'
                                    'value' = 30
                                }
                            )
                        }
                    }
                    @{
                        'field' = 'wellKnownSid'
                        'op' = 'eq'
                        'value' = $false
                    }
                    @{
                        'field' = 'adminCount'
                        'op' = 'eq'
                        'value' = 1
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'privilegeResolution'
                        'op' = 'eq'
                        'value' = 'Complete'
                    }
                    @{
                        'field' = 'privilegedGroup.count'
                        'op' = 'eq'
                        'value' = 0
                    }
                )
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'adminCount', 'memberOf', 'primaryGroupID', 'group distinguishedName, objectSid and memberOf', 'membership resolution status', 'Get-ADAnalyzerPrivilegedSids', 'Policy.PrivilegedSids')
            'parameters' = @{
                'Policy.PrivilegedSids' = @()
            }
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('adminCount', 'days.whenChanged', 'enabled', 'privilegeResolution', 'privilegedGroup.count', 'wellKnownSid')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.admincount.without.privileged.membership'
            'evidenceGate' = 'If membership is unresolved and no positive privileged membership was established, return Unknown. Do not issue a negative from the incomplete graph.'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.password.change.denied'
            'applies' = @{
                'not' = @{
                    'all' = @(
                        @{
                            'field' = 'enabled'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'wellKnownSid'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'days.whenChanged'
                            'op' = 'gte'
                            'value' = 30
                        }
                    )
                }
            }
            'when' = @{
                'field' = 'cannotChangePassword'
                'op' = 'eq'
                'value' = $true
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'CannotChangePassword')
            'family' = 'User'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('cannotChangePassword', 'days.whenChanged', 'enabled', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.password.change.denied'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.personal.spn.present'
            'applies' = @{
                'all' = @(
                    @{
                        'not' = @{
                            'all' = @(
                                @{
                                    'field' = 'enabled'
                                    'op' = 'eq'
                                    'value' = $false
                                }
                                @{
                                    'field' = 'wellKnownSid'
                                    'op' = 'eq'
                                    'value' = $false
                                }
                                @{
                                    'field' = 'days.whenChanged'
                                    'op' = 'gte'
                                    'value' = 30
                                }
                            )
                        }
                    }
                    @{
                        'field' = 'acctType'
                        'op' = 'eq'
                        'value' = 'personal'
                    }
                )
            }
            'when' = @{
                'field' = 'servicePrincipalNames.count'
                'op' = 'gt'
                'value' = 0
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'servicePrincipalNames')
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('acctType', 'days.whenChanged', 'enabled', 'servicePrincipalNames.count', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.personal.spn.present'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.service.spn.present'
            'applies' = @{
                'all' = @(
                    @{
                        'not' = @{
                            'all' = @(
                                @{
                                    'field' = 'enabled'
                                    'op' = 'eq'
                                    'value' = $false
                                }
                                @{
                                    'field' = 'wellKnownSid'
                                    'op' = 'eq'
                                    'value' = $false
                                }
                                @{
                                    'field' = 'days.whenChanged'
                                    'op' = 'gte'
                                    'value' = 30
                                }
                            )
                        }
                    }
                    @{
                        'field' = 'acctType'
                        'op' = 'eq'
                        'value' = 'non-personal'
                    }
                )
            }
            'when' = @{
                'field' = 'servicePrincipalNames.count'
                'op' = 'gt'
                'value' = 0
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'servicePrincipalNames')
            'family' = 'User'
            'severity' = 'Validate'
            'kind' = 'review'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('acctType', 'days.whenChanged', 'enabled', 'servicePrincipalNames.count', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.service.spn.present'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.password.change.next.logon'
            'applies' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'range.pwdLastSet'
                        'op' = 'eq'
                        'value' = 'never'
                    }
                    @{
                        'field' = 'days.whenCreated'
                        'op' = 'gt'
                        'value' = 30
                    }
                )
            }
            'requires' = @('enabled', 'whenCreated', 'passwordLastSet', 'assessmentTime')
            'family' = 'User'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('days.whenCreated', 'enabled', 'range.pwdLastSet')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.password.change.next.logon'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.sid.history'
            'applies' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'field' = 'sidHistory.count'
                'op' = 'gt'
                'value' = 0
            }
            'requires' = @('enabled', 'sIDHistory')
            'family' = 'User'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('enabled', 'sidHistory.count')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.sid.history'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.deletion.protected'
            'applies' = @{
                'not' = @{
                    'all' = @(
                        @{
                            'field' = 'enabled'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'wellKnownSid'
                            'op' = 'eq'
                            'value' = $false
                        }
                        @{
                            'field' = 'days.whenChanged'
                            'op' = 'gte'
                            'value' = 30
                        }
                    )
                }
            }
            'when' = @{
                'field' = 'protectedFromAccidentalDeletion'
                'op' = 'eq'
                'value' = $true
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'ProtectedFromAccidentalDeletion')
            'family' = 'User'
            'severity' = 'Validate'
            'kind' = 'review'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('days.whenChanged', 'enabled', 'protectedFromAccidentalDeletion', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.deletion.protected'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'group.owner.missing'
            'applies' = $true
            'when' = @{
                'field' = 'managedBy.empty'
                'op' = 'eq'
                'value' = $true
            }
            'requires' = @('managedBy')
            'family' = 'Group'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review independent ownership and the membership path with the group owner.'
            'facts' = @('managedBy.empty')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'group.owner.missing'
            'catalog' = 'ADEnvironment'
        }
    )
}
