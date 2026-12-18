# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'user.personal.expiration.remaining.2'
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
                    @{
                        'field' = 'Policy.UserPasswordAgeDays'
                        'op' = 'gt'
                        'value' = 0
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.pwdLastSet'
                        'op' = 'gte'
                        'value' = 0
                    }
                    @{
                        'field' = 'personalRemainingDays'
                        'op' = 'eq'
                        'value' = 2
                    }
                )
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordLastSet', 'assessmentTime')
            'parameters' = @{
                'Policy.UserPasswordAgeDays' = 90
            }
            'family' = 'User'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'disabledWhen' = @{
                'field' = 'Policy.UserPasswordAgeDays'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('acctType', 'days.pwdLastSet', 'enabled', 'personalRemainingDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.personal.expiration.remaining.2'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.personal.expiration.remaining.7'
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
                    @{
                        'field' = 'Policy.UserPasswordAgeDays'
                        'op' = 'gt'
                        'value' = 0
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.pwdLastSet'
                        'op' = 'gte'
                        'value' = 0
                    }
                    @{
                        'field' = 'personalRemainingDays'
                        'op' = 'eq'
                        'value' = 7
                    }
                )
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordLastSet', 'assessmentTime')
            'parameters' = @{
                'Policy.UserPasswordAgeDays' = 90
            }
            'family' = 'User'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'disabledWhen' = @{
                'field' = 'Policy.UserPasswordAgeDays'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('acctType', 'days.pwdLastSet', 'enabled', 'personalRemainingDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.personal.expiration.remaining.7'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.personal.expiration.remaining.21'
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
                    @{
                        'field' = 'Policy.UserPasswordAgeDays'
                        'op' = 'gt'
                        'value' = 0
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.pwdLastSet'
                        'op' = 'gte'
                        'value' = 0
                    }
                    @{
                        'field' = 'personalRemainingDays'
                        'op' = 'eq'
                        'value' = 21
                    }
                )
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordLastSet', 'assessmentTime')
            'parameters' = @{
                'Policy.UserPasswordAgeDays' = 90
            }
            'family' = 'User'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'disabledWhen' = @{
                'field' = 'Policy.UserPasswordAgeDays'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('acctType', 'days.pwdLastSet', 'enabled', 'personalRemainingDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.personal.expiration.remaining.21'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.service.expiration.remaining.1.30'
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
                    @{
                        'field' = 'Policy.ServicePasswordAgeDays'
                        'op' = 'gt'
                        'value' = 0
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.pwdLastSet'
                        'op' = 'gte'
                        'value' = 0
                    }
                    @{
                        'field' = 'serviceRemainingDays'
                        'op' = 'gt'
                        'value' = 0
                    }
                    @{
                        'field' = 'serviceRemainingDays'
                        'op' = 'lte'
                        'value' = 30
                    }
                )
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordLastSet', 'assessmentTime')
            'parameters' = @{
                'Policy.ServicePasswordAgeDays' = 365
            }
            'family' = 'User'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'disabledWhen' = @{
                'field' = 'Policy.ServicePasswordAgeDays'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('acctType', 'days.pwdLastSet', 'enabled', 'serviceRemainingDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.service.expiration.remaining.1.30'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.service.expiration.remaining.31.60'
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
                    @{
                        'field' = 'Policy.ServicePasswordAgeDays'
                        'op' = 'gt'
                        'value' = 0
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.pwdLastSet'
                        'op' = 'gte'
                        'value' = 0
                    }
                    @{
                        'field' = 'serviceRemainingDays'
                        'op' = 'gt'
                        'value' = 30
                    }
                    @{
                        'field' = 'serviceRemainingDays'
                        'op' = 'lte'
                        'value' = 60
                    }
                )
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordLastSet', 'assessmentTime')
            'parameters' = @{
                'Policy.ServicePasswordAgeDays' = 365
            }
            'family' = 'User'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'disabledWhen' = @{
                'field' = 'Policy.ServicePasswordAgeDays'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('acctType', 'days.pwdLastSet', 'enabled', 'serviceRemainingDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.service.expiration.remaining.31.60'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.service.expiration.remaining.61.90'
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
                    @{
                        'field' = 'Policy.ServicePasswordAgeDays'
                        'op' = 'gt'
                        'value' = 0
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.pwdLastSet'
                        'op' = 'gte'
                        'value' = 0
                    }
                    @{
                        'field' = 'serviceRemainingDays'
                        'op' = 'gt'
                        'value' = 60
                    }
                    @{
                        'field' = 'serviceRemainingDays'
                        'op' = 'lte'
                        'value' = 90
                    }
                )
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordLastSet', 'assessmentTime')
            'parameters' = @{
                'Policy.ServicePasswordAgeDays' = 365
            }
            'family' = 'User'
            'severity' = 'Warning'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'disabledWhen' = @{
                'field' = 'Policy.ServicePasswordAgeDays'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('acctType', 'days.pwdLastSet', 'enabled', 'serviceRemainingDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.service.expiration.remaining.61.90'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.personal.password.age'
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
                    @{
                        'field' = 'Policy.UserPasswordAgeDays'
                        'op' = 'gt'
                        'value' = 0
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.whenCreated'
                        'op' = 'gt'
                        'value' = 30
                    }
                    @{
                        'any' = @(
                            @{
                                'field' = 'days.pwdLastSet'
                                'op' = 'gte'
                                'value' = @{
                                    'parameter' = 'Policy.UserPasswordAgeDays'
                                }
                            }
                            @{
                                'field' = 'range.pwdLastSet'
                                'op' = 'eq'
                                'value' = 'never'
                            }
                        )
                    }
                )
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordLastSet', 'assessmentTime', 'whenCreated')
            'parameters' = @{
                'Policy.UserPasswordAgeDays' = 90
            }
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'disabledWhen' = @{
                'field' = 'Policy.UserPasswordAgeDays'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('acctType', 'days.pwdLastSet', 'days.whenCreated', 'enabled', 'range.pwdLastSet')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.personal.password.age'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.service.password.age'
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
                    @{
                        'field' = 'Policy.ServicePasswordAgeDays'
                        'op' = 'gt'
                        'value' = 0
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.whenCreated'
                        'op' = 'gt'
                        'value' = 30
                    }
                    @{
                        'any' = @(
                            @{
                                'field' = 'days.pwdLastSet'
                                'op' = 'gte'
                                'value' = @{
                                    'parameter' = 'Policy.ServicePasswordAgeDays'
                                }
                            }
                            @{
                                'field' = 'range.pwdLastSet'
                                'op' = 'eq'
                                'value' = 'never'
                            }
                        )
                    }
                )
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordLastSet', 'assessmentTime', 'whenCreated')
            'parameters' = @{
                'Policy.ServicePasswordAgeDays' = 365
            }
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'disabledWhen' = @{
                'field' = 'Policy.ServicePasswordAgeDays'
                'op' = 'eq'
                'value' = 0
            }
            'facts' = @('acctType', 'days.pwdLastSet', 'days.whenCreated', 'enabled', 'range.pwdLastSet')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.service.password.age'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.inactivity.logon'
            'applies' = @{
                'all' = @(
                    @{
                        'field' = 'enabled'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'wellKnownSid'
                        'op' = 'eq'
                        'value' = $false
                    }
                )
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'days.whenCreated'
                        'op' = 'gte'
                        'value' = @{
                            'parameter' = 'Policy.UserInactivityDays'
                        }
                    }
                    @{
                        'any' = @(
                            @{
                                'field' = 'days.lastlogon'
                                'op' = 'gte'
                                'value' = @{
                                    'parameter' = 'Policy.UserInactivityDays'
                                }
                            }
                            @{
                                'field' = 'range.lastlogon'
                                'op' = 'eq'
                                'value' = 'never'
                            }
                        )
                    }
                )
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenCreated', 'lastLogonDate', 'assessmentTime')
            'parameters' = @{
                'Policy.UserInactivityDays' = 60
            }
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Verify lifecycle dates, use and dependencies independently. No deletion or disablement follows from this observation.'
            'facts' = @('days.lastlogon', 'days.whenCreated', 'enabled', 'range.lastlogon', 'wellKnownSid')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.inactivity.logon'
            'unit' = 'days'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.personal.password.expiration.flag'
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
                'field' = 'passwordNeverExpires'
                'op' = 'eq'
                'value' = $true
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordNeverExpires')
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('acctType', 'enabled', 'passwordNeverExpires')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.personal.password.expiration.flag'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.service.password.expiration.flag'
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
                'field' = 'passwordNeverExpires'
                'op' = 'eq'
                'value' = $false
            }
            'requires' = @('enabled', 'AccountClassification', 'DirectoryObjectClass', 'distinguishedName', 'memberOf', 'approved classification attributes', 'passwordNeverExpires')
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review the service credential lifecycle with its owner. The historical expectation does not recommend nonexpiring credentials.'
            'facts' = @('acctType', 'enabled', 'passwordNeverExpires')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.service.password.expiration.flag'
            'catalog' = 'ADEnvironment'
        }
        @{
            'id' = 'user.password.reversible'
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
                'field' = 'allowedReversiblePasswordEncryption'
                'op' = 'eq'
                'value' = $true
            }
            'requires' = @('enabled', 'SID', 'domainSid', 'rootDomainSid', 'DomainData.GetWellKnownSID', 'whenChanged', 'assessmentTime', 'AllowedReversiblePasswordEncryption')
            'family' = 'User'
            'severity' = 'Defect'
            'kind' = 'decision'
            'guidance' = 'Review source identity and the relevant account facts with the identity owner.'
            'facts' = @('allowedReversiblePasswordEncryption', 'days.whenChanged', 'enabled', 'wellKnownSid')
            'parameters' = @{}
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'user.password.reversible'
            'catalog' = 'ADEnvironment'
        }
    )
}
