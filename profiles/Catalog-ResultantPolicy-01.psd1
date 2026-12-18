# Passive templates. Resolve policy inputs and approve the selection before use.
@{
    'FormatVersion' = 1
    'Rules' = @(
        @{
            'id' = 'account.expiry.flag'
            'family' = 'User'
            'applies' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $true
            }
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'passwordNeverExpires'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'parameters.allowNeverExpires'
                        'op' = 'eq'
                        'value' = $false
                    }
                )
            }
            'parameters' = @{
                'allowNeverExpires' = $false
            }
            'unit' = 'Boolean'
            'kind' = 'decision'
            'severity' = 'Review'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'valid account-control evidence')
            'guidance' = 'Review the account state with its owner. No automatic changes.'
            'facts' = @('enabled', 'passwordNeverExpires')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'account.expiry.flag'
            'catalog' = 'ResultantPolicy'
        }
        @{
            'id' = 'computer.disabled.flag'
            'family' = 'Computer'
            'applies' = $true
            'when' = @{
                'field' = 'enabled'
                'op' = 'eq'
                'value' = $false
            }
            'parameters' = @{}
            'unit' = 'Boolean'
            'kind' = 'stateObservation'
            'severity' = 'Review'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'valid account-control evidence')
            'guidance' = 'Review the account state with its owner. No automatic changes.'
            'facts' = @('enabled')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'computer.disabled.flag'
            'catalog' = 'ResultantPolicy'
        }
        @{
            'id' = 'resultant.length'
            'family' = 'User'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.minimumLengthCharacters'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'minimumCharacters'
                }
            }
            'parameters' = @{
                'minimumCharacters' = 12
            }
            'unit' = 'characters'
            'kind' = 'decision'
            'severity' = 'Medium'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'qualified resultant policy identity and precedence')
            'guidance' = 'Verify the effective assignment and profile target with the policy owner.'
            'facts' = @('resultant.minimumLengthCharacters')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'resultant.length'
            'catalog' = 'ResultantPolicy'
        }
        @{
            'id' = 'resultant.complexity'
            'family' = 'User'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.complexityRequired'
                'op' = 'ne'
                'value' = @{
                    'parameter' = 'required'
                }
            }
            'parameters' = @{
                'required' = $true
            }
            'unit' = 'Boolean'
            'kind' = 'decision'
            'severity' = 'Medium'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'qualified resultant policy identity and precedence')
            'guidance' = 'Verify the effective assignment and profile target with the policy owner.'
            'facts' = @('resultant.complexityRequired')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'resultant.complexity'
            'catalog' = 'ResultantPolicy'
        }
        @{
            'id' = 'resultant.history'
            'family' = 'User'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.historyCount'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'minimumHistory'
                }
            }
            'parameters' = @{
                'minimumHistory' = 10
            }
            'unit' = 'previous passwords'
            'kind' = 'decision'
            'severity' = 'Medium'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'qualified resultant policy identity and precedence')
            'guidance' = 'Verify the effective assignment and profile target with the policy owner.'
            'facts' = @('resultant.historyCount')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'resultant.history'
            'catalog' = 'ResultantPolicy'
        }
        @{
            'id' = 'resultant.age.minimum'
            'family' = 'User'
            'applies' = $true
            'when' = @{
                'field' = 'resultant.minimumAgeDays'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'minimumDays'
                }
            }
            'parameters' = @{
                'minimumDays' = 1
            }
            'unit' = 'days'
            'kind' = 'decision'
            'severity' = 'Medium'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'qualified resultant policy identity and precedence')
            'guidance' = 'Verify the effective assignment and profile target with the policy owner.'
            'facts' = @('resultant.minimumAgeDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'resultant.age.minimum'
            'catalog' = 'ResultantPolicy'
        }
        @{
            'id' = 'resultant.age.maximum'
            'family' = 'User'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'all' = @(
                            @{
                                'field' = 'resultant.maximumAgeDays'
                                'op' = 'eq'
                                'value' = 0
                            }
                            @{
                                'field' = 'parameters.allowNeverExpires'
                                'op' = 'eq'
                                'value' = $false
                            }
                        )
                    }
                    @{
                        'field' = 'resultant.maximumAgeDays'
                        'op' = 'gt'
                        'value' = @{
                            'parameter' = 'maximumDays'
                        }
                    }
                )
            }
            'parameters' = @{
                'maximumDays' = 90
                'allowNeverExpires' = $false
            }
            'unit' = 'days'
            'kind' = 'decision'
            'severity' = 'Medium'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'qualified resultant policy identity and precedence')
            'guidance' = 'Verify the effective assignment and profile target with the policy owner.'
            'facts' = @('resultant.maximumAgeDays')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'resultant.age.maximum'
            'catalog' = 'ResultantPolicy'
        }
        @{
            'id' = 'resultant.reversible'
            'family' = 'User'
            'applies' = $true
            'when' = @{
                'all' = @(
                    @{
                        'field' = 'resultant.reversibleStorageAllowed'
                        'op' = 'eq'
                        'value' = $true
                    }
                    @{
                        'field' = 'parameters.allow'
                        'op' = 'eq'
                        'value' = $false
                    }
                )
            }
            'parameters' = @{
                'allow' = $false
            }
            'unit' = 'Boolean'
            'kind' = 'decision'
            'severity' = 'Medium'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'qualified resultant policy identity and precedence')
            'guidance' = 'Verify the effective assignment and profile target with the policy owner.'
            'facts' = @('resultant.reversibleStorageAllowed')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'resultant.reversible'
            'catalog' = 'ResultantPolicy'
        }
        @{
            'id' = 'resultant.lockout.attempts'
            'family' = 'User'
            'applies' = $true
            'when' = @{
                'any' = @(
                    @{
                        'field' = 'resultant.lockoutThreshold'
                        'op' = 'eq'
                        'value' = 0
                    }
                    @{
                        'field' = 'resultant.lockoutThreshold'
                        'op' = 'gt'
                        'value' = @{
                            'parameter' = 'maximumAttempts'
                        }
                    }
                )
            }
            'parameters' = @{
                'maximumAttempts' = 6
            }
            'unit' = 'failed attempts'
            'kind' = 'decision'
            'severity' = 'Medium'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'qualified resultant policy identity and precedence')
            'guidance' = 'Verify the effective assignment and profile target with the policy owner.'
            'facts' = @('resultant.lockoutThreshold')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'resultant.lockout.attempts'
            'catalog' = 'ResultantPolicy'
        }
        @{
            'id' = 'resultant.lockout.duration'
            'family' = 'User'
            'applies' = @{
                'field' = 'resultant.lockoutThreshold'
                'op' = 'gt'
                'value' = 0
            }
            'when' = @{
                'any' = @(
                    @{
                        'all' = @(
                            @{
                                'field' = 'resultant.unlockMode'
                                'op' = 'eq'
                                'value' = 'Timed'
                            }
                            @{
                                'field' = 'resultant.durationMinutes'
                                'op' = 'lt'
                                'value' = @{
                                    'parameter' = 'minimumMinutes'
                                }
                            }
                        )
                    }
                    @{
                        'all' = @(
                            @{
                                'field' = 'resultant.unlockMode'
                                'op' = 'eq'
                                'value' = 'AdministratorOnly'
                            }
                            @{
                                'field' = 'parameters.allowAdministratorOnly'
                                'op' = 'eq'
                                'value' = $false
                            }
                        )
                    }
                )
            }
            'parameters' = @{
                'minimumMinutes' = 30
                'allowAdministratorOnly' = $true
            }
            'unit' = 'minutes'
            'kind' = 'decision'
            'severity' = 'Medium'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'qualified resultant policy identity and precedence')
            'guidance' = 'Verify the effective assignment and profile target with the policy owner.'
            'facts' = @('resultant.durationMinutes', 'resultant.lockoutThreshold', 'resultant.unlockMode')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'resultant.lockout.duration'
            'evidenceGate' = 'Invalid or unavailable unlock mode is Unknown. A timed result needs a qualified duration value.'
            'catalog' = 'ResultantPolicy'
        }
        @{
            'id' = 'resultant.lockout.reset'
            'family' = 'User'
            'applies' = @{
                'field' = 'resultant.lockoutThreshold'
                'op' = 'gt'
                'value' = 0
            }
            'when' = @{
                'field' = 'resultant.resetWindowMinutes'
                'op' = 'lt'
                'value' = @{
                    'parameter' = 'minimumMinutes'
                }
            }
            'parameters' = @{
                'minimumMinutes' = 30
            }
            'unit' = 'minutes'
            'kind' = 'decision'
            'severity' = 'Medium'
            'requires' = @('authoritative subject and source', 'field visibility', 'compatible time and reader', 'qualified resultant policy identity and precedence')
            'guidance' = 'Verify the effective assignment and profile target with the policy owner.'
            'facts' = @('resultant.lockoutThreshold', 'resultant.resetWindowMinutes')
            'needsBinding' = @()
            'definitionVersion' = 1
            'enabled' = $true
            'configuredCheckId' = 'resultant.lockout.reset'
            'catalog' = 'ResultantPolicy'
        }
    )
}
