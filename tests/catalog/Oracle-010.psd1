# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='playbook.daily.use.privilege'; 'Facts'=@{'dailyUseMemberPresent'=$true}; 'Parameters'=@{'groupBindings'=@('Group-X')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.daily.use.privilege'; 'Facts'=@{'dailyUseMemberPresent'=$false}; 'Parameters'=@{'groupBindings'=@('Group-X')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.daily.use.privilege'; 'Facts'=@{}; 'Parameters'=@{'groupBindings'=@('Group-X')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.rid500.identity.policy.rename'; 'Facts'=@{'retainsDisallowedAdministratorName'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.rid500.identity.policy.rename'; 'Facts'=@{'retainsDisallowedAdministratorName'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.rid500.identity.policy.rename'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.rid500.identity.policy.disabled'; 'Facts'=@{'enabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.rid500.identity.policy.disabled'; 'Facts'=@{'enabled'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.rid500.identity.policy.disabled'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.rid500.nondc.rights'; 'Facts'=@{'localAdministratorSid'='S-1-5-21-909-808-707-6051'; 'denyRightSids'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.rid500.nondc.rights'; 'Facts'=@{'localAdministratorSid'='S-1-5-21-909-808-707-6051'; 'denyRightSids'=@('S-1-5-21-909-808-707-6051')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.rid500.nondc.rights'; 'Facts'=@{'localAdministratorSid'='S-1-5-21-909-808-707-6051'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.rid500.domain.nondelegable'; 'Facts'=@{'sensitiveAndNondelegable'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.rid500.domain.nondelegable'; 'Facts'=@{'sensitiveAndNondelegable'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.rid500.domain.nondelegable'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.rid500.domain.aes'; 'Facts'=@{'configuredEncryptionTypes'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.rid500.domain.aes'; 'Facts'=@{'configuredEncryptionTypes'=@('AES256')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.rid500.domain.aes'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.rid500.domain.protected.users'; 'Facts'=@{'protectedUsersMember'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.rid500.domain.protected.users'; 'Facts'=@{'protectedUsersMember'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.rid500.domain.protected.users'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.audit.effective.subcategory'; 'Facts'=@{'effectiveRequiredFlagEnabled'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.audit.effective.subcategory'; 'Facts'=@{'effectiveRequiredFlagEnabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.audit.effective.subcategory'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.audit.delivery'; 'Facts'=@{'collectorMatch'='Delivered'; 'deliveryDelaySeconds'=301; 'completeCollectorSecondsSinceSource'=300}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.audit.delivery'; 'Facts'=@{'collectorMatch'='Delivered'; 'deliveryDelaySeconds'=300; 'completeCollectorSecondsSinceSource'=300}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.audit.delivery'; 'Facts'=@{'collectorMatch'='Delivered'; 'completeCollectorSecondsSinceSource'=300}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.audit.retention.window'; 'Facts'=@{'verifiedRetainedSecondsInWindow'=86399}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.audit.retention.window'; 'Facts'=@{'verifiedRetainedSecondsInWindow'=86400}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.audit.retention.window'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.ntlm.refuse.lm.and.ntlmv1'; 'Facts'=@{'protocol'='LM'; 'effectiveServerAcceptedProtocols'=@('LM')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.ntlm.refuse.lm.and.ntlmv1'; 'Facts'=@{'protocol'='LM'; 'effectiveServerAcceptedProtocols'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.ntlm.refuse.lm.and.ntlmv1'; 'Facts'=@{'protocol'='LM'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.ntlm.client.v2.send'; 'Facts'=@{'protocol'='LM'; 'effectiveClientSendProtocols'=@('LM')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.ntlm.client.v2.send'; 'Facts'=@{'protocol'='LM'; 'effectiveClientSendProtocols'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.ntlm.client.v2.send'; 'Facts'=@{'protocol'='LM'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.ntlm.observed.legacy.protocol'; 'Facts'=@{'observedAuthenticationVersion'='LM'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.ntlm.observed.legacy.protocol'; 'Facts'=@{'observedAuthenticationVersion'='NTLMv2'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.ntlm.observed.legacy.protocol'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.ntlm.audit.incoming'; 'Facts'=@{'effectiveIncomingNtlmAudit'='Disabled'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.ntlm.audit.incoming'; 'Facts'=@{'effectiveIncomingNtlmAudit'='AllIncoming'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.ntlm.audit.incoming'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.ntlm.audit.domain.authentication'; 'Facts'=@{'effectiveDomainNtlmAudit'='Disabled'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.ntlm.audit.domain.authentication'; 'Facts'=@{'effectiveDomainNtlmAudit'='AllDomainEvents'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.ntlm.audit.domain.authentication'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.netlogon.opportunistic.encryption'; 'Facts'=@{'effectiveMemberEncryptSecureChannelWhenPossible'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.netlogon.opportunistic.encryption'; 'Facts'=@{'effectiveMemberEncryptSecureChannelWhenPossible'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.netlogon.opportunistic.encryption'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.smb1.conditional.client.signing'; 'Facts'=@{'applicableDialect'='SMB1'; 'effectiveSmb1ClientSignIfAgreed'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.smb1.conditional.client.signing'; 'Facts'=@{'applicableDialect'='SMB1'; 'effectiveSmb1ClientSignIfAgreed'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.smb1.conditional.client.signing'; 'Facts'=@{'applicableDialect'='SMB1'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.smb1.conditional.client.signing'; 'Facts'=@{'applicableDialect'='ModernSMB'; 'effectiveSmb1ClientSignIfAgreed'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.dc.modern.smb.required.client.signing'; 'Facts'=@{'applicableDialect'='ModernSMB'; 'effectiveModernSmbClientRequireSigning'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.modern.smb.required.client.signing'; 'Facts'=@{'applicableDialect'='ModernSMB'; 'effectiveModernSmbClientRequireSigning'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.modern.smb.required.client.signing'; 'Facts'=@{'applicableDialect'='ModernSMB'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.modern.smb.required.client.signing'; 'Facts'=@{'applicableDialect'='SMB1'; 'effectiveModernSmbClientRequireSigning'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.dc.smb1.conditional.server.signing'; 'Facts'=@{'applicableDialect'='SMB1'; 'effectiveSmb1ServerSignIfAgreed'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.smb1.conditional.server.signing'; 'Facts'=@{'applicableDialect'='SMB1'; 'effectiveSmb1ServerSignIfAgreed'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.smb1.conditional.server.signing'; 'Facts'=@{'applicableDialect'='SMB1'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.smb1.conditional.server.signing'; 'Facts'=@{'applicableDialect'='ModernSMB'; 'effectiveSmb1ServerSignIfAgreed'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.dc.modern.smb.required.server.signing'; 'Facts'=@{'applicableDialect'='ModernSMB'; 'effectiveModernSmbServerRequireSigning'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.modern.smb.required.server.signing'; 'Facts'=@{'applicableDialect'='ModernSMB'; 'effectiveModernSmbServerRequireSigning'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.modern.smb.required.server.signing'; 'Facts'=@{'applicableDialect'='ModernSMB'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.modern.smb.required.server.signing'; 'Facts'=@{'applicableDialect'='SMB1'; 'effectiveModernSmbServerRequireSigning'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.dc.ldap.channel.binding.when.supported'; 'Facts'=@{'effectiveLdapServerChannelBinding'='Never'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.ldap.channel.binding.when.supported'; 'Facts'=@{'effectiveLdapServerChannelBinding'='WhenSupported'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.ldap.channel.binding.when.supported'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
) }
