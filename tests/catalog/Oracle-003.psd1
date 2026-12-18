# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='user.password.reversible'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'allowedReversiblePasswordEncryption'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.password.reversible'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'allowedReversiblePasswordEncryption'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.password.reversible'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.password.reversible'; 'Facts'=@{'enabled'=$false; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'allowedReversiblePasswordEncryption'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.encryption.des'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@('USE_DES_KEY_ONLY')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.encryption.des'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.encryption.des'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.encryption.des'; 'Facts'=@{'enabled'=$false; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@('USE_DES_KEY_ONLY')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.password.optional'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@('PASSWD_NOTREQD')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.password.optional'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.password.optional'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.password.optional'; 'Facts'=@{'enabled'=$false; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@('PASSWD_NOTREQD')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.kerberos.preauth.optional'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@('DONT_REQ_PREAUTH')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.kerberos.preauth.optional'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.kerberos.preauth.optional'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.kerberos.preauth.optional'; 'Facts'=@{'enabled'=$false; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@('DONT_REQ_PREAUTH')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.delegation.protocol.transition'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@('TRUSTED_TO_AUTH_FOR_DELEGATION')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.delegation.protocol.transition'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.delegation.protocol.transition'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.delegation.protocol.transition'; 'Facts'=@{'enabled'=$false; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@('TRUSTED_TO_AUTH_FOR_DELEGATION')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.delegation.unconstrained'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@('TRUSTED_FOR_DELEGATION')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.delegation.unconstrained'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.delegation.unconstrained'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.delegation.unconstrained'; 'Facts'=@{'enabled'=$false; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'userAccountControl.flags'=@('TRUSTED_FOR_DELEGATION')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.personal.privileged.membership'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'privilegedGroup.count'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.personal.privileged.membership'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'privilegedGroup.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.personal.privileged.membership'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.personal.privileged.membership'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'privilegedGroup.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.service.privileged.membership'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'privilegedGroup.count'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.service.privileged.membership'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'privilegedGroup.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.service.privileged.membership'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.service.privileged.membership'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'privilegedGroup.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.admincount.without.privileged.membership'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'adminCount'=1; 'privilegeResolution'='Complete'; 'privilegedGroup.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.admincount.without.privileged.membership'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'adminCount'=1; 'privilegeResolution'='Complete'; 'privilegedGroup.count'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.admincount.without.privileged.membership'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'adminCount'=1; 'privilegeResolution'='Complete'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.admincount.without.privileged.membership'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'adminCount'=0; 'privilegeResolution'='Complete'; 'privilegedGroup.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.password.change.denied'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'cannotChangePassword'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.password.change.denied'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'cannotChangePassword'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.password.change.denied'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.password.change.denied'; 'Facts'=@{'enabled'=$false; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'cannotChangePassword'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.personal.spn.present'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'acctType'='personal'; 'servicePrincipalNames.count'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.personal.spn.present'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'acctType'='personal'; 'servicePrincipalNames.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.personal.spn.present'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'acctType'='personal'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.personal.spn.present'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'acctType'='non-personal'; 'servicePrincipalNames.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.service.spn.present'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'acctType'='non-personal'; 'servicePrincipalNames.count'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.service.spn.present'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'acctType'='non-personal'; 'servicePrincipalNames.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.service.spn.present'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'acctType'='non-personal'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.service.spn.present'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'acctType'='personal'; 'servicePrincipalNames.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
) }
