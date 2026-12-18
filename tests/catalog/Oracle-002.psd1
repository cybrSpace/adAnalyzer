# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='user.personal.expiration.remaining.1'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=89; 'personalRemainingDays'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.personal.expiration.remaining.1'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=88; 'personalRemainingDays'=2}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.personal.expiration.remaining.1'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=89}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.personal.expiration.remaining.1'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=89; 'personalRemainingDays'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.personal.expiration.remaining.2'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=88; 'personalRemainingDays'=2}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.personal.expiration.remaining.2'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=87; 'personalRemainingDays'=3}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.personal.expiration.remaining.2'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=88}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.personal.expiration.remaining.2'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=88; 'personalRemainingDays'=2}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.personal.expiration.remaining.7'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=83; 'personalRemainingDays'=7}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.personal.expiration.remaining.7'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=82; 'personalRemainingDays'=8}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.personal.expiration.remaining.7'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=83}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.personal.expiration.remaining.7'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=83; 'personalRemainingDays'=7}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.personal.expiration.remaining.21'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=69; 'personalRemainingDays'=21}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.personal.expiration.remaining.21'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=68; 'personalRemainingDays'=22}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.personal.expiration.remaining.21'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=69}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.personal.expiration.remaining.21'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=69; 'personalRemainingDays'=21}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.service.expiration.remaining.1.30'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=364; 'serviceRemainingDays'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.service.expiration.remaining.1.30'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=365; 'serviceRemainingDays'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.service.expiration.remaining.1.30'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=364}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.service.expiration.remaining.1.30'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=365; 'serviceRemainingDays'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.service.expiration.remaining.31.60'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=334; 'serviceRemainingDays'=31}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.service.expiration.remaining.31.60'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=335; 'serviceRemainingDays'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.service.expiration.remaining.31.60'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=334}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.service.expiration.remaining.31.60'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=335; 'serviceRemainingDays'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.service.expiration.remaining.61.90'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=304; 'serviceRemainingDays'=61}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.service.expiration.remaining.61.90'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=305; 'serviceRemainingDays'=60}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.service.expiration.remaining.61.90'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.pwdLastSet'=304}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.service.expiration.remaining.61.90'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.pwdLastSet'=305; 'serviceRemainingDays'=60}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.personal.password.age'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.whenCreated'=500; 'days.pwdLastSet'=90; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.personal.password.age'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.whenCreated'=500; 'days.pwdLastSet'=89; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.personal.password.age'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.whenCreated'=500; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.personal.password.age'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.whenCreated'=500; 'days.pwdLastSet'=90; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.service.password.age'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.whenCreated'=500; 'days.pwdLastSet'=365; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.service.password.age'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.whenCreated'=500; 'days.pwdLastSet'=364; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.service.password.age'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'days.whenCreated'=500; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.service.password.age'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'days.whenCreated'=500; 'days.pwdLastSet'=365; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.inactivity.logon'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenCreated'=500; 'days.lastlogon'=60; 'range.lastlogon'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.inactivity.logon'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenCreated'=500; 'days.lastlogon'=59; 'range.lastlogon'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.inactivity.logon'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenCreated'=500; 'range.lastlogon'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.inactivity.logon'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$true; 'days.whenCreated'=500; 'days.lastlogon'=60; 'range.lastlogon'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.personal.password.expiration.flag'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'passwordNeverExpires'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.personal.password.expiration.flag'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'passwordNeverExpires'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.personal.password.expiration.flag'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.personal.password.expiration.flag'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'passwordNeverExpires'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.service.password.expiration.flag'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'passwordNeverExpires'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.service.password.expiration.flag'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'; 'passwordNeverExpires'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.service.password.expiration.flag'; 'Facts'=@{'enabled'=$true; 'acctType'='non-personal'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.service.password.expiration.flag'; 'Facts'=@{'enabled'=$true; 'acctType'='personal'; 'passwordNeverExpires'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
) }
