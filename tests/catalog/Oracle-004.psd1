# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='user.password.change.next.logon'; 'Facts'=@{'enabled'=$true; 'range.pwdLastSet'='never'; 'days.whenCreated'=500}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.password.change.next.logon'; 'Facts'=@{'enabled'=$true; 'range.pwdLastSet'='never'; 'days.whenCreated'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.password.change.next.logon'; 'Facts'=@{'enabled'=$true; 'range.pwdLastSet'='never'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.password.change.next.logon'; 'Facts'=@{'enabled'=$false; 'range.pwdLastSet'='never'; 'days.whenCreated'=500}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.sid.history'; 'Facts'=@{'enabled'=$true; 'sidHistory.count'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.sid.history'; 'Facts'=@{'enabled'=$true; 'sidHistory.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.sid.history'; 'Facts'=@{'enabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.sid.history'; 'Facts'=@{'enabled'=$false; 'sidHistory.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='user.deletion.protected'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'protectedFromAccidentalDeletion'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='user.deletion.protected'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'protectedFromAccidentalDeletion'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='user.deletion.protected'; 'Facts'=@{'enabled'=$true; 'wellKnownSid'=$false; 'days.whenChanged'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='user.deletion.protected'; 'Facts'=@{'enabled'=$false; 'wellKnownSid'=$false; 'days.whenChanged'=30; 'protectedFromAccidentalDeletion'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='group.owner.missing'; 'Facts'=@{'managedBy.empty'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='group.owner.missing'; 'Facts'=@{'managedBy.empty'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='group.owner.missing'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='group.privileged.foreign.member'; 'Facts'=@{'privilegedGroup'=$true; 'foreignSecurityPrincipalMembers.count'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='group.privileged.foreign.member'; 'Facts'=@{'privilegedGroup'=$true; 'foreignSecurityPrincipalMembers.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='group.privileged.foreign.member'; 'Facts'=@{'privilegedGroup'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='group.privileged.foreign.member'; 'Facts'=@{'privilegedGroup'=$false; 'foreignSecurityPrincipalMembers.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='group.builtin.operators.members'; 'Facts'=@{'sid'='S-1-5-32-548'; 'members.count'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='group.builtin.operators.members'; 'Facts'=@{'sid'='S-1-5-32-548'; 'members.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='group.builtin.operators.members'; 'Facts'=@{'sid'='S-1-5-32-548'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='group.builtin.operators.members'; 'Facts'=@{'sid'='S-1-5-32-552'; 'members.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='group.nested'; 'Facts'=@{'orgUnit.L0'='Accounts'; 'memberOf.count'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='group.nested'; 'Facts'=@{'orgUnit.L0'='Accounts'; 'memberOf.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='group.nested'; 'Facts'=@{'orgUnit.L0'='Accounts'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='group.nested'; 'Facts'=@{'orgUnit.L0'='Builtin'; 'memberOf.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='group.empty'; 'Facts'=@{'orgUnit.L0'='Accounts'; 'members.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='group.empty'; 'Facts'=@{'orgUnit.L0'='Accounts'; 'members.count'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='group.empty'; 'Facts'=@{'orgUnit.L0'='Accounts'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='group.empty'; 'Facts'=@{'orgUnit.L0'='Builtin'; 'members.count'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='computer.disabled.stale'; 'Facts'=@{'enabled'=$false; 'days.whenChanged'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='computer.disabled.stale'; 'Facts'=@{'enabled'=$false; 'days.whenChanged'=29}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='computer.disabled.stale'; 'Facts'=@{'enabled'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='computer.disabled.stale'; 'Facts'=@{'enabled'=$true; 'days.whenChanged'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='computer.inactivity.logon'; 'Facts'=@{'enabled'=$true; 'days.whenCreated'=500; 'days.lastlogon'=60; 'range.lastlogon'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='computer.inactivity.logon'; 'Facts'=@{'enabled'=$true; 'days.whenCreated'=500; 'days.lastlogon'=59; 'range.lastlogon'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='computer.inactivity.logon'; 'Facts'=@{'enabled'=$true; 'days.whenCreated'=500; 'range.lastlogon'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='computer.inactivity.logon'; 'Facts'=@{'enabled'=$false; 'days.whenCreated'=500; 'days.lastlogon'=60; 'range.lastlogon'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='computer.inactivity.password'; 'Facts'=@{'enabled'=$true; 'days.whenCreated'=500; 'days.pwdLastSet'=60; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='computer.inactivity.password'; 'Facts'=@{'enabled'=$true; 'days.whenCreated'=500; 'days.pwdLastSet'=59; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='computer.inactivity.password'; 'Facts'=@{'enabled'=$true; 'days.whenCreated'=500; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='computer.inactivity.password'; 'Facts'=@{'enabled'=$false; 'days.whenCreated'=500; 'days.pwdLastSet'=60; 'range.pwdLastSet'='dated'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='computer.os.lifecycle'; 'Facts'=@{'enabled'=$true; 'operatingSystem.empty'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='computer.os.lifecycle'; 'Facts'=@{'enabled'=$true; 'operatingSystem.empty'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='computer.os.lifecycle'; 'Facts'=@{'enabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='computer.os.lifecycle'; 'Facts'=@{'enabled'=$false; 'operatingSystem.empty'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='gpo.report.unreadable'; 'Facts'=@{'readErrorPresent'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='gpo.report.unreadable'; 'Facts'=@{'readErrorPresent'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='gpo.report.unreadable'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='gpo.setting.invalid'; 'Facts'=@{'property.setting.valid'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='gpo.setting.invalid'; 'Facts'=@{'property.setting.valid'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='gpo.setting.invalid'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='gpo.setting.secret'; 'Facts'=@{'property.setting.valid'=$true; 'property.setting.secretPresent'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='gpo.setting.secret'; 'Facts'=@{'property.setting.valid'=$true; 'property.setting.secretPresent'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='gpo.setting.secret'; 'Facts'=@{'property.setting.valid'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='gpo.setting.secret'; 'Facts'=@{'property.setting.valid'=$false; 'property.setting.secretPresent'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
) }
