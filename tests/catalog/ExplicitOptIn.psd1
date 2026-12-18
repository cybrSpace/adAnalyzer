# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='playbook.backup.identity.bound.role'; 'Facts'=@{'qualifiedMembershipSids'=@()}; 'Parameters'=@{'requiredRoleSid'='S-1-5-21-909-808-707-6051'; 'roleRequirementApplies'=$true}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.backup.identity.bound.role'; 'Facts'=@{'qualifiedMembershipSids'=@('S-1-5-21-909-808-707-6051')}; 'Parameters'=@{'requiredRoleSid'='S-1-5-21-909-808-707-6051'; 'roleRequirementApplies'=$true}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.backup.identity.bound.role'; 'Facts'=@{}; 'Parameters'=@{'requiredRoleSid'='S-1-5-21-909-808-707-6051'; 'roleRequirementApplies'=$true}; 'Bindings'=@{}; 'Outcome'='Unknown'}
) }
