# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='playbook.hygiene.password.age'; 'Facts'=@{'passwordAgeDays'=91}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.password.age'; 'Facts'=@{'passwordAgeDays'=90}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.password.age'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.forced.password.reset'; 'Facts'=@{'forcedChangeRequired'=$true; 'changeRequiredAtNextLogon'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.forced.password.reset'; 'Facts'=@{'forcedChangeRequired'=$true; 'changeRequiredAtNextLogon'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.forced.password.reset'; 'Facts'=@{'forcedChangeRequired'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.forced.password.reset'; 'Facts'=@{'forcedChangeRequired'=$false; 'changeRequiredAtNextLogon'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.hygiene.terminated.ad.account'; 'Facts'=@{'terminationConfirmed'=$true; 'observationUtc'=1700000001; 'enabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{'disableDueUtc'=1700000000}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.terminated.ad.account'; 'Facts'=@{'terminationConfirmed'=$true; 'observationUtc'=1700000001; 'enabled'=$false}; 'Parameters'=@{}; 'Bindings'=@{'disableDueUtc'=1700000000}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.terminated.ad.account'; 'Facts'=@{'terminationConfirmed'=$true; 'observationUtc'=1700000001}; 'Parameters'=@{}; 'Bindings'=@{'disableDueUtc'=1700000000}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.terminated.ad.account'; 'Facts'=@{'terminationConfirmed'=$true; 'observationUtc'=1700000000; 'enabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{'disableDueUtc'=1700000000}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.hygiene.lockout.threshold'; 'Facts'=@{'resultant.lockoutThreshold'=5}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.lockout.threshold'; 'Facts'=@{'resultant.lockoutThreshold'=6}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.lockout.threshold'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.lockout.auto.unlock'; 'Facts'=@{'resultant.lockoutThreshold'=6; 'resultant.unlockMode'='Timed'; 'resultant.durationMinutes'=31}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.lockout.auto.unlock'; 'Facts'=@{'resultant.lockoutThreshold'=6; 'resultant.unlockMode'='Timed'; 'resultant.durationMinutes'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.lockout.auto.unlock'; 'Facts'=@{'resultant.lockoutThreshold'=6; 'resultant.unlockMode'='Timed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.lockout.auto.unlock'; 'Facts'=@{'resultant.lockoutThreshold'=0; 'resultant.unlockMode'='Timed'; 'resultant.durationMinutes'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.hygiene.recorded.group.owner'; 'Facts'=@{'managerAssigned'=$true; 'managerId'='Owner-X-Y'}; 'Parameters'=@{'approvedOwnerIds'=@('Owner-X')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.recorded.group.owner'; 'Facts'=@{'managerAssigned'=$true; 'managerId'='Owner-X'}; 'Parameters'=@{'approvedOwnerIds'=@('Owner-X')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.recorded.group.owner'; 'Facts'=@{'managerAssigned'=$true}; 'Parameters'=@{'approvedOwnerIds'=@('Owner-X')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.effective.group.delegation'; 'Facts'=@{'principalId'='Manager-X-Y'; 'effectiveOperationAllowed'=$true}; 'Parameters'=@{'approvedManagerIds'=@('Manager-X')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.effective.group.delegation'; 'Facts'=@{'principalId'='Manager-X'; 'effectiveOperationAllowed'=$true}; 'Parameters'=@{'approvedManagerIds'=@('Manager-X')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.effective.group.delegation'; 'Facts'=@{'principalId'='Manager-X-Y'}; 'Parameters'=@{'approvedManagerIds'=@('Manager-X')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.nested.group.path'; 'Facts'=@{'observedPathClasses'=@('CrossTier')}; 'Parameters'=@{'prohibitedPathClasses'=@('CrossTier')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.nested.group.path'; 'Facts'=@{'observedPathClasses'=@('CrossTier-Y')}; 'Parameters'=@{'prohibitedPathClasses'=@('CrossTier')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.nested.group.path'; 'Facts'=@{}; 'Parameters'=@{'prohibitedPathClasses'=@('CrossTier')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.foreign.principal.orphan'; 'Facts'=@{'originAuthorityState'='ConfirmedRetired'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.foreign.principal.orphan'; 'Facts'=@{'originAuthorityState'='Active'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.foreign.principal.orphan'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.unconstrained.delegation'; 'Facts'=@{'unconstrainedDelegationProhibited'=$true; 'unconstrainedDelegation'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.unconstrained.delegation'; 'Facts'=@{'unconstrainedDelegationProhibited'=$true; 'unconstrainedDelegation'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.unconstrained.delegation'; 'Facts'=@{'unconstrainedDelegationProhibited'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.unconstrained.delegation'; 'Facts'=@{'unconstrainedDelegationProhibited'=$false; 'unconstrainedDelegation'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.hygiene.membership.threshold'; 'Facts'=@{'distinctQualifyingGroupLowerBound'=1001}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.membership.threshold'; 'Facts'=@{'distinctQualifyingGroupLowerBound'=1000; 'membershipComplete'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.membership.threshold'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.password.not.required'; 'Facts'=@{'passwordNotRequired'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.password.not.required'; 'Facts'=@{'passwordNotRequired'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.password.not.required'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.reversible.storage.account'; 'Facts'=@{'reversibleStorageAccountFlag'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.reversible.storage.account'; 'Facts'=@{'reversibleStorageAccountFlag'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.reversible.storage.account'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.reversible.storage.policy'; 'Facts'=@{'resultant.reversibleStorageAllowed'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.reversible.storage.policy'; 'Facts'=@{'resultant.reversibleStorageAllowed'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.reversible.storage.policy'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.kerberos.des.only'; 'Facts'=@{'desOnly'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.kerberos.des.only'; 'Facts'=@{'desOnly'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.kerberos.des.only'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.kerberos.preauth.not.required'; 'Facts'=@{'preauthenticationNotRequired'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.kerberos.preauth.not.required'; 'Facts'=@{'preauthenticationNotRequired'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.kerberos.preauth.not.required'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.machine.account.quota'; 'Facts'=@{'machineAccountQuota'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.machine.account.quota'; 'Facts'=@{'machineAccountQuota'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.machine.account.quota'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.sid.history.approval'; 'Facts'=@{'historySids'=@('S-1-5-21-909-808-707-6052')}; 'Parameters'=@{}; 'Bindings'=@{'approvedHistorySidsForSubject'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.sid.history.approval'; 'Facts'=@{'historySids'=@('S-1-5-21-909-808-707-6051')}; 'Parameters'=@{}; 'Bindings'=@{'approvedHistorySidsForSubject'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.sid.history.approval'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{'approvedHistorySidsForSubject'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.sid.history.privilege'; 'Facts'=@{'historySidAccepted'=$true; 'capabilityWithHistorySid'=$true; 'capabilityWithoutHistorySid'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.sid.history.privilege'; 'Facts'=@{'historySidAccepted'=$true; 'capabilityWithHistorySid'=$true; 'capabilityWithoutHistorySid'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.sid.history.privilege'; 'Facts'=@{'historySidAccepted'=$true; 'capabilityWithHistorySid'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.repl.changes'; 'Facts'=@{'principalSid'='S-1-5-21-909-808-707-6052'; 'effectiveRightGranted'=$true}; 'Parameters'=@{'authorizedSids'=@('S-1-5-21-909-808-707-6051')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.repl.changes'; 'Facts'=@{'principalSid'='S-1-5-21-909-808-707-6051'; 'effectiveRightGranted'=$true}; 'Parameters'=@{'authorizedSids'=@('S-1-5-21-909-808-707-6051')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.repl.changes'; 'Facts'=@{'principalSid'='S-1-5-21-909-808-707-6052'}; 'Parameters'=@{'authorizedSids'=@('S-1-5-21-909-808-707-6051')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
) }
