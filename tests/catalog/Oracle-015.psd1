# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='playbook.attributes.repl.changes.all'; 'Facts'=@{'principalSid'='S-1-5-21-909-808-707-6052'; 'effectiveRightGranted'=$true}; 'Parameters'=@{'authorizedSids'=@('S-1-5-21-909-808-707-6051')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.repl.changes.all'; 'Facts'=@{'principalSid'='S-1-5-21-909-808-707-6051'; 'effectiveRightGranted'=$true}; 'Parameters'=@{'authorizedSids'=@('S-1-5-21-909-808-707-6051')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.repl.changes.all'; 'Facts'=@{'principalSid'='S-1-5-21-909-808-707-6052'}; 'Parameters'=@{'authorizedSids'=@('S-1-5-21-909-808-707-6051')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.stale.admincount'; 'Facts'=@{'adminCount'=1; 'currentlyProtected'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.stale.admincount'; 'Facts'=@{'adminCount'=1; 'currentlyProtected'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.stale.admincount'; 'Facts'=@{'adminCount'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.formerly.protected.user.inheritance'; 'Facts'=@{'formerlyProtected'=$true; 'currentlyProtected'=$false; 'daclInheritanceProtected'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.formerly.protected.user.inheritance'; 'Facts'=@{'formerlyProtected'=$true; 'currentlyProtected'=$false; 'daclInheritanceProtected'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.formerly.protected.user.inheritance'; 'Facts'=@{'formerlyProtected'=$true; 'currentlyProtected'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.formerly.protected.user.inheritance'; 'Facts'=@{'formerlyProtected'=$true; 'currentlyProtected'=$true; 'daclInheritanceProtected'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.attributes.formerly.protected.user.residual.access'; 'Facts'=@{'formerlyProtected'=$true; 'currentlyProtected'=$false; 'qualifiedGrantSet'=@('Grant-X-Y')}; 'Parameters'=@{}; 'Bindings'=@{'approvedGrantSet'=@('Grant-X')}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.formerly.protected.user.residual.access'; 'Facts'=@{'formerlyProtected'=$true; 'currentlyProtected'=$false; 'qualifiedGrantSet'=@('Grant-X')}; 'Parameters'=@{}; 'Bindings'=@{'approvedGrantSet'=@('Grant-X')}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.formerly.protected.user.residual.access'; 'Facts'=@{'formerlyProtected'=$true; 'currentlyProtected'=$false}; 'Parameters'=@{}; 'Bindings'=@{'approvedGrantSet'=@('Grant-X')}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.formerly.protected.user.residual.access'; 'Facts'=@{'formerlyProtected'=$true; 'currentlyProtected'=$true; 'qualifiedGrantSet'=@('Grant-X')}; 'Parameters'=@{}; 'Bindings'=@{'approvedGrantSet'=@('Grant-X')}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.attributes.prew2k.anonymous.logon'; 'Facts'=@{'groupSid'='S-1-5-32-554'; 'directMemberSids'=@('S-1-5-7')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.prew2k.anonymous.logon'; 'Facts'=@{'groupSid'='S-1-5-32-554'; 'directMemberSids'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.prew2k.anonymous.logon'; 'Facts'=@{'groupSid'='S-1-5-32-554'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.prew2k.anonymous.logon'; 'Facts'=@{'groupSid'='S-1-5-32-555'; 'directMemberSids'=@('S-1-5-7')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.attributes.prew2k.everyone'; 'Facts'=@{'groupSid'='S-1-5-32-554'; 'directMemberSids'=@('S-1-1-0')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.attributes.prew2k.everyone'; 'Facts'=@{'groupSid'='S-1-5-32-554'; 'directMemberSids'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.attributes.prew2k.everyone'; 'Facts'=@{'groupSid'='S-1-5-32-554'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.attributes.prew2k.everyone'; 'Facts'=@{'groupSid'='S-1-5-32-555'; 'directMemberSids'=@('S-1-1-0')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.service.principal.name.inventory'; 'Facts'=@{'distinctSpnCount'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.service.principal.name.inventory'; 'Facts'=@{'distinctSpnCount'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.service.principal.name.inventory'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.service.principal.name.owner'; 'Facts'=@{'registeredAccountId'='Service-X-Y'}; 'Parameters'=@{}; 'Bindings'=@{'authorizedServiceAccountIds'=@('Service-X')}; 'Outcome'='Finding'}
    @{'id'='playbook.service.principal.name.owner'; 'Facts'=@{'registeredAccountId'='Service-X'}; 'Parameters'=@{}; 'Bindings'=@{'authorizedServiceAccountIds'=@('Service-X')}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.service.principal.name.owner'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{'authorizedServiceAccountIds'=@('Service-X')}; 'Outcome'='Unknown'}
    @{'id'='playbook.service.principal.name.removal.readiness'; 'Facts'=@{'registrationUnauthorized'=$true; 'allDependenciesMigrated'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.service.principal.name.removal.readiness'; 'Facts'=@{'registrationUnauthorized'=$true; 'allDependenciesMigrated'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.service.principal.name.removal.readiness'; 'Facts'=@{'registrationUnauthorized'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.service.credential.complexity.policy'; 'Facts'=@{'manualServiceIdentity'=$true; 'approvedSpnInScope'=$true; 'resultant.complexityRequired'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.service.credential.complexity.policy'; 'Facts'=@{'manualServiceIdentity'=$true; 'approvedSpnInScope'=$true; 'resultant.complexityRequired'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.service.credential.complexity.policy'; 'Facts'=@{'manualServiceIdentity'=$true; 'approvedSpnInScope'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.service.credential.complexity.policy'; 'Facts'=@{'manualServiceIdentity'=$true; 'approvedSpnInScope'=$false; 'resultant.complexityRequired'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.service.credential.minimum.length'; 'Facts'=@{'manualServiceIdentity'=$true; 'approvedSpnInScope'=$true; 'resultant.minimumLengthCharacters'=24}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.service.credential.minimum.length'; 'Facts'=@{'manualServiceIdentity'=$true; 'approvedSpnInScope'=$true; 'resultant.minimumLengthCharacters'=25}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.service.credential.minimum.length'; 'Facts'=@{'manualServiceIdentity'=$true; 'approvedSpnInScope'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.service.credential.minimum.length'; 'Facts'=@{'manualServiceIdentity'=$true; 'approvedSpnInScope'=$false; 'resultant.minimumLengthCharacters'=25}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.service.fine.grained.password.policy'; 'Facts'=@{'manualServiceIdentity'=$true; 'manualFineGrainedRequirement'=$true; 'resultant.policyId'='Policy-Y-Y'}; 'Parameters'=@{}; 'Bindings'=@{'approvedServicePolicyId'='Policy-Y'}; 'Outcome'='Finding'}
    @{'id'='playbook.service.fine.grained.password.policy'; 'Facts'=@{'manualServiceIdentity'=$true; 'manualFineGrainedRequirement'=$true; 'resultant.policyId'='Policy-Y'}; 'Parameters'=@{}; 'Bindings'=@{'approvedServicePolicyId'='Policy-Y'}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.service.fine.grained.password.policy'; 'Facts'=@{'manualServiceIdentity'=$true; 'manualFineGrainedRequirement'=$true}; 'Parameters'=@{}; 'Bindings'=@{'approvedServicePolicyId'='Policy-Y'}; 'Outcome'='Unknown'}
    @{'id'='playbook.service.fine.grained.password.policy'; 'Facts'=@{'manualServiceIdentity'=$true; 'manualFineGrainedRequirement'=$false; 'resultant.policyId'='Policy-Y'}; 'Parameters'=@{}; 'Bindings'=@{'approvedServicePolicyId'='Policy-Y'}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.gpo.preference.secret.marker'; 'Facts'=@{'secretMarkerPresent'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.gpo.preference.secret.marker'; 'Facts'=@{'secretMarkerPresent'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.gpo.preference.secret.marker'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.gpo.uac.settings'; 'Facts'=@{'configuredValue'=2; 'controllingModeForDependentSetting'=$true}; 'Parameters'=@{}; 'Bindings'=@{'requiredUacValue'=1}; 'Outcome'='Finding'}
    @{'id'='playbook.gpo.uac.settings'; 'Facts'=@{'configuredValue'=1; 'controllingModeForDependentSetting'=$true}; 'Parameters'=@{}; 'Bindings'=@{'requiredUacValue'=1}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.gpo.uac.settings'; 'Facts'=@{'controllingModeForDependentSetting'=$true}; 'Parameters'=@{}; 'Bindings'=@{'requiredUacValue'=1}; 'Outcome'='Unknown'}
    @{'id'='playbook.gpo.restricted.groups.members'; 'Facts'=@{'operation'='Members'; 'configuredSids'=@('S-1-5-21-909-808-707-6052')}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForOperation'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='Finding'}
    @{'id'='playbook.gpo.restricted.groups.members'; 'Facts'=@{'operation'='Members'; 'configuredSids'=@('S-1-5-21-909-808-707-6051')}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForOperation'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.gpo.restricted.groups.members'; 'Facts'=@{'operation'='Members'}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForOperation'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='Unknown'}
    @{'id'='playbook.gpo.restricted.groups.members'; 'Facts'=@{'operation'='MemberOf'; 'configuredSids'=@('S-1-5-21-909-808-707-6051')}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForOperation'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.gpo.restricted.groups.memberof'; 'Facts'=@{'operation'='MemberOf'; 'configuredSids'=@('S-1-5-21-909-808-707-6052')}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForOperation'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='Finding'}
    @{'id'='playbook.gpo.restricted.groups.memberof'; 'Facts'=@{'operation'='MemberOf'; 'configuredSids'=@('S-1-5-21-909-808-707-6051')}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForOperation'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.gpo.restricted.groups.memberof'; 'Facts'=@{'operation'='MemberOf'}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForOperation'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='Unknown'}
    @{'id'='playbook.gpo.restricted.groups.memberof'; 'Facts'=@{'operation'='Members'; 'configuredSids'=@('S-1-5-21-909-808-707-6051')}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForOperation'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='NotApplicable'}
) }
