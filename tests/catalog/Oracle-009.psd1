# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='playbook.password.policy.history'; 'Facts'=@{'resultant.historyCount'=11}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.password.policy.history'; 'Facts'=@{'resultant.historyCount'=12}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.password.policy.history'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.password.policy.complexity'; 'Facts'=@{'resultant.complexityRequired'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.password.policy.complexity'; 'Facts'=@{'resultant.complexityRequired'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.password.policy.complexity'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.password.policy.reuse'; 'Facts'=@{'separateReuseProhibition'=$true; 'reuseExemptionActive'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.password.policy.reuse'; 'Facts'=@{'separateReuseProhibition'=$true; 'reuseExemptionActive'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.password.policy.reuse'; 'Facts'=@{'separateReuseProhibition'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.password.policy.reuse'; 'Facts'=@{'separateReuseProhibition'=$false; 'reuseExemptionActive'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.dsrm.rotation'; 'Facts'=@{'lastRotationAtWindowEndUtc'=1699999999}; 'Parameters'=@{}; 'Bindings'=@{'approvedWindowStartUtc'=1700000000; 'approvedWindowEndUtc'=1700086400}; 'Outcome'='Finding'}
    @{'id'='playbook.dsrm.rotation'; 'Facts'=@{'lastRotationAtWindowEndUtc'=1700000000}; 'Parameters'=@{}; 'Bindings'=@{'approvedWindowStartUtc'=1700000000; 'approvedWindowEndUtc'=1700086400}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dsrm.rotation'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{'approvedWindowStartUtc'=1700000000; 'approvedWindowEndUtc'=1700086400}; 'Outcome'='Unknown'}
    @{'id'='playbook.krbtgt.rotation.stage'; 'Facts'=@{'requiredRotationStageResult'='Failed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.krbtgt.rotation.stage'; 'Facts'=@{'requiredRotationStageResult'='Passed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.krbtgt.rotation.stage'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.krbtgt.rotation.replication'; 'Facts'=@{'requiredReplicationResult'='Failed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.krbtgt.rotation.replication'; 'Facts'=@{'requiredReplicationResult'='Passed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.krbtgt.rotation.replication'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.krbtgt.rotation.ticket.policy'; 'Facts'=@{'ticketPolicyCriterionResult'='Failed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.krbtgt.rotation.ticket.policy'; 'Facts'=@{'ticketPolicyCriterionResult'='Passed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.krbtgt.rotation.ticket.policy'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.ou.placement'; 'Facts'=@{'parentOuId'='OU-X-Y'}; 'Parameters'=@{}; 'Bindings'=@{'approvedTierOuId'='OU-X'}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.ou.placement'; 'Facts'=@{'parentOuId'='OU-X'}; 'Parameters'=@{}; 'Bindings'=@{'approvedTierOuId'='OU-X'}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.ou.placement'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{'approvedTierOuId'='OU-X'}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.ou.overlap'; 'Facts'=@{'distinctTierAssignmentsToOu'=2}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.ou.overlap'; 'Facts'=@{'distinctTierAssignmentsToOu'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.ou.overlap'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.boundary'; 'Facts'=@{'effectiveSignInAllowed'=$true}; 'Parameters'=@{'channels'=@('Network')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.boundary'; 'Facts'=@{'effectiveSignInAllowed'=$false}; 'Parameters'=@{'channels'=@('Network')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.boundary'; 'Facts'=@{}; 'Parameters'=@{'channels'=@('Network')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.protected.users.user'; 'Facts'=@{'protectedUsersMember'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.protected.users.user'; 'Facts'=@{'protectedUsersMember'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.protected.users.user'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.protected.users.group'; 'Facts'=@{'requiredPlacementPresent'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.protected.users.group'; 'Facts'=@{'requiredPlacementPresent'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.protected.users.group'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.internet'; 'Facts'=@{'internetPathAllowed'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.internet'; 'Facts'=@{'internetPathAllowed'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.internet'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.mail'; 'Facts'=@{'mailEnabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.mail'; 'Facts'=@{'mailEnabled'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.mail'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.gpo.deployment.configured'; 'Facts'=@{'configuredGroupIds'=@()}; 'Parameters'=@{}; 'Bindings'=@{'requiredGroupId'='Group-X'}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.gpo.deployment.configured'; 'Facts'=@{'configuredGroupIds'=@('Group-X')}; 'Parameters'=@{}; 'Bindings'=@{'requiredGroupId'='Group-X'}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.gpo.deployment.configured'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{'requiredGroupId'='Group-X'}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.gpo.deployment.effective'; 'Facts'=@{'effectiveGroupIds'=@()}; 'Parameters'=@{}; 'Bindings'=@{'requiredGroupId'='Group-X'}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.gpo.deployment.effective'; 'Facts'=@{'effectiveGroupIds'=@('Group-X')}; 'Parameters'=@{}; 'Bindings'=@{'requiredGroupId'='Group-X'}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.gpo.deployment.effective'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{'requiredGroupId'='Group-X'}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.gpo.rights'; 'Facts'=@{'configuredDenyRightSids'=@()}; 'Parameters'=@{}; 'Bindings'=@{'requiredTierGroupSid'='S-1-5-21-909-808-707-6051'}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.gpo.rights'; 'Facts'=@{'configuredDenyRightSids'=@('S-1-5-21-909-808-707-6051')}; 'Parameters'=@{}; 'Bindings'=@{'requiredTierGroupSid'='S-1-5-21-909-808-707-6051'}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.gpo.rights'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{'requiredTierGroupSid'='S-1-5-21-909-808-707-6051'}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.fgpp.identity'; 'Facts'=@{'resultant.policyId'='Policy-X-Y'}; 'Parameters'=@{}; 'Bindings'=@{'requiredTierPolicyId'='Policy-X'}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.fgpp.identity'; 'Facts'=@{'resultant.policyId'='Policy-X'}; 'Parameters'=@{}; 'Bindings'=@{'requiredTierPolicyId'='Policy-X'}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.fgpp.identity'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{'requiredTierPolicyId'='Policy-X'}; 'Outcome'='Unknown'}
    @{'id'='playbook.tier.fgpp.exact.property'; 'Facts'=@{'resultant.propertyValue'=15}; 'Parameters'=@{}; 'Bindings'=@{'approvedTierPropertyValue'=14}; 'Outcome'='Finding'}
    @{'id'='playbook.tier.fgpp.exact.property'; 'Facts'=@{'resultant.propertyValue'=14}; 'Parameters'=@{}; 'Bindings'=@{'approvedTierPropertyValue'=14}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.tier.fgpp.exact.property'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{'approvedTierPropertyValue'=14}; 'Outcome'='Unknown'}
    @{'id'='playbook.role.service.identity.application'; 'Facts'=@{'distinctApplicationCount'=2}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.role.service.identity.application'; 'Facts'=@{'distinctApplicationCount'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.role.service.identity.application'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.role.service.identity.use.case'; 'Facts'=@{'distinctUsesWithinApplication'=2}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.role.service.identity.use.case'; 'Facts'=@{'distinctUsesWithinApplication'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.role.service.identity.use.case'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.builtin.empty'; 'Facts'=@{'memberCount'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.builtin.empty'; 'Facts'=@{'memberCount'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.builtin.empty'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.builtin.empty.replacement'; 'Facts'=@{'replacementWouldLoseRequiredAccess'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.builtin.empty.replacement'; 'Facts'=@{'replacementWouldLoseRequiredAccess'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.builtin.empty.replacement'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
) }
