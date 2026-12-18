# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='playbook.dc.uac.built.in.administrator.mode'; 'Facts'=@{'configuredBuiltInAdministratorApproval'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.uac.built.in.administrator.mode'; 'Facts'=@{'configuredBuiltInAdministratorApproval'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.uac.built.in.administrator.mode'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.uac.effective.subordinate.behavior'; 'Facts'=@{'elevationContext'='BuiltInAdministrator'; 'observedApprovalBehavior'='Disabled'; 'observedConsentBehavior'='PromptForConsent'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.uac.effective.subordinate.behavior'; 'Facts'=@{'elevationContext'='BuiltInAdministrator'; 'observedApprovalBehavior'='ApprovalRequired'; 'observedConsentBehavior'='PromptForConsent'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.uac.effective.subordinate.behavior'; 'Facts'=@{'elevationContext'='BuiltInAdministrator'; 'observedConsentBehavior'='PromptForConsent'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.uac.admin.elevation.consent'; 'Facts'=@{'configuredAdminElevationPrompt'='ElevateWithoutPrompting'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.uac.admin.elevation.consent'; 'Facts'=@{'configuredAdminElevationPrompt'='PromptForConsent'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.uac.admin.elevation.consent'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.anonymous.sam.configured'; 'Facts'=@{'configuredRestrictAnonymousSam'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.anonymous.sam.configured'; 'Facts'=@{'configuredRestrictAnonymousSam'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.anonymous.sam.configured'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.anonymous.sam.effective'; 'Facts'=@{'enumerationScope'='SamOnly'; 'observedAnonymousSamEnumeration'='Allowed'; 'observedAnonymousSamAndSharesEnumeration'='Allowed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.anonymous.sam.effective'; 'Facts'=@{'enumerationScope'='SamOnly'; 'observedAnonymousSamEnumeration'='Denied'; 'observedAnonymousSamAndSharesEnumeration'='Allowed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.anonymous.sam.effective'; 'Facts'=@{'enumerationScope'='SamOnly'; 'observedAnonymousSamAndSharesEnumeration'='Allowed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.anonymous.shares.known.empty'; 'Facts'=@{'configuredAnonymousShareCount'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.anonymous.shares.known.empty'; 'Facts'=@{'configuredAnonymousShareCount'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.anonymous.shares.known.empty'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.anonymous.actual.scope.exposure'; 'Facts'=@{'anonymousOperation'='ShareAccess'; 'observedAnonymousShareAuthorization'='Allowed'; 'observedAnonymousPipeAuthorization'='Allowed'; 'observedAnonymousTranslationAuthorization'='Allowed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.anonymous.actual.scope.exposure'; 'Facts'=@{'anonymousOperation'='ShareAccess'; 'observedAnonymousShareAuthorization'='Denied'; 'observedAnonymousPipeAuthorization'='Allowed'; 'observedAnonymousTranslationAuthorization'='Allowed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.anonymous.actual.scope.exposure'; 'Facts'=@{'anonymousOperation'='ShareAccess'; 'observedAnonymousPipeAuthorization'='Allowed'; 'observedAnonymousTranslationAuthorization'='Allowed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.anonymous.sid.name.translation'; 'Facts'=@{'configuredAnonymousSidNameTranslation'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.anonymous.sid.name.translation'; 'Facts'=@{'configuredAnonymousSidNameTranslation'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.anonymous.sid.name.translation'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.anonymous.sam.and.shares.configured'; 'Facts'=@{'configuredRestrictAnonymousSamAndShares'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.anonymous.sam.and.shares.configured'; 'Facts'=@{'configuredRestrictAnonymousSamAndShares'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.anonymous.sam.and.shares.configured'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.anonymous.everyone.permissions'; 'Facts'=@{'configuredEveryoneIncludesAnonymous'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.anonymous.everyone.permissions'; 'Facts'=@{'configuredEveryoneIncludesAnonymous'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.anonymous.everyone.permissions'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.anonymous.pipe.allowlist'; 'Facts'=@{'configuredAnonymousPipeNames'=@('LSARPC-Y')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.anonymous.pipe.allowlist'; 'Facts'=@{'configuredAnonymousPipeNames'=@('LSARPC', 'NETLOGON', 'SAMR')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.anonymous.pipe.allowlist'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.anonymous.pipe.share.restriction'; 'Facts'=@{'configuredRestrictAnonymousPipesAndShares'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.anonymous.pipe.share.restriction'; 'Facts'=@{'configuredRestrictAnonymousPipesAndShares'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.anonymous.pipe.share.restriction'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.server.operators.modern.task.authority'; 'Facts'=@{'authorizedTaskCreatorIds'=@('Actor-X'); 'effectiveServerOperatorMemberIds'=@('Actor-X')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.server.operators.modern.task.authority'; 'Facts'=@{'authorizedTaskCreatorIds'=@('Actor-X'); 'effectiveServerOperatorMemberIds'=@('Actor-X-Y')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.server.operators.modern.task.authority'; 'Facts'=@{'authorizedTaskCreatorIds'=@('Actor-X')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.server.operators.legacy.at.policy'; 'Facts'=@{'configuredLegacyAtAllowsServerOperators'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.server.operators.legacy.at.policy'; 'Facts'=@{'configuredLegacyAtAllowsServerOperators'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.server.operators.legacy.at.policy'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.shared.printer.driver.restriction'; 'Facts'=@{'applicableSharedPrinterAdminOnlyDriverInstall'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.shared.printer.driver.restriction'; 'Facts'=@{'applicableSharedPrinterAdminOnlyDriverInstall'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.shared.printer.driver.restriction'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.unapproved.non.directory.role'; 'Facts'=@{'selectedRoleInstallation'='Installed'; 'workloadId'='Workload-X-Y'}; 'Parameters'=@{'approvedWorkloadIds'=@('Workload-X')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.unapproved.non.directory.role'; 'Facts'=@{'selectedRoleInstallation'='Installed'; 'workloadId'='Workload-X'}; 'Parameters'=@{'approvedWorkloadIds'=@('Workload-X')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.unapproved.non.directory.role'; 'Facts'=@{'selectedRoleInstallation'='Installed'}; 'Parameters'=@{'approvedWorkloadIds'=@('Workload-X')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.task.retirement'; 'Facts'=@{'migrationRequiredForTask'=$true; 'sourceTaskEnabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.task.retirement'; 'Facts'=@{'migrationRequiredForTask'=$true; 'sourceTaskEnabled'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.task.retirement'; 'Facts'=@{'migrationRequiredForTask'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.task.retirement'; 'Facts'=@{'migrationRequiredForTask'=$false; 'sourceTaskEnabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.dc.task.utility.placement.and.identity'; 'Facts'=@{'destinationDependencyIds'=@('Data-X'); 'migrationRequiredForTask'=$true; 'destinationHostId'='Host-X'; 'destinationHostIsDomainController'=$true; 'destinationPrincipalId'='Principal-X'; 'requiredDependencyIds'=@('Data-X')}; 'Parameters'=@{'approvedHostId'='Host-X'; 'approvedPrincipalId'='Principal-X'}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.task.utility.placement.and.identity'; 'Facts'=@{'destinationDependencyIds'=@('Data-X'); 'migrationRequiredForTask'=$true; 'destinationHostId'='Host-X'; 'destinationHostIsDomainController'=$false; 'destinationPrincipalId'='Principal-X'; 'requiredDependencyIds'=@('Data-X')}; 'Parameters'=@{'approvedHostId'='Host-X'; 'approvedPrincipalId'='Principal-X'}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.task.utility.placement.and.identity'; 'Facts'=@{'destinationDependencyIds'=@('Data-X'); 'migrationRequiredForTask'=$true; 'destinationHostId'='Host-X'; 'destinationPrincipalId'='Principal-X'; 'requiredDependencyIds'=@('Data-X')}; 'Parameters'=@{'approvedHostId'='Host-X'; 'approvedPrincipalId'='Principal-X'}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.task.utility.placement.and.identity'; 'Facts'=@{'destinationDependencyIds'=@('Data-X'); 'migrationRequiredForTask'=$false; 'destinationHostId'='Host-X'; 'destinationHostIsDomainController'=$true; 'destinationPrincipalId'='Principal-X'; 'requiredDependencyIds'=@('Data-X')}; 'Parameters'=@{'approvedHostId'='Host-X'; 'approvedPrincipalId'='Principal-X'}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.dc.task.utility.run.evidence'; 'Facts'=@{'migrationRequiredForTask'=$true; 'qualifiedFailureCountInWindow'=0; 'qualifiedSuccessCountInWindow'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.task.utility.run.evidence'; 'Facts'=@{'migrationRequiredForTask'=$true; 'qualifiedFailureCountInWindow'=0; 'qualifiedSuccessCountInWindow'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.task.utility.run.evidence'; 'Facts'=@{'migrationRequiredForTask'=$true; 'qualifiedFailureCountInWindow'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.task.utility.run.evidence'; 'Facts'=@{'migrationRequiredForTask'=$false; 'qualifiedFailureCountInWindow'=0; 'qualifiedSuccessCountInWindow'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.dc.remote.registry.configured.exact.paths'; 'Facts'=@{'configuredRemoteRegistryExactPaths'=@('Example/Unapproved')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.remote.registry.configured.exact.paths'; 'Facts'=@{'configuredRemoteRegistryExactPaths'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.remote.registry.configured.exact.paths'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
) }
