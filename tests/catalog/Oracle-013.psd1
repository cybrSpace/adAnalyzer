# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='playbook.dc.remote.registry.configured.subpaths'; 'Facts'=@{'configuredRemoteRegistrySubtreeRoots'=@('Example/Allowed-Y')}; 'Parameters'=@{'approvedSubtreeRoots'=@('Example/Allowed')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.remote.registry.configured.subpaths'; 'Facts'=@{'configuredRemoteRegistrySubtreeRoots'=@('Example/Allowed')}; 'Parameters'=@{'approvedSubtreeRoots'=@('Example/Allowed')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.remote.registry.configured.subpaths'; 'Facts'=@{}; 'Parameters'=@{'approvedSubtreeRoots'=@('Example/Allowed')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.remote.registry.effective.reachability'; 'Facts'=@{'prohibitedAccessContext'=$true; 'observedRemoteRegistryRead'='Succeeded'; 'effectiveReaderPathAuthorization'='Allowed'; 'observedRemoteRegistryServiceState'='Running'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.remote.registry.effective.reachability'; 'Facts'=@{'prohibitedAccessContext'=$true; 'observedRemoteRegistryRead'='Succeeded'; 'effectiveReaderPathAuthorization'='Allowed'; 'observedRemoteRegistryServiceState'='Stopped'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.remote.registry.effective.reachability'; 'Facts'=@{'prohibitedAccessContext'=$true; 'observedRemoteRegistryRead'='Succeeded'; 'effectiveReaderPathAuthorization'='Allowed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.remote.registry.effective.reachability'; 'Facts'=@{'prohibitedAccessContext'=$false; 'observedRemoteRegistryRead'='Succeeded'; 'effectiveReaderPathAuthorization'='Allowed'; 'observedRemoteRegistryServiceState'='Running'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.dc.trust.expected.relationship'; 'Facts'=@{'observedTrustType'='Forest'; 'observedTrustDirection'='InboundOnly'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.trust.expected.relationship'; 'Facts'=@{'observedTrustType'='Forest'; 'observedTrustDirection'='OutboundOnly'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.trust.expected.relationship'; 'Facts'=@{'observedTrustType'='Forest'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.trust.sid.filtering'; 'Facts'=@{'observedSideFilteringMode'='ForestAware'}; 'Parameters'=@{'approvedFilteringMode'='Quarantined'}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.trust.sid.filtering'; 'Facts'=@{'observedSideFilteringMode'='Quarantined'}; 'Parameters'=@{'approvedFilteringMode'='Quarantined'}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.trust.sid.filtering'; 'Facts'=@{}; 'Parameters'=@{'approvedFilteringMode'='Quarantined'}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.patch.ownership.and.schedule'; 'Facts'=@{'accountableOwnerCount'=0; 'operatingCadence'='Monthly'; 'operatingDeadlineDays'=14; 'applicableApprovedExceptionCount'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.patch.ownership.and.schedule'; 'Facts'=@{'accountableOwnerCount'=1; 'operatingCadence'='Monthly'; 'operatingDeadlineDays'=14; 'applicableApprovedExceptionCount'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.patch.ownership.and.schedule'; 'Facts'=@{'accountableOwnerCount'=0; 'operatingCadence'='Monthly'; 'operatingDeadlineDays'=14}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.installed.update.deadline'; 'Facts'=@{'inventoryAsOfUtc'=1700000001; 'requiredUpdateInstallState'='Missing'; 'installedApprovedSupersederCount'=0; 'applicableApprovedExceptionCount'=0}; 'Parameters'=@{}; 'Bindings'=@{'requiredUpdateDeadlineUtc'=1700000000}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.installed.update.deadline'; 'Facts'=@{'inventoryAsOfUtc'=1700000000; 'requiredUpdateInstallState'='Missing'; 'installedApprovedSupersederCount'=0; 'applicableApprovedExceptionCount'=0}; 'Parameters'=@{}; 'Bindings'=@{'requiredUpdateDeadlineUtc'=1700000000}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.installed.update.deadline'; 'Facts'=@{'inventoryAsOfUtc'=1700000001; 'requiredUpdateInstallState'='Missing'; 'installedApprovedSupersederCount'=0}; 'Parameters'=@{}; 'Bindings'=@{'requiredUpdateDeadlineUtc'=1700000000}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.patch.lifecycle.state'; 'Facts'=@{'assessmentUtc'=1699999999; 'applicableSupportedExceptionCount'=0}; 'Parameters'=@{}; 'Bindings'=@{'approvedSupportLastUtc'=1700086400; 'approvedSupportStartUtc'=1700000000}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.patch.lifecycle.state'; 'Facts'=@{'assessmentUtc'=1700000000; 'applicableSupportedExceptionCount'=0}; 'Parameters'=@{}; 'Bindings'=@{'approvedSupportLastUtc'=1700086400; 'approvedSupportStartUtc'=1700000000}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.patch.lifecycle.state'; 'Facts'=@{'assessmentUtc'=1699999999}; 'Parameters'=@{}; 'Bindings'=@{'approvedSupportLastUtc'=1700086400; 'approvedSupportStartUtc'=1700000000}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.pending.reboot'; 'Facts'=@{'observedRestartDisposition'='Pending'; 'restartObservationUtc'=1700000001}; 'Parameters'=@{}; 'Bindings'=@{'restartDeadlineUtc'=1700000000}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.pending.reboot'; 'Facts'=@{'observedRestartDisposition'='Pending'; 'restartObservationUtc'=1700000000}; 'Parameters'=@{}; 'Bindings'=@{'restartDeadlineUtc'=1700000000}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.pending.reboot'; 'Facts'=@{'observedRestartDisposition'='Pending'}; 'Parameters'=@{}; 'Bindings'=@{'restartDeadlineUtc'=1700000000}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.ntp.source.hierarchy'; 'Facts'=@{'provenTimeRole'='ForestRootPdc'; 'effectiveConfiguredTimePeer'='Clock-X-Y'; 'effectiveConfiguredTimeMode'='DomainHierarchy'}; 'Parameters'=@{'requiredRootPeer'='Clock-X'}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.ntp.source.hierarchy'; 'Facts'=@{'provenTimeRole'='ForestRootPdc'; 'effectiveConfiguredTimePeer'='Clock-X'; 'effectiveConfiguredTimeMode'='DomainHierarchy'}; 'Parameters'=@{'requiredRootPeer'='Clock-X'}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.ntp.source.hierarchy'; 'Facts'=@{'provenTimeRole'='ForestRootPdc'; 'effectiveConfiguredTimeMode'='DomainHierarchy'}; 'Parameters'=@{'requiredRootPeer'='Clock-X'}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.ntp.synchronization'; 'Facts'=@{'observedSynchronizationState'='Unsynchronized'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.ntp.synchronization'; 'Facts'=@{'observedSynchronizationState'='Synchronized'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.ntp.synchronization'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.ntp.measured.offset'; 'Facts'=@{'absoluteOffsetLowerBoundMs'=101; 'absoluteOffsetUpperBoundMs'=101}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.ntp.measured.offset'; 'Facts'=@{'absoluteOffsetLowerBoundMs'=100; 'absoluteOffsetUpperBoundMs'=100}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.ntp.measured.offset'; 'Facts'=@{'absoluteOffsetUpperBoundMs'=101}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.pki.certificate.binding'; 'Facts'=@{'certificateValidatedEndpointIds'=@('Endpoint-X'); 'boundEndpointRole'='Client'}; 'Parameters'=@{}; 'Bindings'=@{'expectedEndpointId'='Endpoint-X'; 'expectedEndpointRole'='Server'}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.pki.certificate.binding'; 'Facts'=@{'certificateValidatedEndpointIds'=@('Endpoint-X'); 'boundEndpointRole'='Server'}; 'Parameters'=@{}; 'Bindings'=@{'expectedEndpointId'='Endpoint-X'; 'expectedEndpointRole'='Server'}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.pki.certificate.binding'; 'Facts'=@{'certificateValidatedEndpointIds'=@('Endpoint-X')}; 'Parameters'=@{}; 'Bindings'=@{'expectedEndpointId'='Endpoint-X'; 'expectedEndpointRole'='Server'}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.pki.certificate.chain'; 'Facts'=@{'chainRootId'='Root-X'; 'verifiedChainPolicyViolationCount'=1}; 'Parameters'=@{'approvedTrustRootIds'=@('Root-X')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.pki.certificate.chain'; 'Facts'=@{'chainRootId'='Root-X'; 'verifiedChainPolicyViolationCount'=0}; 'Parameters'=@{'approvedTrustRootIds'=@('Root-X')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.pki.certificate.chain'; 'Facts'=@{'chainRootId'='Root-X'}; 'Parameters'=@{'approvedTrustRootIds'=@('Root-X')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.pki.certificate.usage'; 'Facts'=@{'authorizedCertificateUsages'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.pki.certificate.usage'; 'Facts'=@{'authorizedCertificateUsages'=@('ServerAuthentication')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.pki.certificate.usage'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dc.pki.certificate.expiry'; 'Facts'=@{'observationUtc'=1700000000; 'certificateNotBeforeUtc'=1699913600; 'certificateNotAfterUtc'=1701209599; 'remainingLifetimeSecondsAtReference'=1209599}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dc.pki.certificate.expiry'; 'Facts'=@{'observationUtc'=1700000000; 'certificateNotBeforeUtc'=1699913600; 'certificateNotAfterUtc'=1701209600; 'remainingLifetimeSecondsAtReference'=1209600}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dc.pki.certificate.expiry'; 'Facts'=@{'observationUtc'=1700000000; 'certificateNotBeforeUtc'=1699913600; 'certificateNotAfterUtc'=1701209599}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.dormant.user'; 'Facts'=@{'confirmedInactivityLowerBoundDays'=91; 'confirmedInactivityUpperBoundDays'=91}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.dormant.user'; 'Facts'=@{'confirmedInactivityLowerBoundDays'=90; 'confirmedInactivityUpperBoundDays'=90}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.dormant.user'; 'Facts'=@{'confirmedInactivityUpperBoundDays'=91}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.dormant.computer'; 'Facts'=@{'confirmedInactivityLowerBoundDays'=91; 'confirmedInactivityUpperBoundDays'=91}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.dormant.computer'; 'Facts'=@{'confirmedInactivityLowerBoundDays'=90; 'confirmedInactivityUpperBoundDays'=90}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.dormant.computer'; 'Facts'=@{'confirmedInactivityUpperBoundDays'=91}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.disabled.user'; 'Facts'=@{'enabled'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.disabled.user'; 'Facts'=@{'enabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.disabled.user'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.hygiene.disabled.computer'; 'Facts'=@{'enabled'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.hygiene.disabled.computer'; 'Facts'=@{'enabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.hygiene.disabled.computer'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
) }
