# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='playbook.gpo.local.users.groups'; 'Facts'=@{'configuredAction'='Replace'; 'membersAdded'=@('S-1-5-21-909-808-707-6051'); 'membersRemoved'=@('S-1-5-21-909-808-707-6052')}; 'Parameters'=@{}; 'Bindings'=@{'approvedAction'='Update'; 'approvedMembers'=@('S-1-5-21-909-808-707-6051'); 'approvedRemovals'=@('S-1-5-21-909-808-707-6052')}; 'Outcome'='Finding'}
    @{'id'='playbook.gpo.local.users.groups'; 'Facts'=@{'configuredAction'='Update'; 'membersAdded'=@('S-1-5-21-909-808-707-6051'); 'membersRemoved'=@('S-1-5-21-909-808-707-6052')}; 'Parameters'=@{}; 'Bindings'=@{'approvedAction'='Update'; 'approvedMembers'=@('S-1-5-21-909-808-707-6051'); 'approvedRemovals'=@('S-1-5-21-909-808-707-6052')}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.gpo.local.users.groups'; 'Facts'=@{'membersAdded'=@('S-1-5-21-909-808-707-6051'); 'membersRemoved'=@('S-1-5-21-909-808-707-6052')}; 'Parameters'=@{}; 'Bindings'=@{'approvedAction'='Update'; 'approvedMembers'=@('S-1-5-21-909-808-707-6051'); 'approvedRemovals'=@('S-1-5-21-909-808-707-6052')}; 'Outcome'='Unknown'}
    @{'id'='playbook.gpo.user.rights'; 'Facts'=@{'assignedSids'=@('S-1-5-21-909-808-707-6052')}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForRight'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='Finding'}
    @{'id'='playbook.gpo.user.rights'; 'Facts'=@{'assignedSids'=@('S-1-5-21-909-808-707-6051')}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForRight'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.gpo.user.rights'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{'expectedSidsForRight'=@('S-1-5-21-909-808-707-6051')}; 'Outcome'='Unknown'}
    @{'id'='playbook.legacy.ssl'; 'Facts'=@{'selectedVariant'='SSL3'; 'observedProtocols'=@('SSL3')}; 'Parameters'=@{'disallowedVariants'=@('SSL3')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.legacy.ssl'; 'Facts'=@{'selectedVariant'='SSL3'; 'observedProtocols'=@()}; 'Parameters'=@{'disallowedVariants'=@('SSL3')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.legacy.ssl'; 'Facts'=@{'selectedVariant'='SSL3'}; 'Parameters'=@{'disallowedVariants'=@('SSL3')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.legacy.configured.availability'; 'Facts'=@{'selectedVariant'='SSL3'; 'configuredProtocols'=@('SSL3')}; 'Parameters'=@{'disallowedVariants'=@('SSL3')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.legacy.configured.availability'; 'Facts'=@{'selectedVariant'='SSL3'; 'configuredProtocols'=@()}; 'Parameters'=@{'disallowedVariants'=@('SSL3')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.legacy.configured.availability'; 'Facts'=@{'selectedVariant'='SSL3'}; 'Parameters'=@{'disallowedVariants'=@('SSL3')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.legacy.tls10.11'; 'Facts'=@{'selectedVariant'='TLS1.0'; 'observedProtocols'=@('TLS1.0')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.legacy.tls10.11'; 'Facts'=@{'selectedVariant'='TLS1.0'; 'observedProtocols'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.legacy.tls10.11'; 'Facts'=@{'selectedVariant'='TLS1.0'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.legacy.ntlmv1'; 'Facts'=@{'selectedVariant'='NTLMv1'; 'observedProtocols'=@('NTLMv1')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.legacy.ntlmv1'; 'Facts'=@{'selectedVariant'='NTLMv1'; 'observedProtocols'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.legacy.ntlmv1'; 'Facts'=@{'selectedVariant'='NTLMv1'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.legacy.smbv1'; 'Facts'=@{'selectedVariant'='SMBv1'; 'observedProtocols'=@('SMBv1')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.legacy.smbv1'; 'Facts'=@{'selectedVariant'='SMBv1'; 'observedProtocols'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.legacy.smbv1'; 'Facts'=@{'selectedVariant'='SMBv1'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.legacy.lm'; 'Facts'=@{'selectedVariant'='LM'; 'observedProtocols'=@('LM')}; 'Parameters'=@{'disallowedVariants'=@('LM')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.legacy.lm'; 'Facts'=@{'selectedVariant'='LM'; 'observedProtocols'=@()}; 'Parameters'=@{'disallowedVariants'=@('LM')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.legacy.lm'; 'Facts'=@{'selectedVariant'='LM'}; 'Parameters'=@{'disallowedVariants'=@('LM')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.legacy.digest'; 'Facts'=@{'selectedVariant'='Digest'; 'observedProtocols'=@('Digest')}; 'Parameters'=@{'disallowedVariants'=@('Digest')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.legacy.digest'; 'Facts'=@{'selectedVariant'='Digest'; 'observedProtocols'=@()}; 'Parameters'=@{'disallowedVariants'=@('Digest')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.legacy.digest'; 'Facts'=@{'selectedVariant'='Digest'}; 'Parameters'=@{'disallowedVariants'=@('Digest')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.weak.cipher.des'; 'Facts'=@{'selectedVariant'='DES'; 'observedCiphers'=@('DES')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.weak.cipher.des'; 'Facts'=@{'selectedVariant'='DES'; 'observedCiphers'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.weak.cipher.des'; 'Facts'=@{'selectedVariant'='DES'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.weak.cipher.configured.availability'; 'Facts'=@{'selectedVariant'='DES'; 'configuredCiphers'=@('DES')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.weak.cipher.configured.availability'; 'Facts'=@{'selectedVariant'='DES'; 'configuredCiphers'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.weak.cipher.configured.availability'; 'Facts'=@{'selectedVariant'='DES'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.weak.cipher.3des'; 'Facts'=@{'selectedVariant'='3DES'; 'observedCiphers'=@('3DES')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.weak.cipher.3des'; 'Facts'=@{'selectedVariant'='3DES'; 'observedCiphers'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.weak.cipher.3des'; 'Facts'=@{'selectedVariant'='3DES'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.weak.cipher.rc4'; 'Facts'=@{'selectedVariant'='RC4'; 'observedCiphers'=@('RC4')}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.weak.cipher.rc4'; 'Facts'=@{'selectedVariant'='RC4'; 'observedCiphers'=@()}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.weak.cipher.rc4'; 'Facts'=@{'selectedVariant'='RC4'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dns.name.servers.and.resolvers.nameservers'; 'Facts'=@{'nameServers'=@('control.invalid-Y')}; 'Parameters'=@{'expected'=@('control.invalid')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dns.name.servers.and.resolvers.nameservers'; 'Facts'=@{'nameServers'=@('control.invalid')}; 'Parameters'=@{'expected'=@('control.invalid')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dns.name.servers.and.resolvers.nameservers'; 'Facts'=@{}; 'Parameters'=@{'expected'=@('control.invalid')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dns.name.servers.and.resolvers.roothints'; 'Facts'=@{'rootHints'=@('control.invalid-Y')}; 'Parameters'=@{'expected'=@('control.invalid')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dns.name.servers.and.resolvers.roothints'; 'Facts'=@{'rootHints'=@('control.invalid')}; 'Parameters'=@{'expected'=@('control.invalid')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dns.name.servers.and.resolvers.roothints'; 'Facts'=@{}; 'Parameters'=@{'expected'=@('control.invalid')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dns.name.servers.and.resolvers.forwarders'; 'Facts'=@{'forwarders'=@('control.invalid-Y')}; 'Parameters'=@{'expected'=@('control.invalid')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dns.name.servers.and.resolvers.forwarders'; 'Facts'=@{'forwarders'=@('control.invalid')}; 'Parameters'=@{'expected'=@('control.invalid')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dns.name.servers.and.resolvers.forwarders'; 'Facts'=@{}; 'Parameters'=@{'expected'=@('control.invalid')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dns.name.servers.and.resolvers.fallbackenabled'; 'Facts'=@{'fallbackEnabled'=$false}; 'Parameters'=@{'expected'=$true}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dns.name.servers.and.resolvers.fallbackenabled'; 'Facts'=@{'fallbackEnabled'=$true}; 'Parameters'=@{'expected'=$true}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dns.name.servers.and.resolvers.fallbackenabled'; 'Facts'=@{}; 'Parameters'=@{'expected'=$true}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dns.aging.and.scavenging.serverscavengingenabled'; 'Facts'=@{'serverScavengingEnabled'=$false}; 'Parameters'=@{'expected'=$true}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dns.aging.and.scavenging.serverscavengingenabled'; 'Facts'=@{'serverScavengingEnabled'=$true}; 'Parameters'=@{'expected'=$true}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dns.aging.and.scavenging.serverscavengingenabled'; 'Facts'=@{}; 'Parameters'=@{'expected'=$true}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dns.aging.and.scavenging.zoneagingenabled'; 'Facts'=@{'zoneAgingEnabled'=$false}; 'Parameters'=@{'expected'=$true}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dns.aging.and.scavenging.zoneagingenabled'; 'Facts'=@{'zoneAgingEnabled'=$true}; 'Parameters'=@{'expected'=$true}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dns.aging.and.scavenging.zoneagingenabled'; 'Facts'=@{}; 'Parameters'=@{'expected'=$true}; 'Bindings'=@{}; 'Outcome'='Unknown'}
) }
