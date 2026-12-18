# Synthetic normalized test inputs only. UTC fields are epoch seconds.
@{ FormatVersion=1; Cases=@(
    @{'id'='playbook.dns.aging.and.scavenging.record'; 'Facts'=@{'scavengingEligible'=$true; 'recordAgeSeconds'=3601}; 'Parameters'=@{}; 'Bindings'=@{'eligibleAgeLimitSeconds'=3600}; 'Outcome'='Finding'}
    @{'id'='playbook.dns.aging.and.scavenging.record'; 'Facts'=@{'scavengingEligible'=$true; 'recordAgeSeconds'=3600}; 'Parameters'=@{}; 'Bindings'=@{'eligibleAgeLimitSeconds'=3600}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dns.aging.and.scavenging.record'; 'Facts'=@{'scavengingEligible'=$true}; 'Parameters'=@{}; 'Bindings'=@{'eligibleAgeLimitSeconds'=3600}; 'Outcome'='Unknown'}
    @{'id'='playbook.dns.aging.and.scavenging.record'; 'Facts'=@{'scavengingEligible'=$false; 'recordAgeSeconds'=3600}; 'Parameters'=@{}; 'Bindings'=@{'eligibleAgeLimitSeconds'=3600}; 'Outcome'='NotApplicable'}
    @{'id'='playbook.dns.dynamic.update.mode'; 'Facts'=@{'updateMode'='None'}; 'Parameters'=@{'approvedMode'='SecureOnly'}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dns.dynamic.update.mode'; 'Facts'=@{'updateMode'='SecureOnly'}; 'Parameters'=@{'approvedMode'='SecureOnly'}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dns.dynamic.update.mode'; 'Facts'=@{}; 'Parameters'=@{'approvedMode'='SecureOnly'}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='playbook.dns.dynamic.update.authority'; 'Facts'=@{'authorizedUpdaterIds'=@('Identity-X-Y')}; 'Parameters'=@{'approvedUpdaterIds'=@('Identity-X')}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='playbook.dns.dynamic.update.authority'; 'Facts'=@{'authorizedUpdaterIds'=@('Identity-X')}; 'Parameters'=@{'approvedUpdaterIds'=@('Identity-X')}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='playbook.dns.dynamic.update.authority'; 'Facts'=@{}; 'Parameters'=@{'approvedUpdaterIds'=@('Identity-X')}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='account.expiry.flag'; 'Facts'=@{'enabled'=$true; 'passwordNeverExpires'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='account.expiry.flag'; 'Facts'=@{'enabled'=$true; 'passwordNeverExpires'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='account.expiry.flag'; 'Facts'=@{'enabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='account.expiry.flag'; 'Facts'=@{'enabled'=$false; 'passwordNeverExpires'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='computer.disabled.flag'; 'Facts'=@{'enabled'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='computer.disabled.flag'; 'Facts'=@{'enabled'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='computer.disabled.flag'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='resultant.length'; 'Facts'=@{'resultant.minimumLengthCharacters'=11}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='resultant.length'; 'Facts'=@{'resultant.minimumLengthCharacters'=12}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='resultant.length'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='resultant.complexity'; 'Facts'=@{'resultant.complexityRequired'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='resultant.complexity'; 'Facts'=@{'resultant.complexityRequired'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='resultant.complexity'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='resultant.history'; 'Facts'=@{'resultant.historyCount'=9}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='resultant.history'; 'Facts'=@{'resultant.historyCount'=10}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='resultant.history'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='resultant.age.minimum'; 'Facts'=@{'resultant.minimumAgeDays'=0}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='resultant.age.minimum'; 'Facts'=@{'resultant.minimumAgeDays'=1}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='resultant.age.minimum'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='resultant.age.maximum'; 'Facts'=@{'resultant.maximumAgeDays'=91}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='resultant.age.maximum'; 'Facts'=@{'resultant.maximumAgeDays'=90}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='resultant.age.maximum'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='resultant.reversible'; 'Facts'=@{'resultant.reversibleStorageAllowed'=$true}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='resultant.reversible'; 'Facts'=@{'resultant.reversibleStorageAllowed'=$false}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='resultant.reversible'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='resultant.lockout.attempts'; 'Facts'=@{'resultant.lockoutThreshold'=7}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='resultant.lockout.attempts'; 'Facts'=@{'resultant.lockoutThreshold'=6}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='resultant.lockout.attempts'; 'Facts'=@{}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='resultant.lockout.duration'; 'Facts'=@{'resultant.lockoutThreshold'=6; 'resultant.unlockMode'='Timed'; 'resultant.durationMinutes'=29}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='resultant.lockout.duration'; 'Facts'=@{'resultant.lockoutThreshold'=6; 'resultant.unlockMode'='Timed'; 'resultant.durationMinutes'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='resultant.lockout.duration'; 'Facts'=@{'resultant.lockoutThreshold'=6; 'resultant.unlockMode'='Timed'}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='resultant.lockout.duration'; 'Facts'=@{'resultant.lockoutThreshold'=0; 'resultant.unlockMode'='Timed'; 'resultant.durationMinutes'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
    @{'id'='resultant.lockout.reset'; 'Facts'=@{'resultant.lockoutThreshold'=6; 'resultant.resetWindowMinutes'=29}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Finding'}
    @{'id'='resultant.lockout.reset'; 'Facts'=@{'resultant.lockoutThreshold'=6; 'resultant.resetWindowMinutes'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='ScopedNonfinding'}
    @{'id'='resultant.lockout.reset'; 'Facts'=@{'resultant.lockoutThreshold'=6}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='Unknown'}
    @{'id'='resultant.lockout.reset'; 'Facts'=@{'resultant.lockoutThreshold'=0; 'resultant.resetWindowMinutes'=30}; 'Parameters'=@{}; 'Bindings'=@{}; 'Outcome'='NotApplicable'}
) }
