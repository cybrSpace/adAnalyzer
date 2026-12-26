using System;
using System.Management.Automation;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace ADAnalyzer.Assessment
{
    internal sealed class AccountRule
    {
        internal const uint AccountDisabled = 0x00000002U;

        internal static readonly AccountRule PasswordNeverExpires =
            new AccountRule("ACCOUNT.PASSWORD_NEVER_EXPIRES", 0x00010000U,
                "PasswordNeverExpiresSet", "PasswordNeverExpiresClear");

        private static readonly AccountRule DisabledState =
            new AccountRule("ACCOUNT.DISABLED_STATE", AccountDisabled,
                "AccountDisabledSet", "AccountDisabledClear", requiresSubjectGuid: true, includeDisabledAccounts: true);

        private static readonly AccountRule ComputerDisabledState =
            new AccountRule("COMPUTER.DISABLED_STATE", AccountDisabled,
                "ComputerDisabledSet", "ComputerDisabledClear", requiresSubjectGuid: true, includeDisabledAccounts: true);

        private static readonly AccountRule NextLogonPasswordChange =
            new AccountRule("ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING", 0x00010000U,
                "PasswordChangePendingAtNextLogon", "PasswordLastSetDated", requiresSubjectGuid: true);

        private static readonly AccountRule[] Supported = {
            PasswordNeverExpires,
            DisabledState,
            ComputerDisabledState,
            NextLogonPasswordChange,
            new AccountRule("ACCOUNT.NONDELEGABLE_REQUIRED", 0x00100000U,
                "NondelegableFlagSet", "NondelegableFlagClear", requiresSubjectGuid: true,
                includeDisabledAccounts: true, findingWhenSet: false),
            new AccountRule("ACCOUNT.PASSWORD_NOT_REQUIRED", 0x00000020U,
                "PasswordNotRequiredSet", "PasswordNotRequiredClear"),
            new AccountRule("ACCOUNT.REVERSIBLE_STORAGE_FLAG", 0x00000080U,
                "ReversibleStorageAccountFlagSet", "ReversibleStorageAccountFlagClear"),
            new AccountRule("KERBEROS.DES_ONLY", 0x00200000U,
                "DesOnlySet", "DesOnlyClear"),
            new AccountRule("KERBEROS.PREAUTH_NOT_REQUIRED", 0x00400000U,
                "PreauthenticationNotRequiredSet", "PreauthenticationNotRequiredClear")
        };

        private readonly uint mask;
        private readonly bool includeDisabledAccounts;
        private readonly bool findingWhenSet;

        private AccountRule(string ruleId, uint mask, string setReason, string clearReason,
            bool requiresSubjectGuid = false, bool includeDisabledAccounts = false, bool findingWhenSet = true)
        {
            RuleId = ruleId;
            this.mask = mask;
            SetReason = setReason;
            ClearReason = clearReason;
            RequiresSubjectGuid = requiresSubjectGuid;
            this.includeDisabledAccounts = includeDisabledAccounts;
            this.findingWhenSet = findingWhenSet;
        }

        internal string RuleId { get; private set; }
        internal string SetReason { get; private set; }
        internal string ClearReason { get; private set; }
        internal bool RequiresSubjectGuid { get; private set; }

        internal bool IsPasswordNeverExpires
        {
            get { return ReferenceEquals(this, PasswordNeverExpires); }
        }

        internal bool IsDisabledState
        {
            get { return ReferenceEquals(this, DisabledState); }
        }

        internal bool TargetsComputer
        {
            get { return ReferenceEquals(this, ComputerDisabledState); }
        }

        internal bool ReadsPasswordLastSet
        {
            get { return ReferenceEquals(this, NextLogonPasswordChange); }
        }

        internal static AccountRule Select(string ruleId)
        {
            foreach (var rule in Supported)
            {
                if (StringComparer.Ordinal.Equals(ruleId, rule.RuleId))
                    return rule;
            }
            throw new ArgumentException("The profile selects an unsupported account setting.", "RuleId");
        }

        internal bool AppliesTo(bool enabled)
        {
            return enabled || includeDisabledAccounts;
        }

        internal bool IsFinding(bool flagSet)
        {
            return flagSet == findingWhenSet;
        }

        internal bool IsSet(uint accountControl)
        {
            return (accountControl & mask) != 0;
        }
    }

    internal enum AccountKind
    {
        Unverified,
        User,
        Computer,
        Contact
    }

    // Only project the approved rule's scalar inputs across the decision boundary.
    internal static class AccountProjection
    {
        internal static AccountResult Decide(AccountSettingEvaluator evaluator, string searchBase,
            bool domain, Guid? subjectGuid, AccountRule rule, bool allowPasswordNeverExpires,
            UserRecord row, bool readerViewVerified, bool terminalPage, bool subjectObserved = false)
        {
            if (row == null || !row.ObjectGuid.HasValue)
                return new AccountResult("Unknown", "SubjectIdentityUnverified");

            var guid = row.ObjectGuid;
            if (subjectGuid.HasValue && guid != subjectGuid)
                return new AccountResult("Unknown", "SubjectIdentityMismatch");
            bool inScope = !domain
                ? DirectoryName.IsImmediateChild(row.DistinguishedName, searchBase)
                : DirectoryName.IsDomainObject(row.DistinguishedName, searchBase);
            if (!inScope)
                return new AccountResult("Unknown", "SubjectOutOfScope", guid);
            var kind = AccountSettingEvaluator.ClassifyAccount(row);
            if (rule.TargetsComputer)
            {
                if (kind == AccountKind.User && readerViewVerified && terminalPage)
                    return new AccountResult("NotApplicable", "SubjectIsNotComputer", guid, eligible: false);
                if (kind != AccountKind.Computer)
                    return new AccountResult("Unknown", "SubjectKindUnverified", guid);
            }
            else if (kind != AccountKind.User)
            {
                if (kind == AccountKind.Unverified)
                    return new AccountResult("Unknown", "SubjectKindUnverified", guid);
                if (domain)
                    return new AccountResult("Unknown", "SubjectOutOfSelector", guid);
                if (!readerViewVerified || !terminalPage)
                    return new AccountResult("Unknown", "SubjectKindUnverified", guid);
                return new AccountResult("NotApplicable", "SubjectIsNotUser", guid, eligible: false);
            }
            if (!row.UserAccountControl.HasValue)
            {
                var reason = row.HasAccountControl ? "UserAccountControlInvalid" : "UserAccountControlMissing";
                return new AccountResult("Unknown", reason, guid, eligible: true);
            }

            uint control = row.UserAccountControl.Value;
            bool enabled = (control & AccountRule.AccountDisabled) == 0;
            bool flagSet = rule.IsSet(control);
            if (rule.ReadsPasswordLastSet)
                return evaluator.EvaluateNextLogonPasswordChange(rule, guid.Value, row.PasswordLastSet,
                    enabled, flagSet, readerViewVerified, terminalPage);
            // A visible clear bit is a fact about this user, even if the next page failed.
            bool covered = terminalPage ||
                (rule.IsPasswordNeverExpires && subjectObserved && enabled && !flagSet);
            return evaluator.EvaluateSetting(rule, allowPasswordNeverExpires, guid.Value, enabled, flagSet,
                readerViewVerified, covered);
        }
    }

    public sealed class AccountSettingEvaluator
    {
        public AccountResult Evaluate(Plan plan, UserRecord row,
            bool readerViewVerified, bool terminalPage)
        {
            if (plan == null)
                throw new ArgumentNullException("plan");
            if (plan.Domain != null)
                throw new ArgumentException("Evaluate the issued Domain collection with its configured checks.", "plan");
            return EvaluateAccount(plan.Profile, row, readerViewVerified, terminalPage, plan.SubjectGuid);
        }

        internal AccountResult EvaluateAccount(Profile profile, UserRecord row,
            bool readerViewVerified, bool terminalPage, Guid? subjectGuid)
        {
            return AccountProjection.Decide(this, profile.SearchBase, false, subjectGuid,
                profile.AccountRule, profile.AllowPasswordNeverExpires, row, readerViewVerified, terminalPage);
        }

        internal AccountResult EvaluateNextLogonPasswordChange(AccountRule rule, Guid guid,
            PasswordLastSetState lastSet, bool enabled, bool neverExpires, bool readerViewVerified, bool terminalPage)
        {
            if (lastSet == PasswordLastSetState.Missing)
                return new AccountResult("Unknown", "PasswordLastSetMissing", guid, enabled, eligible: true);
            if (lastSet == PasswordLastSetState.Invalid)
                return new AccountResult("Unknown", "PasswordLastSetInvalid", guid, enabled, eligible: true);
            if (lastSet == PasswordLastSetState.Unavailable)
                return new AccountResult("Unknown", "PasswordLastSetUnavailable", guid, enabled, eligible: true);
            if (!readerViewVerified)
                return new AccountResult("Unknown", "ReaderViewUnverified", guid, enabled, eligible: true);
            if (!terminalPage)
                return new AccountResult("Unknown", "PageIncomplete", guid, enabled, eligible: true);
            if (!enabled)
                return new AccountResult("NotApplicable", "AccountDisabled", guid, enabled, eligible: true);
            if (lastSet == PasswordLastSetState.Dated)
                return new AccountResult("ScopedNonfinding", rule.ClearReason, guid, enabled, eligible: true);
            if (neverExpires)
                return new AccountResult("ScopedNonfinding", "PasswordNeverExpiresOverridesNextLogonChange", guid, enabled, eligible: true);
            return new AccountResult("Finding", rule.SetReason, guid, enabled, eligible: true);
        }

        internal AccountResult EvaluateSetting(Profile profile, Guid guid, bool enabled, bool flagSet,
            bool readerViewVerified, bool terminalPage)
        {
            return EvaluateSetting(profile.AccountRule, profile.AllowPasswordNeverExpires, guid, enabled, flagSet,
                readerViewVerified, terminalPage);
        }

        internal AccountResult EvaluateSetting(AccountRule rule, bool allowPasswordNeverExpires, Guid guid,
            bool enabled, bool flagSet, bool readerViewVerified, bool decisionCovered)
        {
            bool? neverExpires = rule.IsPasswordNeverExpires ? (bool?)flagSet : null;
            if (!readerViewVerified)
                return new AccountResult("Unknown", "ReaderViewUnverified", guid, enabled, neverExpires, eligible: true);
            if (rule.TargetsComputer && !decisionCovered)
                return new AccountResult("Unknown", "PageIncomplete", guid, enabled, eligible: true);
            if (!rule.AppliesTo(enabled))
                return new AccountResult("NotApplicable", "AccountDisabled", guid, enabled, neverExpires, eligible: true);
            bool isFinding = rule.IsFinding(flagSet);
            var observedReason = flagSet ? rule.SetReason : rule.ClearReason;
            bool allowedByProfile = rule.IsPasswordNeverExpires && allowPasswordNeverExpires;
            if (isFinding && !allowedByProfile)
                return new AccountResult("Finding", observedReason, guid, enabled, neverExpires, eligible: true);
            if (!decisionCovered)
                return new AccountResult("Unknown", "PageIncomplete", guid, enabled, neverExpires, eligible: true);
            return new AccountResult("ScopedNonfinding",
                isFinding ? "AllowedByProfile" : observedReason, guid, enabled, neverExpires, eligible: true);
        }

        internal static AccountKind ClassifyAccount(UserRecord row)
        {
            bool user = false;
            bool computer = false;
            bool contact = false;
            var comparer = StringComparer.OrdinalIgnoreCase;
            foreach (string name in row.ObjectClasses)
            {
                if (string.IsNullOrWhiteSpace(name) || comparer.Equals(name, "group") ||
                    comparer.Equals(name, "groupPolicyContainer"))
                    return AccountKind.Unverified;
                if (comparer.Equals(name, "user"))
                    user = true;
                else if (comparer.Equals(name, "computer"))
                    computer = true;
                else if (comparer.Equals(name, "contact"))
                    contact = true;
            }

            // A provider may return just the leaf class or include the inherited user class of a computer.
            if (contact)
                return !user && !computer && DirectoryName.IsPersonCategory(row.ObjectCategory)
                    ? AccountKind.Contact : AccountKind.Unverified;
            if (computer)
                return DirectoryName.IsComputerCategory(row.ObjectCategory) ? AccountKind.Computer : AccountKind.Unverified;
            return user && DirectoryName.IsPersonCategory(row.ObjectCategory) ? AccountKind.User : AccountKind.Unverified;
        }
    }

    internal sealed class DirectoryCollector
    {
        private readonly Func<DirectoryRequest, object, DirectoryIdentity> readIdentity;
        private readonly Func<DirectoryRequest, object, UserPage> readUsers;
        private readonly Func<DirectoryRequest, object, GroupPage> readGroups;
        private readonly Func<DirectoryRequest, object, GpoPage> readGpos;
        private readonly Func<DateTimeOffset> readTime;

        private readonly Func<CatalogPopulationRequest, CatalogPopulation> population;

        internal DirectoryCollector(Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DateTimeOffset> readTime,
            Func<DirectoryRequest, object, GroupPage> readGroups, Func<DirectoryRequest, object, GpoPage> readGpos,
            Func<CatalogPopulationRequest, CatalogPopulation> population = null)
        {
            this.population = population;
            if (readIdentity == null)
                throw new ArgumentNullException("readIdentity");
            if (readUsers == null)
                throw new ArgumentNullException("readUsers");
            this.readIdentity = readIdentity;
            this.readUsers = readUsers;
            this.readGroups = readGroups;
            this.readGpos = readGpos;
            this.readTime = readTime;
        }

        internal DirectoryEvidence Collect(Plan plan, object credential, Guid? recheckRunId = null,
            ObservationWindow approvedDispatch = null, ScanOperation execution = null, DomainBudget budget = null)
        {
            var profile = plan.Profile;
            var collectionId = recheckRunId.HasValue ? Guid.NewGuid() : Guid.Empty;
            if (budget == null)
                budget = execution == null ? DomainBudget.Start(plan.Domain) : execution.Budget;
            DirectoryIdentity identity = null;
            if (DomainBudget.TryDispatch(execution, budget, 0))
            {
                try
                {
                    identity = readIdentity(plan.IdentityRequest, credential);
                }
                finally
                {
                    if (execution != null)
                        execution.EndRead();
                }
            }
            if (budget != null && !budget.CheckDeadline())
                identity = null;
            bool sourceMatches = identity != null && identity.Available &&
                StringComparer.OrdinalIgnoreCase.Equals(identity.Server, profile.Server) &&
                StringComparer.OrdinalIgnoreCase.Equals(identity.NamingContext, profile.NamingContext);
            if (plan.Domain != null)
                return new DirectoryEvidence(plan, DomainCollection.Capture(plan, credential, readUsers, readGroups,
                    readGpos, identity, sourceMatches, execution, budget, population));

            UserPage page = null;
            QualifiedAccountObservation original = null;
            DateTimeOffset? userReadStartedAt = null;
            DateTimeOffset? userReadCompletedAt = null;
            string readRefusal = null;
            if (sourceMatches)
            {
                bool captureOriginal = plan.OriginalSubjectGuid.HasValue;
                bool recordUserInterval = captureOriginal || recheckRunId.HasValue;
                // Keep ordinary foreground request identity. Scoped worker and original
                // receipts must never qualify a second dispatch of the same Plan.
                bool scopedDispatch = captureOriginal || (execution != null && profile.AccountRule.IsPasswordNeverExpires);
                var request = scopedDispatch ? plan.UserRequest.ForPopulationDispatch() : plan.UserRequest;
                DateTimeOffset? readTimeBeforeDispatch = recordUserInterval ? (DateTimeOffset?)readTime() : null;
                if (approvedDispatch != null && !approvedDispatch.Contains(readTimeBeforeDispatch.Value))
                {
                    readRefusal = readTimeBeforeDispatch.Value < approvedDispatch.Earliest
                        ? "RecheckClockMovedBackward" : "OriginalApprovalUnavailableBeforeTargetedRead";
                }
                else
                {
                    userReadStartedAt = readTimeBeforeDispatch;
                    if (execution != null)
                        execution.BeforeDirectoryRead();
                    try
                    {
                        page = readUsers(request, credential);
                    }
                    finally
                    {
                        if (execution != null)
                            execution.EndRead();
                    }
                    if (recordUserInterval)
                        userReadCompletedAt = readTime();
                    if (page != null && page.PopulationDispatch != null &&
                        !ReferenceEquals(page.PopulationDispatch, request.PopulationDispatch))
                    {
                        readRefusal = "ScopedResponseUnverified";
                        page = null;
                    }
                    if (captureOriginal && page != null && page.Available && page.Terminal && page.ReaderViewVerified &&
                        page.Rows.Count <= request.PageSize && page.DecisiveObservation != null)
                    {
                        original = page.DecisiveObservation.QualifyOriginal(request, plan.OriginalSubjectGuid.Value,
                            page.ObservedAt, userReadStartedAt.Value, userReadCompletedAt.Value);
                    }
                }
            }
            var collection = recheckRunId.HasValue
                ? new CollectionExecution(recheckRunId.Value, collectionId, userReadStartedAt, userReadCompletedAt, readRefusal)
                : null;
            return new DirectoryEvidence(plan, identity, sourceMatches, page, original, collection,
                collection == null ? readRefusal : null);
        }
    }

    public sealed class Analyzer
    {
        public Operations Assessment { get; private set; }

        public Analyzer(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers)
            : this(profile, readerIdentity, readIdentity, readUsers, () => DateTimeOffset.UtcNow)
        {
        }

        public Analyzer(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DateTimeOffset> readTime)
        {
            Assessment = new Operations(profile, readerIdentity, readIdentity, readUsers, readTime);
        }

        public static Analyzer CreateWithGroupReader(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups)
        {
            return CreateWithInventoryReaders(profile, readerIdentity, readIdentity, readUsers, readGroups, null);
        }

        public static Analyzer CreateWithInventoryReaders(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos)
        {
            return new Analyzer(profile, readerIdentity, readIdentity, readUsers, readGroups, readGpos);
        }

        public static Analyzer CreateWithInventoryReaders(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos,
            Func<CatalogPopulationRequest, CatalogPopulation> population)
        {
            return new Analyzer(profile, readerIdentity, readIdentity, readUsers, readGroups, readGpos, population);
        }

        private Analyzer(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos,
            Func<CatalogPopulationRequest, CatalogPopulation> population = null)
        {
            Assessment = new Operations(profile, readerIdentity, readIdentity, readUsers, () => DateTimeOffset.UtcNow,
                readGroups: readGroups, readGpos: readGpos, population: population);
        }

        public static Analyzer CreateAuthorizedReader(Profile profile, Func<object, string> readerIdentity,
            DirectoryReadApproval approval, Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            return new Analyzer(profile, readerIdentity, approval, dispatch);
        }

        private Analyzer(Profile profile, Func<object, string> readerIdentity, DirectoryReadApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            Assessment = new Operations(profile, readerIdentity, approval, dispatch);
        }

        public static Analyzer CreatePackagedWorker(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, string manifest,
            Action observeCaller, Action<string, string> emit)
        {
            return CreatePackagedWorker(profile, readerIdentity, readIdentity, readUsers, manifest, observeCaller, emit, null);
        }

        public static Analyzer CreatePackagedWorker(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, string manifest,
            Action observeCaller, Action<string, string> emit, Action<InformationRecord> emitInformation)
        {
            return CreatePackagedWorker(profile, readerIdentity, readIdentity, readUsers, null, manifest,
                observeCaller, emit, emitInformation);
        }

        public static Analyzer CreatePackagedWorker(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            string manifest, Action observeCaller, Action<string, string> emit, Action<InformationRecord> emitInformation)
        {
            return CreatePackagedWorker(profile, readerIdentity, readIdentity, readUsers, readGroups, null, manifest,
                observeCaller, emit, emitInformation);
        }

        public static Analyzer CreatePackagedWorker(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos, string manifest,
            Action observeCaller, Action<string, string> emit, Action<InformationRecord> emitInformation)
        {
            if (profile == null)
                throw new ArgumentNullException("profile");
            profile.RequireWorkerProfile();
            return new Analyzer(profile, readerIdentity, readIdentity, readUsers, readGroups, readGpos, manifest,
                observeCaller, emit, emitInformation);
        }

        private Analyzer(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos, string manifest,
            Action observeCaller, Action<string, string> emit, Action<InformationRecord> emitInformation)
        {
            Assessment = new Operations(profile, readerIdentity, readIdentity, readUsers, () => DateTimeOffset.UtcNow,
                new ScanWorker(manifest, observeCaller, emit, emitInformation), readGroups, readGpos);
        }
    }

    public sealed class Operations
    {
        private readonly Profile profile;
        private readonly Func<object, string> readerIdentity;
        private readonly DirectoryCollector collector;
        private readonly AuthorizedDirectoryReader authorizedReader;
        private readonly Func<DateTimeOffset> readTime;
        private readonly object owner = new object();
        private readonly AccountSettingEvaluator evaluator = new AccountSettingEvaluator();
        private readonly ScanWorker worker;

        internal Operations(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DateTimeOffset> readTime, ScanWorker worker = null,
            Func<DirectoryRequest, object, GroupPage> readGroups = null, Func<DirectoryRequest, object, GpoPage> readGpos = null,
            Func<CatalogPopulationRequest, CatalogPopulation> population = null)
            : this(profile, readerIdentity)
        {
            if (profile.AccountRule.TargetsComputer)
                throw new ArgumentException("The selected computer requires a foreground authorized directory reader.", "profile");
            if (profile.Domain != null && profile.Domain.IncludesGroups && readGroups == null)
                throw new ArgumentException("The selected Group inventory requires a bounded Group reader.", "readGroups");
            if (profile.Domain != null && profile.Domain.IncludesGpos && readGpos == null)
                throw new ArgumentException("The selected GPO inventory requires a bounded GPO reader.", "readGpos");
            collector = new DirectoryCollector(readIdentity, readUsers, readTime, readGroups, readGpos, population);
            if (readTime == null)
                throw new ArgumentNullException("readTime");
            this.readTime = readTime;
            this.worker = worker;
        }

        internal Operations(Profile profile, Func<object, string> readerIdentity, DirectoryReadApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
            : this(profile, readerIdentity)
        {
            RequireSingleCheck("The exact directory reader approval");
            readTime = () => DateTimeOffset.UtcNow;
            authorizedReader = new AuthorizedDirectoryReader(profile, approval, dispatch);
        }

        private Operations(Profile profile, Func<object, string> readerIdentity)
        {
            if (profile == null)
                throw new ArgumentNullException("profile");
            if (readerIdentity == null)
                throw new ArgumentNullException("readerIdentity");
            this.profile = profile;
            this.readerIdentity = readerIdentity;
        }

        public Plan Plan()
        {
            return new Plan(profile, owner, authorizedRead: authorizedReader != null);
        }

        public PopulationRecheckPlan PlanPopulationRecheck(PopulationApproval approval)
        {
            if (worker == null)
                throw new InvalidOperationException("Population recheck requires the packaged worker.");
            return new PopulationRecheckPlan(Plan(), approval);
        }

        public PopulationRecheckResult ScanPopulationRecheck(PopulationRecheckPlan plan,
            PopulationApproval currentApproval, byte[] readerBindingKey, PSCredential credential,
            TimeSpan maximumEvidenceAge, bool requestStandalone)
        {
            if (plan == null || !ReferenceEquals(plan.Approval, currentApproval) ||
                !currentApproval.Current(DateTimeOffset.UtcNow) || (requestStandalone && !currentApproval.Standalone))
                throw new ArgumentException("Select the current approval for this population recheck.", "currentApproval");
            if (maximumEvidenceAge <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException("maximumEvidenceAge");

            var selected = RequireWorkerCredential(plan.Population, credential, "Population recheck");
            var binding = readerBindingKey == null ? null : ReaderBinding.Compute(profile, readerBindingKey);
            OriginAdmission admission;
            try
            {
                admission = Documents.AdmitOrigin(currentApproval.Selection, profile, binding, plan.Check);
            }
            catch (UnauthorizedAccessException)
            {
                throw new UnauthorizedAccessException("Access to the approved population original was denied.");
            }
            catch (IOException)
            {
                throw new IOException("The exact approved population original could not be captured.");
            }
            ScanResult fresh = null;
            if (admission.Reason == null)
            {
                var pin = new PopulationPin(currentApproval, admission);
                pin.RequireCurrent();
                var operation = worker.Start(plan.Population, selected, owner, populationPin: pin);
                fresh = worker.GetResult(operation);
            }
            return new PopulationRecheckResult(plan, admission, fresh, maximumEvidenceAge, requestStandalone);
        }

        public Plan PlanForOriginal(Guid subjectGuid)
        {
            RequireSingleCheck("Original evidence preparation");
            if (subjectGuid == Guid.Empty)
                throw new ArgumentException("Select one nonempty account subject GUID.", "subjectGuid");
            if (!profile.AccountRule.IsPasswordNeverExpires)
                throw new InvalidOperationException("Original evidence preparation requires the Password never expires rule.");

            return new Plan(profile, owner, originalSubjectGuid: subjectGuid);
        }

        public ScanResult Scan(Plan plan, object credential)
        {
            if (authorizedReader != null)
                return Scan(plan, credential, CancellationToken.None);
            if (worker == null)
                return EvaluateEvidence(plan, CollectEvidence(plan, credential, "Scan"));
            return worker.GetResult(StartScan(plan, credential, "Scan"));
        }

        public ScanResult Scan(Plan plan, object credential, CancellationToken cancellation)
        {
            if (authorizedReader == null)
                throw new InvalidOperationException("The cancellation-token Scan requires a foreground authorized reader.");
            ValidatePlan(plan, "Scan");
            ValidateCredential(credential);
            AuthorizedDirectoryReader.RequireUsableCredential(credential);
            return EvaluateEvidence(plan, authorizedReader.Collect(plan, credential, cancellation));
        }

        internal static ScanResult ScanCheckpointSubject(Plan selected, DirectoryReadApproval approval,
            PSCredential credential, Action<DirectoryRequest, object, DirectoryReadResponse> dispatch,
            ScanOperation execution)
        {
            if (approval.Cohort != Guid.Empty)
            {
                if (credential == null || !StringComparer.OrdinalIgnoreCase.Equals(
                    selected.Profile.ReaderIdentity, credential.UserName))
                    throw new ArgumentException("The checkpoint requires the approved reader.", "credential");
                var reader = new AuthorizedDirectoryReader(selected, approval, dispatch);
                var captured = reader.Collect(selected, credential, CancellationToken.None, execution);
                return EvaluateCaptured(selected, captured, new AccountSettingEvaluator());
            }
            var assessment = new Operations(selected.Profile,
                input =>
                {
                    var supplied = input as PSCredential;
                    return supplied == null ? null : supplied.UserName;
                }, approval, dispatch);
            var plan = assessment.Plan();
            assessment.ValidateCredential(credential);
            var evidence = assessment.authorizedReader.Collect(plan, credential, CancellationToken.None, execution);
            return assessment.EvaluateEvidence(plan, evidence);
        }

        public CheckpointScanPlan PlanCheckpoint(DirectoryReadApproval firstApproval,
            object secondProfile, DirectoryReadApproval secondApproval)
        {
            RequireCheckpointWorker();
            var second = Profile.FromWorkerProfile(secondProfile);
            if (second.Domain != null)
                throw new ArgumentException("Checkpoint requires exact single-check profiles.", "secondProfile");
            return new CheckpointScanPlan(owner, profile, second, firstApproval, secondApproval);
        }

        public CheckpointScanOperation StartCheckpoint(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile storage, object credential)
        {
            return RunCheckpointStep(plan, requestId, storage, credential, false);
        }

        public CheckpointScanOperation Resume(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile storage, object credential)
        {
            return RunCheckpointStep(plan, requestId, storage, credential, true);
        }

        public CheckpointScanProgress ReadCheckpoint(CheckpointScanPlan plan, Guid requestId, CheckpointProfile storage)
        {
            ValidateCheckpoint(plan, requestId, storage);
            return CheckpointSession.Read(plan, requestId, storage);
        }

        public PreparedAccountEvidence PrepareCheckpointEvidence(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile storage, Guid runId, Guid subject, Guid evaluationId,
            string artifactId, string artifactVersion)
        {
            ValidateCheckpoint(plan, requestId, storage);
            if (runId == Guid.Empty || subject == Guid.Empty || evaluationId == Guid.Empty)
                throw new ArgumentException("Select the exact checkpoint run, subject and recorded evaluation.");
            if (plan.Subject(0).SubjectGuid != subject && plan.Subject(1).SubjectGuid != subject)
                throw new ArgumentException("Select a subject in the approved checkpoint plan.", "subject");
            if (!SavedFields.IsText(artifactId) || !SavedFields.IsText(artifactVersion))
                throw new ArgumentException("Select an artifact ID and version.");

            return CheckpointSession.PrepareEvidence(plan, requestId, storage, runId, subject, evaluationId,
                artifactId, artifactVersion);
        }

        public ScanProgress CheckpointStatus(CheckpointScanOperation operation)
        {
            return Status(RequireCheckpointOperation(operation));
        }

        public bool CancelCheckpoint(CheckpointScanOperation operation)
        {
            return Cancel(RequireCheckpointOperation(operation));
        }

        public ScanProgress ShutdownCheckpoint(CheckpointScanOperation operation, TimeSpan timeout)
        {
            return Shutdown(RequireCheckpointOperation(operation), timeout);
        }

        public CheckpointScanProgress GetCheckpointResult(CheckpointScanOperation operation)
        {
            GetResult(RequireCheckpointOperation(operation));
            return operation.LastCommittedProgress;
        }

        private ScanOperation RequireCheckpointOperation(CheckpointScanOperation operation)
        {
            if (operation == null)
                throw new ArgumentNullException("operation");
            return RequireOperation(operation.Operation);
        }

        internal CheckpointScanOperation RunCheckpointStep(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile storage, object credential, bool resume, Action beforeDispatch = null)
        {
            ValidateCheckpoint(plan, requestId, storage);
            var selected = credential as PSCredential;
            if (selected == null || !StringComparer.OrdinalIgnoreCase.Equals(profile.ReaderIdentity, selected.UserName))
                throw new ArgumentException("The checkpoint requires the exact approved reader credential.", "credential");
            if (!resume)
            {
                var now = DateTimeOffset.UtcNow;
                plan.RequireCurrentApproval(0, now);
                plan.RequireCurrentApproval(1, now);
            }
            var step = new CheckpointStep(plan, requestId, storage, resume);
            return new CheckpointScanOperation(worker.Start(plan.Subject(0), selected, owner, step, beforeDispatch), step);
        }

        internal void ValidateCheckpoint(CheckpointScanPlan plan, Guid requestId, CheckpointProfile storage)
        {
            RequireCheckpointWorker();
            if (plan == null || !ReferenceEquals(owner, plan.Owner))
                throw new ArgumentException("Select a checkpoint plan issued by this assessment.", "plan");
            if (requestId == Guid.Empty)
                throw new ArgumentException("Select a nonempty logical request ID.", "requestId");
            if (storage == null)
                throw new ArgumentNullException("storage");
        }

        private void RequireCheckpointWorker()
        {
            RequireSingleCheck("Checkpoint");
            if (worker == null)
                throw new InvalidOperationException("Checkpoint requires the packaged scan worker.");
        }

        public CheckpointReceipt Checkpoint(Plan plan, Guid requestId, CheckpointProfile storage)
        {
            if (worker == null)
                throw new InvalidOperationException("Checkpoint requires the packaged scan worker.");
            ValidatePlan(plan, "Checkpoint");
            RequireSingleCheck("Checkpoint");
            if (plan.OriginalSubjectGuid.HasValue || plan.AuthorizedRead)
                throw new ArgumentException("Checkpoint requires an ordinary packaged worker plan.", "plan");
            if (requestId == Guid.Empty)
                throw new ArgumentException("Select a nonempty logical request ID.", "requestId");
            if (storage == null)
                throw new ArgumentNullException("storage");

            return CheckpointStore.Admit(storage, plan, requestId);
        }

        public ScanOperation Start(Plan plan, object credential)
        {
            return StartScan(plan, credential, "Start");
        }

        public ScanOperation StartDomainCheckpoint(Plan plan, Guid requestId, CheckpointProfile storage,
            PSCredential credential)
        {
            return RunDomainCheckpoint(plan, requestId, storage, credential, false);
        }

        public ScanOperation ResumeDomainCheckpoint(Plan plan, Guid requestId, CheckpointProfile storage,
            PSCredential credential)
        {
            return RunDomainCheckpoint(plan, requestId, storage, credential, true);
        }

        public ScanOperation ResumeDomainCheckpoint(Plan plan, Guid requestId, CheckpointProfile storage,
            PSCredential credential, DomainCheckpointRead next)
        {
            if (next != DomainCheckpointRead.FirstComputerPage && next != DomainCheckpointRead.RestartComputers)
                throw new ArgumentOutOfRangeException("next");
            return RunDomainCheckpoint(plan, requestId, storage, credential, true, next);
        }

        private ScanOperation RunDomainCheckpoint(Plan plan, Guid requestId, CheckpointProfile storage,
            PSCredential credential, bool resume, DomainCheckpointRead? next = null)
        {
            var selected = RequireWorkerCredential(plan, credential, resume ? "ResumeDomainCheckpoint" : "StartDomainCheckpoint");
            CommittedUsers.RequirePlan(plan);
            if (storage == null || requestId == Guid.Empty)
                throw new ArgumentException("Select an approved checkpoint store and request ID.");
            var step = new DomainCheckpointStep(storage, requestId, resume, next);
            return worker.Start(plan, selected, owner, domainStep: step);
        }

        public ScanProgress Status(ScanOperation operation)
        {
            return RequireOperation(operation).Snapshot();
        }

        public bool Cancel(ScanOperation operation)
        {
            return RequireOperation(operation).RequestCancellation();
        }

        public ScanResult GetResult(ScanOperation operation)
        {
            RequireOperation(operation);
            return worker.GetResult(operation);
        }

        public ScanResult GetAvailableResult(ScanOperation operation)
        {
            return RequireOperation(operation).GetAvailableResult();
        }

        public ScanProgress Shutdown(ScanOperation operation, TimeSpan timeout)
        {
            return RequireOperation(operation).Shutdown(timeout);
        }

        private ScanOperation RequireOperation(ScanOperation operation)
        {
            if (operation == null || !ReferenceEquals(operation.Owner, owner))
                throw new ArgumentException("Select a scan operation issued by this assessment.", "operation");
            return operation;
        }

        internal ScanOperation StartScan(Plan plan, object credential, string operation, Action beforeDispatch = null,
            Action beforeExecution = null)
        {
            var selected = RequireWorkerCredential(plan, credential, operation);
            return worker.Start(plan, selected, owner, beforeDispatch: beforeDispatch, beforeExecution: beforeExecution);
        }

        internal PSCredential RequireWorkerCredential(Plan plan, object credential, string operation)
        {
            if (worker == null)
                throw new InvalidOperationException("Start requires an assessment configured for the packaged scan worker.");

            ValidatePlan(plan, operation);
            var selected = credential as PSCredential;
            if (selected == null || !StringComparer.OrdinalIgnoreCase.Equals(profile.ReaderIdentity, selected.UserName))
                throw new ArgumentException(operation + " requires the explicit credential selected by the plan.", "credential");
            return selected;
        }

        internal ScanResult ScanInWorker(Profile expected, Guid? subject, Guid? originalSubject,
            PSCredential credential, ScanOperation execution, Plan domainIntent = null,
            Func<PSCredential, object> openPopulation = null)
        {
            if (!ReferenceEquals(expected, profile))
                throw new ArgumentException("The worker assessment must use the approved profile.", "expected");
            var plan = new Plan(profile, owner, subject, originalSubject);
            if ((plan.Domain == null) != (domainIntent == null) ||
                (domainIntent != null && !domainIntent.MatchesDomainIntent(plan)))
                throw new ArgumentException("The worker could not rebind the exact Domain plan.", "expected");
            ValidateCredential(credential);
            if (execution.DomainStep != null)
            {
                execution.RequireActive();
                execution.DomainStep.Open(plan, execution);
            }
            DirectoryEvidence evidence;
            if (plan.Domain != null && plan.Domain.OneLevel)
            {
                // PowerShell can wrap the returned session. Keep the original owner and its cleanup.
                var opened = openPopulation == null ? null : openPopulation(credential);
                var wrapper = opened as PSObject;
                var source = (wrapper == null ? opened : wrapper.ImmediateBaseObject) as PopulationReader;
                if (source == null)
                    throw new InvalidOperationException("The approved bounded population provider is unavailable.");
                evidence = source.Read(plan, execution);
            }
            else
                evidence = collector.Collect(plan, credential, execution: execution);
            execution.BeforeEvaluation();
            return EvaluateEvidence(plan, evidence);
        }

        public DirectoryEvidence Collect(Plan plan, object credential)
        {
            RequireExistingCollectionRoute();
            return CollectEvidence(plan, credential, "Collect");
        }

        private void ValidatePlan(Plan plan, string operation)
        {
            if (plan == null || !ReferenceEquals(plan.Owner, owner))
                throw new ArgumentException(operation + " requires a plan issued by this assessment.", "plan");
        }

        private DirectoryEvidence CollectEvidence(Plan plan, object credential, string operation)
        {
            var budget = DomainBudget.Start(profile.Domain);
            ValidatePlan(plan, operation);
            ValidateCredential(credential, operation);
            return collector.Collect(plan, credential, budget: budget);
        }

        private void RequireExistingCollectionRoute()
        {
            if (authorizedReader != null)
                throw new InvalidOperationException("This directory approval applies only to its exact Scan.");
        }

        public ScanResult Evaluate(Plan plan, DirectoryEvidence evidence)
        {
            if (plan == null || !ReferenceEquals(plan.Owner, owner))
                throw new ArgumentException("Evaluate requires a plan issued by this assessment.", "plan");
            if (evidence == null)
                throw new ArgumentNullException("evidence");
            if (!evidence.Matches(plan))
                throw new ArgumentException("The collected evidence does not match the selected assessment plan.", "evidence");
            return EvaluateEvidence(plan, evidence);
        }

        private void RequireSingleCheck(string operation)
        {
            if (profile.Domain != null)
                throw new InvalidOperationException(operation + " requires an exact single-check profile.");
        }

        public AccountRecheckPlan PlanRecheck(SavedAccountEvidence original, AccountRecheckSelection selection)
        {
            return SelectRecheck(original, selection, null);
        }

        public AccountOriginPlan PlanRecheck(SavedAccountEvidence original, AccountRecheckSelection selection,
            AccountOriginSelection approvedOrigin)
        {
            if (approvedOrigin == null)
                throw new ArgumentNullException("approvedOrigin");
            return new AccountOriginPlan(SelectRecheck(original, selection, approvedOrigin), approvedOrigin);
        }

        private AccountRecheckPlan SelectRecheck(SavedAccountEvidence original, AccountRecheckSelection selection,
            AccountOriginSelection approvedOrigin)
        {
            RequireSingleCheck("Recheck");
            RequireExistingCollectionRoute();
            if (original == null)
                throw new ArgumentNullException("original");
            if (selection == null)
                throw new ArgumentNullException("selection");
            if (!original.MatchesRecheckSelection(profile, selection, approvedOrigin))
                throw new ArgumentException("The admitted record does not establish the approved original finding.", "selection");

            return new AccountRecheckPlan(new Plan(profile, owner, selection.SubjectGuid), selection);
        }

        public AccountOriginPlan PlanOriginRecheck(AccountOriginSelection selection)
        {
            RequireSingleCheck("Original recheck");
            if (selection == null)
                throw new ArgumentNullException("selection");
            if (!profile.AccountRule.IsPasswordNeverExpires ||
                selection.Finding.RuleVersion != SavedAccountEvidence.PasswordExpiryRuleVersion)
                throw new ArgumentException("Select the supported Password never expires original rule.", "selection");

            var recheck = new AccountRecheckPlan(new Plan(profile, owner, selection.Finding.SubjectGuid), selection.Finding);
            return new AccountOriginPlan(recheck, selection);
        }

        public AccountOriginRecheckResult ScanOriginRecheck(AccountOriginPlan plan, AccountOriginSelection currentApproval,
            byte[] readerBindingKey, object credential, TimeSpan maximumEvidenceAge)
        {
            return ScanOriginRecheck(plan, currentApproval, readerBindingKey, credential, maximumEvidenceAge, false);
        }

        public AccountOriginRecheckResult ScanOriginRecheck(AccountOriginPlan plan, AccountOriginSelection currentApproval,
            byte[] readerBindingKey, object credential, TimeSpan maximumEvidenceAge, bool includeStandaloneObservation)
        {
            if (plan == null || !ReferenceEquals(plan.Recheck.CollectionPlan.Owner, owner))
                throw new ArgumentException("Select an original plan issued by this assessment.", "plan");
            if (!plan.Selection.Matches(currentApproval))
                throw new ArgumentException("The current approval must match both selections exactly.", "currentApproval");
            if (maximumEvidenceAge <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException("maximumEvidenceAge");

            var beforeAdmission = readTime();
            var selected = plan.Recheck.Selection;
            if (beforeAdmission <= selected.OriginalWindow.Latest || beforeAdmission > selected.ValidThrough)
                throw new ArgumentException("The approved original selection is unavailable at admission.", "currentApproval");
            ValidateCredential(credential);
            OriginAdmission admission;
            try
            {
                var binding = readerBindingKey == null ? null : ReaderBinding.Compute(profile, readerBindingKey);
                admission = Documents.AdmitOrigin(currentApproval, profile, binding);
            }
            catch (UnauthorizedAccessException)
            {
                throw new UnauthorizedAccessException("Access to the exact approved original was denied.");
            }
            catch (IOException)
            {
                throw new IOException("The exact approved original could not be captured.");
            }
            if (admission.PinnedOrigin == null)
                return new AccountOriginRecheckResult(admission, null);

            // The immutable pair remains available after the underlying reads have been released.
            var dispatchTime = readTime();
            if (dispatchTime < beforeAdmission || dispatchTime > selected.ValidThrough)
                return new AccountOriginRecheckResult(admission, null, "OriginalApprovalUnavailableBeforeDispatch");

            var runId = Guid.NewGuid();
            var linked = CollectRecheck(plan.Recheck, credential, maximumEvidenceAge, readTime, dispatchTime, runId,
                includeStandaloneObservation);
            return new AccountOriginRecheckResult(admission, linked);
        }

        public AccountRecheckResult ScanRecheck(AccountRecheckPlan recheck, object credential, TimeSpan maximumEvidenceAge)
        {
            return ScanRecheck(recheck, credential, maximumEvidenceAge, readTime);
        }

        public AccountRecheckResult ScanRecheck(AccountRecheckPlan recheck, object credential,
            DateTimeOffset comparisonTime, TimeSpan maximumEvidenceAge)
        {
            return ScanRecheck(recheck, credential, maximumEvidenceAge, () => comparisonTime);
        }

        private AccountRecheckResult ScanRecheck(AccountRecheckPlan recheck, object credential,
            TimeSpan maximumEvidenceAge, Func<DateTimeOffset> clock)
        {
            if (recheck == null || !ReferenceEquals(recheck.CollectionPlan.Owner, owner))
                throw new ArgumentException("Scan requires a recheck plan issued by this assessment.", "recheck");
            if (maximumEvidenceAge <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException("maximumEvidenceAge");
            var startedAt = clock();
            if (startedAt <= recheck.Selection.OriginalWindow.Latest || startedAt > recheck.Selection.ValidThrough)
                throw new ArgumentException("The approved original selection is unavailable at the comparison time.",
                    "comparisonTime");

            ValidateCredential(credential);
            return CollectRecheck(recheck, credential, maximumEvidenceAge, clock, startedAt);
        }

        private AccountRecheckResult CollectRecheck(AccountRecheckPlan recheck, object credential,
            TimeSpan maximumEvidenceAge, Func<DateTimeOffset> clock, DateTimeOffset startedAt, Guid? recheckRunId = null,
            bool includeStandaloneObservation = false)
        {
            // A decisive receipt belongs to this execution's request, even when reusing a recheck plan.
            var plan = new Plan(profile, owner, recheck.Selection.SubjectGuid);
            var approvedDispatch = recheckRunId.HasValue
                ? new ObservationWindow(startedAt, recheck.Selection.ValidThrough) : null;
            var evidence = collector.Collect(plan, credential, recheckRunId, approvedDispatch);
            var completedAt = clock();
            var scan = EvaluateEvidence(plan, evidence);
            return AccountRecheckResult.FromObservation(recheck, plan.UserRequest, evidence.Page, scan,
                startedAt, completedAt, maximumEvidenceAge, includeStandaloneObservation);
        }

        private void ValidateCredential(object credential, string operation = "Scan")
        {
            if (credential == null ||
                !StringComparer.OrdinalIgnoreCase.Equals(profile.ReaderIdentity, readerIdentity(credential)))
                throw new ArgumentException(operation + " requires the explicit credential selected by the plan.", "credential");
        }

        private ScanResult EvaluateEvidence(Plan plan, DirectoryEvidence evidence)
        {
            return EvaluateCaptured(plan, evidence, evaluator);
        }

        internal static ScanResult EvaluateCaptured(Plan plan, DirectoryEvidence evidence, AccountSettingEvaluator evaluator)
        {
            if (evidence.Domain != null)
                return DomainEvaluation.Evaluate(plan, evidence.Domain, evaluator);
            if (evidence.ReadRefusal != null)
                return Limited(plan, evidence.ReadRefusal, null, evidence.Collection);
            if (!evidence.SourceMatches)
            {
                var reason = evidence.Identity == null || !evidence.Identity.Available
                    ? "DirectoryIdentityUnavailable"
                    : "DirectoryIdentityMismatch";
                return Limited(plan, reason, null, evidence.Collection);
            }

            var page = evidence.Page;
            if (evidence.Collection != null && evidence.Collection.ReadRefusal != null)
                return Limited(plan, evidence.Collection.ReadRefusal, null, evidence.Collection);
            if (page == null || !page.Available)
                return Limited(plan, page != null && page.Denied ? "DirectoryReadDenied" :
                    "DirectoryReadUnavailable", page == null ? null : (DateTimeOffset?)page.ObservedAt, evidence.Collection);
            if (page.ObservedAt == DateTimeOffset.MinValue)
                return Limited(plan, "ObservationTimeUnverified", null, evidence.Collection);
            if (evidence.PageLimitExceeded)
                return Limited(plan, "PageLimitExceeded", page.ObservedAt, evidence.Collection);
            if (page.Rows.Count == 0)
                return Limited(plan, "NoSubjectsObserved", page.ObservedAt, evidence.Collection);
            if (plan.SubjectGuid.HasValue && page.Rows.Count > 1)
                return Limited(plan, "SubjectIdentityAmbiguous", page.ObservedAt, evidence.Collection);

            var counts = new Dictionary<Guid, int>();
            foreach (var row in page.Rows)
            {
                if (row == null || !row.ObjectGuid.HasValue)
                    continue;
                var guid = row.ObjectGuid.Value;
                int count;
                counts.TryGetValue(guid, out count);
                counts[guid] = count + 1;
            }

            var results = new List<AccountResult>(page.Rows.Count);
            bool limited = !page.ReaderViewVerified || !page.Terminal || page.KnownSubjectMissing;
            foreach (var row in page.Rows)
            {
                var result = row != null && row.ObjectGuid.HasValue && counts[row.ObjectGuid.Value] > 1
                    ? new AccountResult("Unknown", "SubjectIdentityAmbiguous", row.ObjectGuid)
                    : evaluator.EvaluateAccount(plan.Profile, row, page.ReaderViewVerified, page.Terminal, plan.SubjectGuid);
                limited = limited || result.Outcome == "Unknown";
                results.Add(result);
            }
            return new ScanResult(plan, limited ? "Limited" : "Complete", results, page.ObservedAt, evidence);
        }

        private static ScanResult Limited(Plan plan, string reason, DateTimeOffset? observedAt, CollectionExecution collection)
        {
            return new ScanResult(plan, "Limited",
                new[] { new AccountResult("Unknown", reason) }, observedAt, collection: collection);
        }
    }
}
