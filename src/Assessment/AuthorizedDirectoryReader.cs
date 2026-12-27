using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Management.Automation;
using System.Threading;

namespace ADAnalyzer.Assessment
{
    public sealed class DirectoryReadApproval
    {
        private readonly Profile profile;
        internal Profile SelectedProfile { get { return profile; } }
        internal ObservationWindow Window { get; private set; }
        internal TimeSpan MaximumDuration { get; private set; }

        public DirectoryReadApproval(object definition)
        {
            var fields = AssessmentInput.CaptureNativeMap(definition, 4, "directory read approval");
            if (fields.Count != 4 || !(fields["ValidFrom"] is DateTimeOffset) ||
                !(fields["ValidThrough"] is DateTimeOffset) || !(fields["MaximumDuration"] is TimeSpan))
                throw new ArgumentException("Select an exact directory read profile, approval window and duration.",
                    "definition");

            profile = new Profile(Profile.CaptureBoundedProfile(fields["Profile"], "approved directory profile"));
            Window = new ObservationWindow((DateTimeOffset)fields["ValidFrom"],
                (DateTimeOffset)fields["ValidThrough"]);
            MaximumDuration = (TimeSpan)fields["MaximumDuration"];
            if (MaximumDuration <= TimeSpan.Zero || MaximumDuration > TimeSpan.FromSeconds(30))
                throw new ArgumentException("Directory read duration must be positive and at most 30 seconds.", "definition");
        }

        internal Guid CheckpointSubject { get; private set; }
        internal Guid Cohort { get; private set; }

        // The ordinary expiry profile still selects a population. Only a fixed checkpoint
        // may narrow its read to one independently approved subject.
        public static DirectoryReadApproval ForCheckpoint(object definition, Guid subject, Guid cohort)
        {
            var approval = new DirectoryReadApproval(definition);
            if (subject == Guid.Empty || cohort == Guid.Empty || approval.profile.Domain != null ||
                !approval.profile.AccountRule.IsPasswordNeverExpires)
                throw new ArgumentException("Select a fixed Password never expires subject and acquisition cohort.");
            approval.CheckpointSubject = subject;
            approval.Cohort = cohort;
            return approval;
        }

        internal bool MatchesCheckpoint(Plan plan)
        {
            return Cohort != Guid.Empty && plan.AuthorizedRead && plan.SubjectGuid == CheckpointSubject &&
                profile.Matches(plan.Profile) && new DirectoryRequest(profile, false, null).Matches(plan.IdentityRequest) &&
                new DirectoryRequest(profile, true, CheckpointSubject, 1).Matches(plan.UserRequest);
        }

        internal void Validate(Profile requested)
        {
            if ((!requested.AccountRule.IsDisabledState && !requested.AccountRule.TargetsComputer) || !profile.Matches(requested) ||
                profile.SubjectGuid != requested.SubjectGuid)
                throw new ArgumentException("The approval must select this exact named disabled-state profile.",
                    "approval");
        }
    }

    // A trusted reader supplies this separate, one-use grant before observing a row.
    // A successful read, even of the exact account, cannot establish its own visibility.
    public sealed class CheckpointVisibility
    {
        private readonly DirectoryReadApproval scope;
        private int consumed;
        internal bool Terminal { get; private set; }

        public CheckpointVisibility(object definition, Guid subject, Guid cohort, bool terminal)
        {
            scope = DirectoryReadApproval.ForCheckpoint(definition, subject, cohort);
            Terminal = terminal;
        }

        internal bool Claim(Plan plan, Guid cohort)
        {
            return Interlocked.Exchange(ref consumed, 1) == 0 && scope.Cohort == cohort &&
                scope.MatchesCheckpoint(plan);
        }

        internal bool Covers(DateTimeOffset start, DateTimeOffset end)
        {
            return start <= end && scope.Window.Contains(start) && scope.Window.Contains(end) &&
                end - start < scope.MaximumDuration;
        }
    }

    internal sealed class AuthorizedDirectoryReader
    {
        private readonly DirectoryReadApproval approval;
        private readonly Action<DirectoryRequest, object, DirectoryReadResponse> dispatch;

        internal AuthorizedDirectoryReader(Profile profile, DirectoryReadApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
            : this(approval, dispatch)
        {
            approval.Validate(profile);
        }

        internal AuthorizedDirectoryReader(Plan checkpoint, DirectoryReadApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
            : this(approval, dispatch)
        {
            if (!approval.MatchesCheckpoint(checkpoint))
                throw new ArgumentException("Select the exact approved checkpoint subject and request.", "approval");
        }

        internal AuthorizedDirectoryReader(Profile disabled, Profile nextLogon, AccountReadPairApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
            : this(approval == null ? null : approval.DirectoryApproval, dispatch)
        {
            approval.Validate(disabled, nextLogon);
        }

        private AuthorizedDirectoryReader(DirectoryReadApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            if (approval == null)
                throw new ArgumentNullException("approval");
            if (dispatch == null)
                throw new ArgumentNullException("dispatch");
            this.approval = approval;
            this.dispatch = dispatch;
        }

        internal static void RequireUsableCredential(object credential)
        {
            var presented = credential as PSCredential;
            if (presented == null)
                return;
            try
            {
                presented.Password.Copy().Dispose();
            }
            catch (ObjectDisposedException)
            {
                throw new ArgumentException("Scan requires a usable explicit credential selected by the plan.", "credential");
            }
        }

        internal DirectoryEvidence Collect(Plan plan, object credential, CancellationToken cancellation,
            ScanOperation execution = null)
        {
            var budget = new DirectoryReadBudget(approval, cancellation, execution);
            bool fixedExpiry = approval.Cohort != Guid.Empty;
            var collectionId = fixedExpiry ? Guid.NewGuid() : Guid.Empty;
            var identity = new DirectoryReadResponse(budget, plan, true);
            Dispatch(plan.IdentityRequest, credential, identity, execution);
            if (!identity.SourceMatches)
            {
                var reason = identity.Refusal ?? "DirectoryIdentityUnavailable";
                return new DirectoryEvidence(plan, null, false, null, null, fixedExpiry
                    ? new CollectionExecution(execution.Id, collectionId, null, null, reason) : null, reason);
            }

            // A reused Plan must not make a prior request valid on this dispatch.
            var request = fixedExpiry ? plan.UserRequest.ForDispatch() : plan.UserRequest;
            var account = new DirectoryReadResponse(budget, plan, false, request, approval.Cohort);
            Dispatch(request, credential, account, execution);
            bool verified = account.VisibilityVerified;
            var page = account.Refusal == null
                ? new UserPage(account.Row == null ? null : new[] { account.Row }, true,
                    verified && account.Terminal, verified, account.SettledAt)
                : null;
            var collection = fixedExpiry ? new CollectionExecution(execution.Id, collectionId,
                account.StartedAt, account.StartedAt.HasValue ? (DateTimeOffset?)account.SettledAt : null,
                account.Refusal) : null;
            return new DirectoryEvidence(plan, new DirectoryIdentity(plan.Profile.Server, plan.Profile.NamingContext, true),
                true, page, null, collection, account.Refusal);
        }

        private void Dispatch(DirectoryRequest request, object credential, DirectoryReadResponse response,
            ScanOperation execution)
        {
            try
            {
                if (response.CanDispatch())
                {
                    if (execution != null)
                        execution.BeforeDirectoryRead();
                    try
                    {
                        dispatch(request, credential, response);
                    }
                    finally
                    {
                        if (execution != null)
                            execution.EndRead();
                    }
                }
            }
            finally
            {
                response.Settle();
            }
        }
    }

    internal sealed class DirectoryReadBudget
    {
        private readonly DirectoryReadApproval approval;
        private readonly CancellationToken cancellation;
        private readonly ScanOperation execution;
        private readonly Stopwatch elapsed = Stopwatch.StartNew();
        private int remainingBytes = 4096;
        private DateTimeOffset lastCheck;

        internal DirectoryReadBudget(DirectoryReadApproval approval, CancellationToken cancellation,
            ScanOperation execution = null)
        {
            this.approval = approval;
            this.cancellation = cancellation;
            this.execution = execution;
        }

        internal string ReadRefusal(DateTimeOffset now)
        {
            if (cancellation.IsCancellationRequested || (execution != null && execution.CancellationRequested))
                return "DirectoryReadCancelled";
            if (now < lastCheck)
                return "DirectoryReadClockMovedBackward";
            lastCheck = now;
            if (!approval.Window.Contains(now))
                return "DirectoryReadApprovalUnavailable";
            return elapsed.Elapsed >= approval.MaximumDuration ? "DirectoryReadTimeLimitExceeded" : null;
        }

        internal bool IncludeBytes(int bytes)
        {
            if (bytes > remainingBytes)
                return false;
            remainingBytes -= bytes;
            return true;
        }

        internal bool IncludeText(string value)
        {
            // Bound the copied attribute payload in UTF-16 bytes without converting a reply to another buffer.
            return value == null || (value.Length <= remainingBytes / sizeof(char) &&
                IncludeBytes(value.Length * sizeof(char)));
        }
    }

    // Only the host adapter can receive this transient callback. It holds no credential or dispatch delegate.
    public sealed class DirectoryReadResponse
    {
        private readonly DirectoryReadBudget budget;
        private readonly Plan plan;
        private readonly bool identity;
        private bool received;
        private bool settled;
        private Guid? accountGuid;
        private string accountDn;
        private readonly DirectoryRequest request;
        private readonly Guid cohort;
        private CheckpointVisibility visibility;
        private bool grantPresented;
        internal DateTimeOffset? StartedAt { get; private set; }
        internal bool VisibilityVerified
        {
            get
            {
                return settled && Refusal == null && Row != null && visibility != null && StartedAt.HasValue &&
                    visibility.Covers(StartedAt.Value, SettledAt);
            }
        }
        internal bool Terminal { get { return visibility != null && visibility.Terminal; } }

        internal bool SourceMatches { get; private set; }
        internal UserRecord Row { get; private set; }
        internal DateTimeOffset SettledAt { get; private set; }
        internal string Refusal { get; private set; }

        internal DirectoryReadResponse(DirectoryReadBudget budget, Plan plan, bool identity,
            DirectoryRequest request = null, Guid cohort = default(Guid))
        {
            this.budget = budget;
            this.plan = plan;
            this.identity = identity;
            this.request = request;
            this.cohort = cohort;
        }

        public void BindCheckpointVisibility(DirectoryRequest actual, CheckpointVisibility grant)
        {
            if (settled || cohort == Guid.Empty)
                return;
            bool qualified = grant != null && grant.Claim(plan, cohort);
            visibility = !grantPresented && !received && qualified && ReferenceEquals(request, actual) &&
                plan.UserRequest.Matches(actual) ? grant : null;
            grantPresented = true;
        }

        public bool CanDispatch()
        {
            if (settled || Refusal != null)
                return false;
            var now = DateTimeOffset.UtcNow;
            Refusal = budget.ReadRefusal(now);
            if (Refusal == null && cohort != Guid.Empty && !StartedAt.HasValue)
                StartedAt = now;
            return Refusal == null;
        }

        public bool TryAcceptRow()
        {
            if (!CanDispatch())
                return false;
            if (received)
            {
                Refusal = "DirectoryReadResponseLimitExceeded";
                return false;
            }
            received = true;
            return true;
        }

        public void ObserveIdentity(object serverValue, object contextValue)
        {
            if (!identity || !received || !CanDispatch())
                return;
            var server = serverValue as string;
            var context = contextValue as string;
            if (!budget.IncludeText(server) || !budget.IncludeText(context))
                Refusal = "DirectoryReadResponseLimitExceeded";
            else if (string.IsNullOrEmpty(server) || string.IsNullOrEmpty(context))
                Refusal = "DirectoryIdentityUnavailable";
            else if (StringComparer.OrdinalIgnoreCase.Equals(server, plan.Profile.Server) &&
                StringComparer.OrdinalIgnoreCase.Equals(context, plan.Profile.NamingContext))
                SourceMatches = true;
            else
                Refusal = "DirectoryIdentityMismatch";
        }

        public bool TryObserveAccountIdentity(object guidValue)
        {
            if (identity || !received || !CanDispatch())
                return false;
            Guid guid;
            var guidText = guidValue as string;
            if (!budget.IncludeText(guidText) || !budget.IncludeBytes(16))
            {
                Refusal = "DirectoryReadResponseLimitExceeded";
                return false;
            }
            if (guidValue is Guid)
                guid = (Guid)guidValue;
            else if (!Guid.TryParseExact(guidText, "D", out guid))
                guid = Guid.Empty;
            if (guid == Guid.Empty || guid != plan.SubjectGuid)
            {
                Refusal = guid == Guid.Empty ? "SubjectIdentityUnverified" : "SubjectIdentityMismatch";
                return false;
            }

            accountGuid = guid;
            return true;
        }

        public bool TryObserveAccountScope(object dnValue)
        {
            if (!accountGuid.HasValue || !CanDispatch())
                return false;
            var dn = dnValue as string;
            if (!budget.IncludeText(dn))
            {
                Refusal = "DirectoryReadResponseLimitExceeded";
                return false;
            }
            if (!DirectoryName.IsImmediateChild(dn, plan.Profile.SearchBase))
            {
                Refusal = "SubjectOutOfScope";
                return false;
            }

            accountDn = dn;
            return true;
        }

        public void ObserveAccount(object classesValue, object categoryValue, object accountControl)
        {
            ObserveAccountFacts(classesValue, categoryValue, accountControl, null);
        }

        public void ObserveAccountWithPasswordLastSet(object classesValue, object categoryValue,
            object accountControl, object passwordLastSet)
        {
            ObserveAccountFacts(classesValue, categoryValue, accountControl, passwordLastSet);
        }

        public void ObserveAccountWithPasswordLastSetMember(object classesValue, object categoryValue,
            object accountControl, object providerRow)
        {
            if (accountDn == null || !CanDispatch())
                return;
            if (!plan.Profile.AccountRule.ReadsPasswordLastSet)
            {
                ObserveAccount(classesValue, categoryValue, accountControl);
                return;
            }

            var row = providerRow == null ? null : PSObject.AsPSObject(providerRow);
            var member = row == null ? null : row.Properties["pwdLastSet"];
            var dictionary = row != null && member == null ? row.BaseObject as IDictionary : null;
            object passwordLastSet = null;
            bool unavailable = false;
            try
            {
                // ETS returns the getter failure here. PowerShell member syntax can collapse it into null.
                if (member != null || dictionary != null)
                {
                    var value = member != null ? member.Value : dictionary["pwdLastSet"];
                    if (!ReferenceEquals(value, System.Management.Automation.Internal.AutomationNull.Value))
                    {
                        var wrapped = value as PSObject;
                        passwordLastSet = wrapped == null ? value : wrapped.BaseObject;
                    }
                }
            }
            catch (GetValueException error)
            {
                var cause = error.GetBaseException();
                if (cause is PipelineStoppedException || cause is OperationCanceledException)
                    throw;
                unavailable = true;
            }
            ObserveAccountFacts(classesValue, categoryValue, accountControl, passwordLastSet, unavailable);
        }

        private void ObserveAccountFacts(object classesValue, object categoryValue,
            object accountControl, object passwordLastSet, bool passwordLastSetUnavailable = false)
        {
            if (accountDn == null || !CanDispatch())
                return;
            var category = categoryValue as string;
            bool readPasswordLastSet = plan.Profile.AccountRule.ReadsPasswordLastSet;
            if (!budget.IncludeText(category) || !budget.IncludeText(accountControl as string) || !budget.IncludeBytes(4) ||
                (readPasswordLastSet && (!budget.IncludeText(passwordLastSet as string) || !budget.IncludeBytes(8))))
            {
                Refusal = "DirectoryReadResponseLimitExceeded";
                return;
            }

            var classText = classesValue as string;
            var entries = classText == null ? classesValue as IEnumerable : new[] { classText };
            var classes = new List<string>();
            if (entries != null)
            {
                foreach (var entry in entries)
                {
                    var name = entry as string;
                    if (classes.Count == 16 || !budget.IncludeText(name))
                    {
                        Refusal = "DirectoryReadResponseLimitExceeded";
                        return;
                    }
                    if (string.IsNullOrEmpty(name))
                    {
                        Refusal = "DirectoryReadResponseMalformed";
                        return;
                    }
                    classes.Add(name);
                }
            }
            var lastSet = readPasswordLastSet && passwordLastSetUnavailable
                ? PasswordLastSetState.Unavailable
                : UserRecord.ClassifyPasswordLastSet(readPasswordLastSet ? passwordLastSet : null);
            Row = new UserRecord(accountGuid.Value, accountDn, classes.ToArray(), category, accountControl, lastSet);
        }

        public void MarkUnavailable(bool denied)
        {
            if (!settled)
                Refusal = denied ? "DirectoryReadDenied" : "DirectoryReadUnavailable";
        }

        public void MarkUnqualifiedTransport()
        {
            if (!settled)
                Refusal = "DirectoryReadTransportUnqualified";
        }

        internal void Settle()
        {
            SettledAt = DateTimeOffset.UtcNow;
            Refusal = budget.ReadRefusal(SettledAt) ?? Refusal;
            if (Refusal == null && !identity && received && Row == null)
                Refusal = "DirectoryReadResponseMalformed";
            if (Refusal != null)
            {
                SourceMatches = false;
                Row = null;
                // A refused read keeps its attempt and reason, never an inverted observation interval.
                if (StartedAt > SettledAt)
                    StartedAt = null;
            }
            settled = true;
        }
    }

    public sealed class AccountReadPairApproval
    {
        private readonly Profile nextLogon;
        internal DirectoryReadApproval DirectoryApproval { get; private set; }

        public AccountReadPairApproval(object definition)
        {
            var fields = AssessmentInput.CaptureNativeMap(definition, 5, "account pair approval");
            if (fields.Count != 5)
                throw new ArgumentException("Select both exact profiles, approval window and duration.", "definition");
            var selectedNextLogon = Profile.CaptureBoundedProfile(fields["NextLogonProfile"], "approved next-logon profile");
            nextLogon = new Profile(selectedNextLogon);
            DirectoryApproval = new DirectoryReadApproval(new Hashtable {
                { "Profile", fields["DisabledProfile"] },
                { "ValidFrom", fields["ValidFrom"] },
                { "ValidThrough", fields["ValidThrough"] },
                { "MaximumDuration", fields["MaximumDuration"] }
            });
            RequirePair(DirectoryApproval.SelectedProfile, nextLogon);
        }

        internal void Validate(Profile disabled, Profile selectedNextLogon)
        {
            RequirePair(disabled, selectedNextLogon);
            DirectoryApproval.Validate(disabled);
            if (!nextLogon.Matches(selectedNextLogon) || nextLogon.SubjectGuid != selectedNextLogon.SubjectGuid)
                throw new ArgumentException("The approval must select this exact named next-logon profile.", "approval");
        }

        private static void RequirePair(Profile disabled, Profile nextLogon)
        {
            if (disabled == null || nextLogon == null || !disabled.AccountRule.IsDisabledState ||
                !nextLogon.AccountRule.ReadsPasswordLastSet || !disabled.SubjectGuid.HasValue ||
                disabled.SubjectGuid != nextLogon.SubjectGuid || !disabled.MatchesReadContext(nextLogon))
                throw new ArgumentException("Select disabled-state and next-logon profiles for the same approved user and read context.");
        }
    }

    public sealed class AccountReadPairPlan
    {
        internal Plan Disabled { get; private set; }
        internal Plan NextLogon { get; private set; }

        internal AccountReadPairPlan(Profile disabled, Profile nextLogon, object owner)
        {
            NextLogon = new Plan(nextLogon, owner, authorizedRead: true);
            Disabled = new Plan(disabled, owner, authorizedRead: true, approvedUserRequest: NextLogon.UserRequest);
        }

        public DirectoryRequest IdentityRequest { get { return NextLogon.IdentityRequest; } }
        public DirectoryRequest UserRequest { get { return NextLogon.UserRequest; } }
        public Profile DisabledProfile { get { return Disabled.Profile; } }
        public Profile NextLogonProfile { get { return NextLogon.Profile; } }
    }

    public sealed class AccountReadPairResult
    {
        internal AccountReadPairResult(ScanResult disabled, ScanResult nextLogon)
        {
            Disabled = disabled;
            NextLogon = nextLogon;
        }

        public ScanResult Disabled { get; private set; }
        public ScanResult NextLogon { get; private set; }
    }

    public sealed class AccountReadPair
    {
        private readonly Profile disabled;
        private readonly Profile nextLogon;
        private readonly Func<object, string> readerIdentity;
        private readonly AuthorizedDirectoryReader reader;
        private readonly AccountSettingEvaluator evaluator = new AccountSettingEvaluator();
        private readonly object owner = new object();

        public AccountReadPair(Profile disabled, Profile nextLogon, Func<object, string> readerIdentity,
            AccountReadPairApproval approval, Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            if (readerIdentity == null)
                throw new ArgumentNullException("readerIdentity");
            reader = new AuthorizedDirectoryReader(disabled, nextLogon, approval, dispatch);
            this.disabled = disabled;
            this.nextLogon = nextLogon;
            this.readerIdentity = readerIdentity;
        }

        public static AccountReadPair FromProfiles(object disabled, object nextLogon, Func<object, string> readerIdentity,
            AccountReadPairApproval approval, Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            return new AccountReadPair(
                new Profile(Profile.CaptureBoundedProfile(disabled, "selected disabled-state profile")),
                new Profile(Profile.CaptureBoundedProfile(nextLogon, "selected next-logon profile")),
                readerIdentity, approval, dispatch);
        }

        public AccountReadPairPlan Plan()
        {
            return new AccountReadPairPlan(disabled, nextLogon, owner);
        }

        public AccountReadPairResult Scan(AccountReadPairPlan plan, object credential)
        {
            return Scan(plan, credential, CancellationToken.None);
        }

        public AccountReadPairResult Scan(AccountReadPairPlan plan, object credential, CancellationToken cancellation)
        {
            if (plan == null || !ReferenceEquals(plan.NextLogon.Owner, owner))
                throw new ArgumentException("Scan requires a pair plan issued by this account assessment.", "plan");
            if (credential == null || !StringComparer.OrdinalIgnoreCase.Equals(disabled.ReaderIdentity, readerIdentity(credential)))
                throw new ArgumentException("Scan requires the explicit credential selected by the plan.", "credential");
            AuthorizedDirectoryReader.RequireUsableCredential(credential);
            using (cancellation.IsCancellationRequested ? null : ScanWorker.ReserveForegroundRead())
            {
                var evidence = reader.Collect(plan.NextLogon, credential, cancellation);
                return new AccountReadPairResult(
                    Operations.EvaluateCaptured(plan.Disabled, evidence, evaluator),
                    Operations.EvaluateCaptured(plan.NextLogon, evidence, evaluator));
            }
        }
    }
}
