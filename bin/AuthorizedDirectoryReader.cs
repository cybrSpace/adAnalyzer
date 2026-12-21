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

        internal void Validate(Profile requested)
        {
            if ((!requested.AccountRule.IsDisabledState && !requested.AccountRule.TargetsComputer) || !profile.Matches(requested) ||
                profile.SubjectGuid != requested.SubjectGuid)
                throw new ArgumentException("The approval must select this exact named disabled-state profile.",
                    "approval");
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
            var identity = new DirectoryReadResponse(budget, plan, true);
            Dispatch(plan.IdentityRequest, credential, identity, execution);
            if (!identity.SourceMatches)
                return new DirectoryEvidence(plan, null, false, null, null, null,
                    identity.Refusal ?? "DirectoryIdentityUnavailable");

            var account = new DirectoryReadResponse(budget, plan, false);
            Dispatch(plan.UserRequest, credential, account, execution);
            var page = account.Refusal == null
                ? new UserPage(account.Row == null ? null : new[] { account.Row }, true,
                    false, false, account.SettledAt)
                : null;
            return new DirectoryEvidence(plan, new DirectoryIdentity(plan.Profile.Server, plan.Profile.NamingContext, true),
                true, page, null, null, account.Refusal);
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

        internal bool SourceMatches { get; private set; }
        internal UserRecord Row { get; private set; }
        internal DateTimeOffset SettledAt { get; private set; }
        internal string Refusal { get; private set; }

        internal DirectoryReadResponse(DirectoryReadBudget budget, Plan plan, bool identity)
        {
            this.budget = budget;
            this.plan = plan;
            this.identity = identity;
        }

        public bool CanDispatch()
        {
            if (settled || Refusal != null)
                return false;
            Refusal = budget.ReadRefusal(DateTimeOffset.UtcNow);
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
            }
            settled = true;
        }
    }
}
