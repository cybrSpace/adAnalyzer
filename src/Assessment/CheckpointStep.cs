using System;
using System.Collections.ObjectModel;
using System.Management.Automation;
using System.Threading;
using System.IO;

namespace ADAnalyzer.Assessment
{
    public sealed class CheckpointScanPlan
    {
        private readonly Plan[] subjects;
        private readonly DirectoryReadApproval[] approvals;

        public ReadOnlyCollection<DirectoryRequest> Requests { get; private set; }
        internal object Owner { get; private set; }
        internal Guid Cohort { get; private set; }
        internal bool IsExpiry { get { return Cohort != Guid.Empty; } }

        // The existing ordered subject fingerprints bind both exact selectors and their settings.
        internal void WriteEvidenceBinding(BinaryWriter output)
        {
            if (IsExpiry)
            {
                output.Write(SavedAccountEvidence.PasswordExpiryRuleVersion);
                output.Write(Cohort.ToByteArray());
            }
        }

        internal CheckpointScanPlan(object owner, Profile first, Profile second,
            DirectoryReadApproval firstApproval, DirectoryReadApproval secondApproval)
        {
            if (firstApproval != null)
                Cohort = firstApproval.Cohort;
            if (IsExpiry)
            {
                if (first == null || second == null || secondApproval == null ||
                    secondApproval.Cohort != Cohort || firstApproval.CheckpointSubject == secondApproval.CheckpointSubject ||
                    !first.Matches(second))
                    throw new ArgumentException("Select two distinct expiry subjects under one approved profile and cohort.");
            }
            else if (first == null || second == null ||
                !first.AccountRule.IsDisabledState || !second.AccountRule.IsDisabledState ||
                !first.SubjectGuid.HasValue || !second.SubjectGuid.HasValue ||
                first.SubjectGuid == second.SubjectGuid)
                throw new ArgumentException("Select two distinct named account subjects for the disabled-state checkpoint.");
            if (first.DirectoryAuthority != second.DirectoryAuthority || first.SourceId != second.SourceId ||
                first.Server != second.Server || first.NamingContext != second.NamingContext ||
                first.ScopeId != second.ScopeId || first.SearchBase != second.SearchBase ||
                first.ReaderViewId != second.ReaderViewId || first.ReaderIdentity != second.ReaderIdentity)
                throw new ArgumentException("Checkpoint subjects must use one exact source, scope and reader view.");
            if (firstApproval == null)
                throw new ArgumentNullException("firstApproval");
            if (secondApproval == null)
                throw new ArgumentNullException("secondApproval");

            Owner = owner;
            approvals = new[] { firstApproval, secondApproval };
            subjects = new[] { Select(first, firstApproval), Select(second, secondApproval) };
            Requests = Plan.Freeze(new[] { subjects[0].UserRequest, subjects[1].UserRequest });
        }

        private Plan Select(Profile profile, DirectoryReadApproval approval)
        {
            if (!IsExpiry)
            {
                approval.Validate(profile);
                return new Plan(profile, Owner, authorizedRead: true);
            }

            var plan = new Plan(profile, Owner, approval.CheckpointSubject, authorizedRead: true);
            if (!approval.MatchesCheckpoint(plan))
                throw new ArgumentException("The checkpoint approval does not match this expiry profile.", "approval");
            return plan;
        }

        internal Plan Subject(int index)
        {
            return subjects[index];
        }

        internal DirectoryReadApproval Approval(int index)
        {
            return approvals[index];
        }

        internal void RequireCurrentApproval(int index, DateTimeOffset now)
        {
            if (!approvals[index].Window.Contains(now))
                throw new InvalidOperationException("The checkpoint subject does not have a current read approval.");
        }
    }

    // Retains a normalized result and its evidence identity across restart.
    public sealed class CheckpointWorkReceipt
    {
        public int Index { get; private set; }
        public Guid AttemptId { get; private set; }
        public Guid SubjectGuid { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }
        public string Coverage { get; private set; }
        public bool ReaderViewVerified { get; private set; }
        public bool TerminalPage { get; private set; }
        public Guid CaptureId { get; private set; }
        public Guid EvaluationId { get; private set; }
        public AccountResult Result { get; private set; }

        public string CheckId { get; private set; }
        public string RuleId { get; private set; }
        public string RuleVersion { get; private set; }
        public Guid Cohort { get; private set; }
        public Guid CollectionId { get; private set; }
        public DateTimeOffset? UserReadStartedAt { get; private set; }
        public DateTimeOffset? UserReadCompletedAt { get; private set; }
        private const string InvalidExpiry = "The checkpoint has invalid password expiry evidence.";
        private bool allowPasswordNeverExpires;

        private CheckpointWorkReceipt(int index, Guid attemptId, Guid subjectGuid,
            DateTimeOffset? observedAt, string coverage, bool readerViewVerified, bool terminalPage,
            Guid captureId, Guid evaluationId, AccountResult result)
        {
            Index = index;
            AttemptId = attemptId;
            SubjectGuid = subjectGuid;
            ObservedAt = observedAt;
            Coverage = coverage;
            ReaderViewVerified = readerViewVerified;
            TerminalPage = terminalPage;
            CaptureId = captureId;
            EvaluationId = evaluationId;
            Result = result;
        }

        internal static CheckpointWorkReceipt Capture(CheckpointScanPlan plan, int index,
            Guid attemptId, ScanResult scan)
        {
            var expected = plan.Subject(index);
            if (scan == null || !scan.Plan.AuthorizedRead || scan.Plan.SubjectGuid != expected.SubjectGuid ||
                !expected.Profile.Matches(scan.Plan.Profile) || scan.Results.Count != 1)
                throw new InvalidOperationException("The returned result does not match the pending checkpoint subject.");

            var receipt = new CheckpointWorkReceipt(index, attemptId, expected.SubjectGuid.Value, scan.ObservedAt,
                scan.Status, scan.ReaderViewVerified, scan.TerminalPage, scan.CaptureId, scan.EvaluationId,
                scan.Results[0]);
            if (plan.IsExpiry)
            {
                var dispatch = scan.Collection;
                if (dispatch == null || dispatch.RunId != attemptId || attemptId == Guid.Empty ||
                    !ReferenceEquals(expected, scan.Plan) || !plan.Approval(index).MatchesCheckpoint(expected))
                    throw new InvalidOperationException("The observation does not match the authorized checkpoint dispatch.");
                receipt.BindDispatch(plan, dispatch.Id, dispatch.UserReadStartedAt, dispatch.UserReadCompletedAt);
                if (receipt.ReaderViewVerified && (!plan.Approval(index).Window.Contains(receipt.UserReadStartedAt.Value) ||
                    !plan.Approval(index).Window.Contains(receipt.UserReadCompletedAt.Value)))
                    throw new InvalidOperationException("The observed interval is outside its approved read window.");
            }
            return receipt.BindRule(plan);
        }

        private CheckpointWorkReceipt BindRule(CheckpointScanPlan plan)
        {
            // The protected manifest binds the exact profile, subject, source, reader, scope and ordered requests.
            var profile = plan.Subject(Index).Profile;
            RuleId = profile.RuleId;
            CheckId = profile.CheckId;
            RuleVersion = plan.IsExpiry ? SavedAccountEvidence.PasswordExpiryRuleVersion : CheckpointProgressStore.RecordedRuleVersion;
            allowPasswordNeverExpires = profile.AllowPasswordNeverExpires;
            return this;
        }

        private void BindDispatch(CheckpointScanPlan plan, Guid collection, DateTimeOffset? started, DateTimeOffset? completed)
        {
            // A refused source can settle without an account read. Never invent an interval or observation.
            if (!plan.Subject(Index).Profile.AccountRule.IsPasswordNeverExpires || plan.Cohort == Guid.Empty ||
                collection == Guid.Empty || EvaluationId == Guid.Empty || started.HasValue != completed.HasValue ||
                started == DateTimeOffset.MinValue || started > completed || (ObservedAt.HasValue && ObservedAt != completed) ||
                ((ReaderViewVerified || TerminalPage || Result.ObjectGuid.HasValue) &&
                    (!ObservedAt.HasValue || CaptureId == Guid.Empty)) ||
                (Result.ObjectGuid.HasValue && Result.ObjectGuid != SubjectGuid) ||
                Result.Enabled.HasValue != Result.PasswordNeverExpires.HasValue ||
                (Result.Enabled.HasValue && (Result.Eligible != true || Result.ObjectGuid != SubjectGuid)) ||
                (Result.Outcome != "Unknown" && !ReaderViewVerified) ||
                (Result.Outcome == "ScopedNonfinding" && !TerminalPage) ||
                (!Result.Enabled.HasValue && Result.Outcome != "Unknown" &&
                    !(Result.Outcome == "NotApplicable" && Result.Reason == "SubjectIsNotUser" &&
                        Result.Eligible == false && Result.ObjectGuid == SubjectGuid && TerminalPage)))
                throw new InvalidDataException(InvalidExpiry);
            Cohort = plan.Cohort;
            CollectionId = collection;
            UserReadStartedAt = started;
            UserReadCompletedAt = completed;
        }

        // This is a new decision from retained facts, independent of the recorded outcome and provider.
        public AccountResult Evaluate()
        {
            if (Cohort == Guid.Empty || RuleVersion != SavedAccountEvidence.PasswordExpiryRuleVersion ||
                Result.Eligible != true || Result.ObjectGuid != SubjectGuid ||
                !Result.Enabled.HasValue || !Result.PasswordNeverExpires.HasValue)
                throw new InvalidOperationException("Evaluation requires committed password expiry facts.");
            return new AccountSettingEvaluator().EvaluateSetting(AccountRule.PasswordNeverExpires,
                allowPasswordNeverExpires, SubjectGuid, Result.Enabled.Value, Result.PasswordNeverExpires.Value,
                ReaderViewVerified, TerminalPage);
        }

        internal bool Matches(CheckpointWorkReceipt other)
        {
            return other != null && Index == other.Index && AttemptId == other.AttemptId &&
                SubjectGuid == other.SubjectGuid && ObservedAt == other.ObservedAt &&
                Coverage == other.Coverage && ReaderViewVerified == other.ReaderViewVerified &&
                TerminalPage == other.TerminalPage && CaptureId == other.CaptureId &&
                EvaluationId == other.EvaluationId && Result.Outcome == other.Result.Outcome &&
                Result.Reason == other.Result.Reason && Result.ObjectGuid == other.Result.ObjectGuid &&
                Result.Enabled == other.Result.Enabled && Result.Eligible == other.Result.Eligible &&
                Result.PasswordNeverExpires == other.Result.PasswordNeverExpires &&
                CheckId == other.CheckId && RuleId == other.RuleId && RuleVersion == other.RuleVersion &&
                Cohort == other.Cohort && CollectionId == other.CollectionId &&
                UserReadStartedAt == other.UserReadStartedAt && UserReadCompletedAt == other.UserReadCompletedAt &&
                allowPasswordNeverExpires == other.allowPasswordNeverExpires;
        }

        internal void Write(BinaryWriter output)
        {
            output.Write(Index);
            output.Write(AttemptId.ToByteArray());
            output.Write(SubjectGuid.ToByteArray());
            output.Write(ObservedAt.HasValue ? ObservedAt.Value.UtcTicks : 0);
            output.Write(Coverage);
            output.Write(ReaderViewVerified);
            output.Write(TerminalPage);
            output.Write(CaptureId.ToByteArray());
            output.Write(EvaluationId.ToByteArray());
            output.Write(Result.Outcome);
            output.Write(Result.Reason);
            output.Write((Result.ObjectGuid ?? Guid.Empty).ToByteArray());
            output.Write(Result.Enabled.HasValue ? Result.Enabled.Value ? (byte)2 : (byte)1 : (byte)0);
            output.Write(Result.Eligible.HasValue ? Result.Eligible.Value ? (byte)2 : (byte)1 : (byte)0);
            if (Cohort == Guid.Empty)
                return;
            output.Write(Result.PasswordNeverExpires.HasValue ? Result.PasswordNeverExpires.Value ? (byte)2 : (byte)1 : (byte)0);
            output.Write(RuleVersion);
            output.Write(Cohort.ToByteArray());
            output.Write(CollectionId.ToByteArray());
            output.Write(UserReadStartedAt.HasValue ? UserReadStartedAt.Value.UtcTicks : 0);
            output.Write(UserReadCompletedAt.HasValue ? UserReadCompletedAt.Value.UtcTicks : 0);
        }

        private static DateTimeOffset? ReadTime(BinaryReader input)
        {
            var ticks = input.ReadInt64();
            if (ticks < 0 || ticks > DateTimeOffset.MaxValue.UtcTicks)
                throw new InvalidDataException("The checkpoint contains an invalid read interval.");
            return ticks == 0 ? (DateTimeOffset?)null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }

        internal static CheckpointWorkReceipt Read(BinaryReader input, CheckpointScanPlan plan, int index)
        {
            if (input.ReadInt32() != index)
                throw new InvalidDataException("The checkpoint work receipt has an unexpected position.");
            var attemptId = new Guid(input.ReadBytes(16));
            var subjectGuid = new Guid(input.ReadBytes(16));
            long ticks = input.ReadInt64();
            string coverage = input.ReadString();
            byte view = input.ReadByte();
            byte page = input.ReadByte();
            if (plan.IsExpiry && (view > 1 || page > 1))
                throw new InvalidDataException(InvalidExpiry);
            bool verified = view != 0;
            bool terminal = page != 0;
            var captureId = new Guid(input.ReadBytes(16));
            var evaluationId = new Guid(input.ReadBytes(16));
            string outcome = input.ReadString();
            string reason = input.ReadString();
            var observedGuid = new Guid(input.ReadBytes(16));
            byte enabled = input.ReadByte();
            byte eligible = input.ReadByte();
            if (attemptId == Guid.Empty || subjectGuid != plan.Subject(index).SubjectGuid ||
                (observedGuid != Guid.Empty && observedGuid != subjectGuid) ||
                ticks < 0 || ticks > DateTimeOffset.MaxValue.UtcTicks || enabled > 2 || eligible > 2 ||
                (coverage != "Limited" && coverage != "Complete") ||
                (outcome != "Unknown" && outcome != "Finding" && outcome != "ScopedNonfinding" && outcome != "NotApplicable") ||
                (coverage == "Complete" && (!verified || !terminal || outcome == "Unknown")) ||
                ((outcome == "Finding" || outcome == "ScopedNonfinding") &&
                    (!verified || ticks == 0 || observedGuid == Guid.Empty || enabled == 0 ||
                        captureId == Guid.Empty || evaluationId == Guid.Empty)) ||
                string.IsNullOrEmpty(reason) || reason.Length > 128)
                throw new InvalidDataException("The checkpoint work receipt could not be qualified.");
            bool? expiry = null;
            if (plan.IsExpiry)
            {
                byte flag = input.ReadByte();
                if (flag > 2 || input.ReadString() != SavedAccountEvidence.PasswordExpiryRuleVersion ||
                    new Guid(input.ReadBytes(16)) != plan.Cohort)
                    throw new InvalidDataException(InvalidExpiry);
                if (flag != 0)
                    expiry = flag == 2;
            }
            var result = new AccountResult(outcome, reason,
                observedGuid == Guid.Empty ? (Guid?)null : observedGuid, enabled == 0 ? (bool?)null : enabled == 2,
                neverExpires: expiry, eligible: eligible == 0 ? (bool?)null : eligible == 2);
            var receipt = new CheckpointWorkReceipt(index, attemptId, subjectGuid,
                ticks == 0 ? (DateTimeOffset?)null : new DateTimeOffset(ticks, TimeSpan.Zero),
                coverage, verified, terminal, captureId, evaluationId, result);
            receipt.BindRule(plan);
            if (plan.IsExpiry)
            {
                receipt.BindDispatch(plan, new Guid(input.ReadBytes(16)), ReadTime(input), ReadTime(input));
                // An individually valid scalar can still contradict the stored decision.
                if (expiry.HasValue)
                {
                    var answer = receipt.Evaluate();
                    if (answer.Outcome != outcome || answer.Reason != reason)
                        throw new InvalidDataException(InvalidExpiry);
                }
            }
            return receipt;
        }
    }

    public sealed class CheckpointScanProgress
    {
        internal CheckpointScanProgress(CheckpointReceipt admission, CheckpointProgressRecord progress)
        {
            RequestId = admission.RequestId;
            RunId = admission.RunId;
            CreatedAt = admission.CreatedAt;
            Completed = progress.Completed;
            FinishedAt = progress.FinishedAt;
            UnresolvedDispatch = progress.HasUnresolvedDispatch;
            SettlementUnconfirmed = progress.Revision == 4;
        }

        public Guid RequestId { get; private set; }
        public Guid RunId { get; private set; }
        public DateTimeOffset CreatedAt { get; private set; }
        public DateTimeOffset? FinishedAt { get; private set; }
        public bool UnresolvedDispatch { get; private set; }
        public bool SettlementUnconfirmed { get; private set; }
        public ReadOnlyCollection<CheckpointWorkReceipt> Completed { get; private set; }
    }

    public sealed class CheckpointScanOperation : IDisposable
    {
        internal ScanOperation Operation { get; private set; }
        private readonly CheckpointStep step;

        internal CheckpointScanOperation(ScanOperation operation, CheckpointStep step)
        {
            Operation = operation;
            this.step = step;
        }

        public Guid AttemptId { get { return Operation.Id; } }
        public CheckpointScanProgress LastCommittedProgress { get { return step.ReadProgress(); } }

        public void Dispose()
        {
            Operation.Dispose();
        }
    }

    // The worker owns the protected session from acquisition through actual cleanup.
    internal sealed class CheckpointStep : IDisposable
    {
        private readonly CheckpointScanPlan plan;
        private readonly Guid requestId;
        private readonly CheckpointProfile profile;
        private readonly bool resume;
        private CheckpointSession session;
        private CheckpointScanProgress progress;

        internal CheckpointStep(CheckpointScanPlan plan, Guid requestId, CheckpointProfile profile, bool resume)
        {
            this.plan = plan;
            this.requestId = requestId;
            this.profile = profile;
            this.resume = resume;
        }

        internal CheckpointScanProgress ReadProgress()
        {
            return Volatile.Read(ref progress);
        }

        internal ScanResult Execute(ScanOperation operation, PSCredential credential,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            operation.RequireActive();
            session = CheckpointSession.Open(plan, requestId, profile, resume, () => operation.CancellationRequested);
            PublishProgress();
            int index = session.Progress.NextSubject;
            plan.RequireCurrentApproval(index, DateTimeOffset.UtcNow);
            operation.RequireActive();
            session.Advance(session.Progress.BeforeDispatch(operation.Id));
            PublishProgress();

            // Start commits the first work item. A separate explicit Resume admits the second.
            var result = Operations.ScanCheckpointSubject(plan.Subject(index), plan.Approval(index),
                credential, dispatch, operation);
            var receipt = CheckpointWorkReceipt.Capture(plan, index, operation.Id, result);
            session.Advance(session.Progress.AfterDispatch(receipt));
            PublishProgress();
            return result;
        }

        internal void Complete()
        {
            if (session == null)
                return;
            if (session.Progress.Revision == 4)
            {
                session.Finish(DateTimeOffset.UtcNow);
                PublishProgress();
            }
            Dispose();
        }

        private void PublishProgress()
        {
            var observed = new CheckpointScanProgress(session.Admission, session.Progress);
            Volatile.Write(ref progress, observed);
        }

        public void Dispose()
        {
            if (session == null)
                return;
            session.Dispose();
            session = null;
        }
    }
}
