using System;
using System.Collections.ObjectModel;
using System.Management.Automation;
using System.Threading;

namespace ADAnalyzer.Assessment
{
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
