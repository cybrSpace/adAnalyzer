using System;
using System.Collections.ObjectModel;
using System.IO;

namespace ADAnalyzer.Assessment
{
    internal sealed class CheckpointProgressRecord
    {
        private readonly CheckpointWorkReceipt[] completed;

        internal Guid RunId { get; private set; }
        internal Guid AttemptId { get; private set; }
        internal int Revision { get; private set; }
        internal int NextSubject { get { return completed.Length; } }
        internal bool HasUnresolvedDispatch { get { return Revision == 1 || Revision == 3; } }
        internal DateTimeOffset? FinishedAt { get; private set; }
        internal ReadOnlyCollection<CheckpointWorkReceipt> Completed { get; private set; }

        internal CheckpointProgressRecord(Guid runId)
            : this(runId, 0, Guid.Empty, null, new CheckpointWorkReceipt[0])
        {
        }

        private CheckpointProgressRecord(Guid runId, int revision, Guid attemptId,
            DateTimeOffset? finishedAt, CheckpointWorkReceipt[] completed)
        {
            RunId = runId;
            Revision = revision;
            AttemptId = attemptId;
            FinishedAt = finishedAt;
            this.completed = completed;
            // The progress view crosses the worker boundary. Do not expose the journal array through SyncRoot.
            Completed = Plan.Freeze(completed);
        }

        internal CheckpointProgressRecord BeforeDispatch(Guid attemptId)
        {
            if (attemptId == Guid.Empty || (Revision != 0 && Revision != 2))
                throw new InvalidOperationException("The checkpoint cannot admit another subject dispatch.");
            return new CheckpointProgressRecord(RunId, Revision + 1, attemptId, null, completed);
        }

        internal CheckpointProgressRecord AfterDispatch(CheckpointWorkReceipt receipt)
        {
            if (receipt == null || !HasUnresolvedDispatch || receipt.AttemptId != AttemptId ||
                receipt.Index != completed.Length)
                throw new InvalidOperationException("The observed result does not settle the pending checkpoint dispatch.");
            var accepted = new CheckpointWorkReceipt[completed.Length + 1];
            Array.Copy(completed, accepted, completed.Length);
            accepted[completed.Length] = receipt;
            return new CheckpointProgressRecord(RunId, Revision + 1, AttemptId, null, accepted);
        }

        internal CheckpointProgressRecord Finish(DateTimeOffset finishedAt)
        {
            if (Revision != 4 || finishedAt <= DateTimeOffset.MinValue ||
                (Completed[1].ObservedAt.HasValue && finishedAt < Completed[1].ObservedAt.Value))
                throw new InvalidOperationException("The checkpoint does not have two settled subjects and a valid finish time.");
            return new CheckpointProgressRecord(RunId, 5, AttemptId, finishedAt, completed);
        }

        internal bool Follows(CheckpointProgressRecord previous)
        {
            if (previous.RunId != RunId || previous.Revision + 1 != Revision)
                return false;
            for (int index = 0; index < previous.completed.Length; index++)
            {
                if (!completed[index].Matches(previous.completed[index]))
                    return false;
            }
            return Revision == 1 || Revision == 3 || AttemptId == previous.AttemptId;
        }

        internal bool Matches(CheckpointProgressRecord other)
        {
            if (other.RunId != RunId || other.Revision != Revision || other.AttemptId != AttemptId ||
                other.FinishedAt != FinishedAt)
                return false;
            for (int index = 0; index < completed.Length; index++)
            {
                if (!completed[index].Matches(other.completed[index]))
                    return false;
            }
            return true;
        }

        internal void Write(BinaryWriter output)
        {
            output.Write(RunId.ToByteArray());
            output.Write(Revision);
            output.Write(AttemptId.ToByteArray());
            output.Write(FinishedAt.HasValue ? FinishedAt.Value.UtcTicks : 0);
            foreach (var receipt in completed)
                receipt.Write(output);
        }

        internal static CheckpointProgressRecord Read(BinaryReader input, CheckpointScanPlan plan,
            Guid expectedRunId, int expectedRevision)
        {
            var runId = new Guid(input.ReadBytes(16));
            int revision = input.ReadInt32();
            var attemptId = new Guid(input.ReadBytes(16));
            long finished = input.ReadInt64();
            if (runId == Guid.Empty || runId != expectedRunId || revision != expectedRevision ||
                revision < 0 || revision > 5 || (attemptId == Guid.Empty) != (revision == 0) ||
                finished < 0 || finished > DateTimeOffset.MaxValue.UtcTicks || (finished != 0) != (revision == 5))
                throw new InvalidDataException("The checkpoint progress record is inconsistent.");

            var receipts = new CheckpointWorkReceipt[revision / 2];
            for (int index = 0; index < receipts.Length; index++)
                receipts[index] = CheckpointWorkReceipt.Read(input, plan, index);
            if (plan.IsExpiry && revision >= 3 && (receipts[0].AttemptId == attemptId ||
                (revision >= 4 && (receipts[0].CollectionId == receipts[1].CollectionId ||
                    receipts[0].EvaluationId == receipts[1].EvaluationId ||
                    (receipts[0].CaptureId != Guid.Empty && receipts[0].CaptureId == receipts[1].CaptureId)))))
                throw new InvalidDataException("The second work item reuses a checkpoint identity.");
            if ((revision == 2 || revision >= 4) && receipts[receipts.Length - 1].AttemptId != attemptId)
                throw new InvalidDataException("The checkpoint progress does not match its settled receipt.");
            return new CheckpointProgressRecord(runId, revision, attemptId,
                finished == 0 ? (DateTimeOffset?)null : new DateTimeOffset(finished, TimeSpan.Zero), receipts);
        }
    }
}
