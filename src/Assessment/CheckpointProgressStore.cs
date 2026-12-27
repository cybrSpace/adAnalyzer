using System;
using System.Collections;
using System.Collections.ObjectModel;
using System.IO;
using System.Security.Cryptography;
using System.Text;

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

    // Each stage is immutable. A revision can be credited only after independent readback.
    internal sealed class CheckpointProgressStore
    {
        // Version 1 checkpoint subjects were issued only by the disabled-state v1 rule.
        internal const string RecordedRuleVersion = "disabled-state-v1";
        private const int MaximumPayload = 4096;
        private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);
        private readonly CheckpointDirectory directory;
        private readonly CheckpointScanPlan plan;
        private readonly Guid requestId;
        private readonly Guid runId;
        private readonly byte[] binding;

        internal CheckpointProgressStore(CheckpointDirectory directory, CheckpointScanPlan plan,
            Guid requestId, Guid runId)
        {
            this.directory = directory;
            this.plan = plan;
            this.requestId = requestId;
            this.runId = runId;
            binding = Bind(directory, plan, requestId, runId);
        }

        private static int Format(CheckpointScanPlan plan)
        {
            return plan.IsExpiry ? 2 : 1;
        }

        private static byte[] Bind(CheckpointDirectory directory, CheckpointScanPlan plan, Guid requestId, Guid runId)
        {
            using (var bytes = new MemoryStream())
            {
                using (var writer = new BinaryWriter(bytes, StrictUtf8, true))
                {
                    writer.Write("ProtectedAssessmentProgress");
                    writer.Write(Format(plan));
                    writer.Write(directory.OwnerSid);
                    writer.Write(directory.StoreId);
                    writer.Write(requestId.ToByteArray());
                    writer.Write(runId.ToByteArray());
                    CheckpointSession.WriteSubjects(writer, plan);
                }
                using (var sha256 = SHA256.Create())
                    return sha256.ComputeHash(bytes.GetBuffer(), 0, (int)bytes.Length);
            }
        }

        internal CheckpointProgressRecord ReadLatest()
        {
            return ReadLatest(null);
        }

        private CheckpointProgressRecord ReadLatest(byte[][] fingerprints)
        {
            var latest = new CheckpointProgressRecord(runId);
            bool missing = false;
            for (int revision = 1; revision <= 5; revision++)
            {
                byte[] fingerprint = null;
                byte[] clear = fingerprints == null
                    ? CheckpointStore.ReadProtected(directory, Name(revision), MaximumPayload)
                    : CheckpointStore.ReadRetentionRecord(directory, Name(revision), MaximumPayload, out fingerprint);
                if (clear == null)
                {
                    missing = true;
                    continue;
                }
                try
                {
                    if (missing)
                        throw new InvalidDataException("Checkpoint history has a missing transition.");
                    var next = Decode(clear, revision);
                    if (!next.Follows(latest))
                        throw new InvalidDataException("Checkpoint history contains inconsistent progress.");
                    if (fingerprints != null)
                        fingerprints[revision] = fingerprint;
                    latest = next;
                }
                finally
                {
                    Array.Clear(clear, 0, clear.Length);
                }
            }
            return latest;
        }

        internal CheckpointRetentionTicket ConfirmRetention(CheckpointReceipt admission, byte[] intent,
            CheckpointProgressRecord finished)
        {
            var fingerprints = new byte[6][];
            var selected = CheckpointStore.ReadRetentionAdmission(directory,
                CheckpointRetentionTicket.JournalName(requestId, 0), requestId, intent, out fingerprints[0]);
            if (selected == null || selected.RunId != admission.RunId || selected.CreatedAt != admission.CreatedAt)
                throw new InvalidDataException("The checkpoint admission no longer matches the settled journal.");

            var confirmed = ReadLatest(fingerprints);
            if (!confirmed.Matches(finished) || confirmed.Revision != 5 || !confirmed.FinishedAt.HasValue ||
                confirmed.FinishedAt.Value < admission.CreatedAt)
                throw new InvalidDataException("The checkpoint does not have an authenticated terminal finish.");
            foreach (var receipt in confirmed.Completed)
            {
                if (receipt.ObservedAt.HasValue && confirmed.FinishedAt.Value < receipt.ObservedAt.Value)
                    throw new InvalidDataException("The checkpoint finish precedes its settled observation.");
            }
            return new CheckpointRetentionTicket(requestId, runId, confirmed.FinishedAt.Value, fingerprints);
        }

        internal CheckpointProgressRecord Commit(CheckpointProgressRecord expected, CheckpointProgressRecord next)
        {
            if (expected.RunId != runId || !next.Follows(expected))
                throw new InvalidOperationException("The next checkpoint transition does not match this run.");

            var current = ReadLatest();
            if (current.Matches(next))
                return current;
            if (!current.Matches(expected))
                throw new InvalidOperationException("The checkpoint has advanced since this attempt was admitted.");

            string file = Name(next.Revision);
            byte[] proposed = Encode(next);
            IOException commitError = null;
            try
            {
                try
                {
                    CheckpointStore.PublishProtected(directory, file, proposed);
                }
                catch (IOException error)
                {
                    commitError = error;
                }

                byte[] actual;
                try
                {
                    actual = CheckpointStore.ReadProtected(directory, file, MaximumPayload);
                }
                catch (Exception readError)
                {
                    if (commitError != null)
                        throw new IOException("Checkpoint commit could not be reconciled.", new AggregateException(commitError, readError));
                    throw;
                }
                if (actual == null)
                    throw new IOException("Checkpoint commit was not confirmed.", commitError);
                try
                {
                    if (!StructuralComparisons.StructuralEqualityComparer.Equals(actual, proposed))
                        throw new InvalidOperationException("The checkpoint transition is owned by a different attempt.");
                    return Decode(actual, next.Revision);
                }
                finally
                {
                    Array.Clear(actual, 0, actual.Length);
                }
            }
            finally
            {
                Array.Clear(proposed, 0, proposed.Length);
            }
        }

        private byte[] Encode(CheckpointProgressRecord record)
        {
            using (var stream = new MemoryStream())
            {
                using (var writer = new BinaryWriter(stream, StrictUtf8, true))
                {
                    writer.Write(Format(plan));
                    writer.Write(binding);
                    record.Write(writer);
                }
                if (stream.Length > MaximumPayload)
                    throw new InvalidDataException("The checkpoint transition exceeds the allowed size.");
                return stream.ToArray();
            }
        }

        private CheckpointProgressRecord Decode(byte[] bytes, int revision)
        {
            using (var stream = new MemoryStream(bytes, false))
            using (var reader = new BinaryReader(stream, StrictUtf8))
            {
                if (reader.ReadInt32() != Format(plan) ||
                    !StructuralComparisons.StructuralEqualityComparer.Equals(binding, reader.ReadBytes(binding.Length)))
                    throw new InvalidDataException("The checkpoint transition uses a different bound intent.");
                var result = CheckpointProgressRecord.Read(reader, plan, runId, revision);
                if (stream.Position != stream.Length)
                    throw new InvalidDataException("The checkpoint transition has unexpected trailing data.");
                return result;
            }
        }

        private string Name(int revision)
        {
            return CheckpointRetentionTicket.JournalName(requestId, revision);
        }
    }
}
