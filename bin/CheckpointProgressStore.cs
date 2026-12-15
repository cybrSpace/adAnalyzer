using System;
using System.Collections;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace ADAnalyzer.Assessment
{
    // Each stage is immutable. A revision can be credited only after independent readback.
    internal sealed class CheckpointProgressStore
    {
        private const int Version = 1;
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

        private static byte[] Bind(CheckpointDirectory directory, CheckpointScanPlan plan, Guid requestId, Guid runId)
        {
            using (var bytes = new MemoryStream())
            {
                using (var writer = new BinaryWriter(bytes, StrictUtf8, true))
                {
                    writer.Write("ProtectedAssessmentProgress");
                    writer.Write(Version);
                    writer.Write(directory.OwnerSid);
                    writer.Write(directory.StoreId);
                    writer.Write(requestId.ToByteArray());
                    writer.Write(runId.ToByteArray());
                    for (int index = 0; index < 2; index++)
                    {
                        writer.Write(CheckpointStore.Fingerprint(plan.Subject(index)));
                        writer.Write(plan.Approval(index).MaximumDuration.Ticks);
                    }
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
                    writer.Write(Version);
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
                if (reader.ReadInt32() != Version ||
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
