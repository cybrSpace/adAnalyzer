using System;
using System.Collections;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ADAnalyzer.Assessment
{
    internal sealed class CheckpointSession : IDisposable
    {
        internal const string ActiveFile = "active.scan";
        private static readonly Encoding Bytes = new UTF8Encoding(false, true);
        private readonly CheckpointDirectory directory;
        private readonly SafeFileHandle lease;
        private readonly CheckpointProgressStore store;
        private readonly byte[] claim;
        private readonly byte[] intent;
        private bool disposed;

        internal CheckpointReceipt Admission { get; private set; }
        internal CheckpointProgressRecord Progress { get; private set; }

        private CheckpointSession(CheckpointDirectory directory, SafeFileHandle lease,
            CheckpointProgressStore store, byte[] claim, byte[] intent, CheckpointReceipt admission,
            CheckpointProgressRecord progress)
        {
            this.directory = directory;
            this.lease = lease;
            this.store = store;
            this.claim = claim;
            this.intent = intent;
            Admission = admission;
            Progress = progress;
        }

        internal static CheckpointSession Open(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile profile, bool resume, Func<bool> cancelled)
        {
            var directory = profile.Open();
            SafeFileHandle lease = null;
            try
            {
                lease = directory.TryAcquireScanLease(create: !resume);
                if (lease == null)
                    throw new InvalidOperationException("The approved store is already handling an active scan.");

                byte[] intent = Fingerprint(plan);
                string file = CheckpointRetentionTicket.JournalName(requestId, 0);
                var admission = CheckpointStore.Read(directory, file, requestId, intent, bindMachine: true);
                var current = CheckpointStore.ReadProtected(directory, ActiveFile, 1024);
                if (current != null)
                {
                    if (admission == null)
                    {
                        Array.Clear(current, 0, current.Length);
                        var now = DateTimeOffset.UtcNow;
                        if (!resume && plan.Approval(0).Window.Contains(now) && plan.Approval(1).Window.Contains(now))
                            CheckpointRetention.Sweep(directory, requestId, () => DateTimeOffset.UtcNow, cancelled);
                        throw new InvalidOperationException("The approved store owns another unfinished scan.");
                    }
                    VerifyClaim(MakeClaim(directory, admission, intent), current);
                }
                if (admission == null)
                {
                    if (CheckpointRetention.HasResidualJournal(directory, requestId))
                        throw new InvalidOperationException("The request has retained or incomplete checkpoint journal records.");
                    if (resume)
                        throw new InvalidOperationException("The exact checkpoint run could not be found.");
                    var now = DateTimeOffset.UtcNow;
                    plan.RequireCurrentApproval(0, now);
                    plan.RequireCurrentApproval(1, now);
                    admission = CheckpointStore.Admit(directory, file, requestId, intent, bindMachine: true);
                }

                var store = new CheckpointProgressStore(directory, plan, requestId, admission.RunId);
                var progress = store.ReadLatest();
                CheckpointRetention.RequireCompleteOrUnretired(directory, requestId, progress);
                if (progress.HasUnresolvedDispatch)
                    throw new InvalidOperationException("The checkpoint owns an unresolved directory read.");
                if (progress.Revision == 4)
                    throw new InvalidOperationException("The checkpoint owns unresolved worker settlement.");
                byte[] claim = MakeClaim(directory, admission, intent);
                if (progress.FinishedAt.HasValue)
                {
                    if (current != null)
                    {
                        CheckpointRetention.EnsureTicket(directory, store.ConfirmRetention(admission, intent, progress));
                        ReleaseClaim(directory, claim);
                    }
                    throw new InvalidOperationException("The checkpoint run is already finished. Inspect the recorded result.");
                }
                if (!resume && progress.Revision != 0)
                    throw new InvalidOperationException("The request already owns a checkpoint. Resume it explicitly.");

                plan.RequireCurrentApproval(progress.NextSubject, DateTimeOffset.UtcNow);
                CheckpointRetention.Sweep(directory, requestId, () => DateTimeOffset.UtcNow, cancelled);
                plan.RequireCurrentApproval(progress.NextSubject, DateTimeOffset.UtcNow);
                if (current == null)
                    CheckpointStore.PublishProtected(directory, ActiveFile, claim);
                VerifyClaim(claim, CheckpointStore.ReadProtected(directory, ActiveFile, claim.Length));
                return new CheckpointSession(directory, lease, store, claim, intent, admission, progress);
            }
            catch
            {
                if (lease != null)
                    lease.Dispose();
                directory.Dispose();
                throw;
            }
        }

        internal static CheckpointScanProgress Read(CheckpointScanPlan plan, Guid requestId, CheckpointProfile profile,
            Func<DateTimeOffset> readClock = null)
        {
            return Read(plan, requestId, profile, null, (directory, admission, store, progress, intent) =>
            {
                if (progress.FinishedAt.HasValue)
                {
                    var observed = readClock == null ? DateTimeOffset.UtcNow : readClock();
                    CheckpointRetention.RequireReadable(directory, admission, store, progress, intent, observed);
                }
                return new CheckpointScanProgress(admission, progress);
            });
        }

        internal static PreparedAccountEvidence PrepareEvidence(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile profile, Guid runId, Guid subject, Guid evaluationId,
            string artifactId, string artifactVersion, Func<DateTimeOffset> readClock = null)
        {
            return Read(plan, requestId, profile, runId, (directory, admission, store, progress, intent) =>
            {
                if (progress.Revision != 5 || !progress.FinishedAt.HasValue)
                    throw new InvalidOperationException("The selected checkpoint run has not confirmed settlement.");

                var selected = progress.Completed[0].SubjectGuid == subject
                    ? progress.Completed[0] : progress.Completed[1];
                if (selected.SubjectGuid != subject || selected.EvaluationId != evaluationId)
                    throw new ArgumentException("The checkpoint evaluation does not match the approved subject and evaluation.");

                using (var active = CheckpointStore.OpenExisting(directory, ActiveFile))
                {
                    if (active != null)
                        throw new InvalidOperationException("The approved checkpoint store retains an active claim.");
                }
                var ticket = store.ConfirmRetention(admission, intent, progress);
                CheckpointRetention.RequireTicket(directory, ticket);
                ticket.RequireUnexpired(readClock == null ? DateTimeOffset.UtcNow : readClock());
                return Documents.PrepareCheckpointReceipt(plan.Subject(selected.Index).Profile, selected,
                    artifactId, artifactVersion);
            });
        }

        private static T Read<T>(CheckpointScanPlan plan, Guid requestId, CheckpointProfile profile,
            Guid? expectedRunId,
            Func<CheckpointDirectory, CheckpointReceipt, CheckpointProgressStore, CheckpointProgressRecord, byte[], T> project)
        {
            using (var directory = profile.Open())
            {
                SafeFileHandle readLease;
                try
                {
                    readLease = directory.TryAcquireScanLease(create: false);
                }
                catch (FileNotFoundException)
                {
                    throw new InvalidOperationException("The checkpoint run was not found.");
                }
                using (var lease = readLease)
                {
                    if (lease == null)
                        throw new InvalidOperationException("The approved store is handling an active scan.");
                    byte[] intent = Fingerprint(plan);
                    try
                    {
                        var admission = CheckpointStore.Read(directory, CheckpointRetentionTicket.JournalName(requestId, 0),
                            requestId, intent, bindMachine: true);
                        if (admission == null)
                            throw new InvalidOperationException("The checkpoint run was not found.");
                        if (expectedRunId.HasValue && admission.RunId != expectedRunId.Value)
                            throw new ArgumentException("The checkpoint admission does not match the approved run.", "runId");
                        var store = new CheckpointProgressStore(directory, plan, requestId, admission.RunId);
                        var progress = store.ReadLatest();
                        CheckpointRetention.RequireCompleteOrUnretired(directory, requestId, progress);
                        return project(directory, admission, store, progress, intent);
                    }
                    finally
                    {
                        Array.Clear(intent, 0, intent.Length);
                    }
                }
            }
        }

        internal void Advance(CheckpointProgressRecord next)
        {
            if (disposed || lease.IsClosed)
                throw new InvalidOperationException("The checkpoint attempt no longer owns its approved store.");
            directory.RequireOwner();
            Progress = store.Commit(Progress, next);
        }

        internal void Finish(DateTimeOffset now)
        {
            var terminal = Progress.Finish(now);
            var firstObservedAt = terminal.Completed[0].ObservedAt;
            if (now < Admission.CreatedAt || (firstObservedAt.HasValue && now < firstObservedAt.Value))
                throw new InvalidOperationException("The checkpoint finish precedes its admission or a settled observation.");

            Advance(terminal);
            CheckpointRetention.EnsureTicket(directory, store.ConfirmRetention(Admission, intent, Progress));
            ReleaseClaim(directory, claim);
        }

        private static void ReleaseClaim(CheckpointDirectory directory, byte[] claim)
        {
            if (!directory.DiscardAuthenticatedChild(ActiveFile, input =>
                VerifyClaim(claim, CheckpointStore.ReadProtected(input, claim.Length))))
                throw new IOException("The confirmed checkpoint lost its active claim.");
        }

        public void Dispose()
        {
            if (disposed)
                return;

            directory.Dispose();
            lease.Dispose();
            Array.Clear(claim, 0, claim.Length);
            Array.Clear(intent, 0, intent.Length);
            disposed = true;
        }

        private static void VerifyClaim(byte[] expected, byte[] actual)
        {
            if (actual == null)
                throw new IOException("The active checkpoint claim could not be confirmed.");
            try
            {
                if (!StructuralComparisons.StructuralEqualityComparer.Equals(expected, actual))
                    throw new InvalidOperationException("The approved store owns a different unfinished scan.");
            }
            finally
            {
                Array.Clear(actual, 0, actual.Length);
            }
        }

        private static byte[] MakeClaim(CheckpointDirectory directory, CheckpointReceipt admission, byte[] intent)
        {
            return CheckpointActiveClaim.Encode(directory.OwnerSid, directory.StoreId,
                admission.RequestId, admission.RunId, intent);
        }

        internal static void WriteSubjects(BinaryWriter writer, CheckpointScanPlan plan)
        {
            // Reauthorization can renew the approval window, never the frozen requests or acquisition generation.
            if (plan.IsExpiry)
                plan.WriteEvidenceBinding(writer);
            for (int index = 0; index < 2; index++)
            {
                writer.Write(CheckpointStore.Fingerprint(plan.Subject(index)));
                writer.Write(plan.Approval(index).MaximumDuration.Ticks);
            }
        }

        internal static byte[] Fingerprint(CheckpointScanPlan plan)
        {
            using (var stream = new MemoryStream())
            {
                using (var writer = new BinaryWriter(stream, Bytes, true))
                {
                    writer.Write(plan.IsExpiry ? "ADAnalyzer.CheckpointedScan.v2" : "ADAnalyzer.CheckpointedScan.v1");
                    WriteSubjects(writer, plan);
                }
                using (var hash = SHA256.Create())
                    return hash.ComputeHash(stream.GetBuffer(), 0, (int)stream.Length);
            }
        }
    }

    internal static class CheckpointActiveClaim
    {
        private const int GuidSize = 16;
        private const int IntentSize = 32;
        private const int TailSize = GuidSize * 2 + IntentSize;
        private static readonly Encoding Bytes = new UTF8Encoding(false, true);

        internal static byte[] Encode(string ownerSid, string storeId, Guid requestId, Guid runId, byte[] intent)
        {
            using (var stream = new MemoryStream())
            {
                using (var writer = new BinaryWriter(stream, Bytes, true))
                {
                    writer.Write("ADAnalyzer.ActiveScan.v1");
                    writer.Write(ownerSid);
                    writer.Write(storeId);
                    writer.Write(requestId.ToByteArray());
                    writer.Write(runId.ToByteArray());
                    writer.Write(intent);
                }
                return stream.ToArray();
            }
        }

        internal static bool TryDecode(byte[] payload, string ownerSid, string storeId,
            out Guid requestId, out Guid runId, out byte[] intent)
        {
            requestId = Guid.Empty;
            runId = Guid.Empty;
            intent = null;
            if (payload == null || payload.Length <= TailSize || payload.Length > 1024)
                return false;

            using (var stream = new MemoryStream(payload, payload.Length - TailSize, TailSize, false))
            using (var reader = new BinaryReader(stream, Bytes))
            {
                var request = new Guid(reader.ReadBytes(GuidSize));
                var run = new Guid(reader.ReadBytes(GuidSize));
                if (request == Guid.Empty || run == Guid.Empty)
                    return false;
                var fingerprint = reader.ReadBytes(IntentSize);
                // The canonical write format also binds the trusted SID and store, without using any caller path.
                byte[] expected = Encode(ownerSid, storeId, request, run, fingerprint);
                bool matches = StructuralComparisons.StructuralEqualityComparer.Equals(expected, payload);
                Array.Clear(expected, 0, expected.Length);
                if (!matches)
                {
                    Array.Clear(fingerprint, 0, fingerprint.Length);
                    return false;
                }
                requestId = request;
                runId = run;
                intent = fingerprint;
                return true;
            }
        }
    }
}
