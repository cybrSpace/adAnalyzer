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
        private const string ActiveFile = "active.scan";
        private static readonly Encoding Bytes = new UTF8Encoding(false, true);
        private readonly CheckpointDirectory directory;
        private readonly SafeFileHandle lease;
        private readonly CheckpointProgressStore store;
        private readonly byte[] claim;
        private bool disposed;

        internal CheckpointReceipt Admission { get; private set; }
        internal CheckpointProgressRecord Progress { get; private set; }

        private CheckpointSession(CheckpointDirectory directory, SafeFileHandle lease,
            CheckpointProgressStore store, byte[] claim, CheckpointReceipt admission,
            CheckpointProgressRecord progress)
        {
            this.directory = directory;
            this.lease = lease;
            this.store = store;
            this.claim = claim;
            Admission = admission;
            Progress = progress;
        }

        internal static CheckpointSession Open(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile profile, bool resume)
        {
            var directory = profile.Open();
            SafeFileHandle lease = null;
            try
            {
                lease = directory.TryAcquireScanLease(create: !resume);
                if (lease == null)
                    throw new InvalidOperationException("The approved store is already handling an active scan.");

                byte[] intent = Fingerprint(plan);
                string file = requestId.ToString("N") + ".scan";
                var admission = CheckpointStore.Read(directory, file, requestId, intent, bindMachine: true);
                var current = CheckpointStore.ReadProtected(directory, ActiveFile, 1024);
                if (current != null)
                {
                    if (admission == null)
                    {
                        Array.Clear(current, 0, current.Length);
                        throw new InvalidOperationException("The approved store owns another unfinished scan.");
                    }
                    VerifyClaim(MakeClaim(directory, admission, intent), current);
                }
                if (admission == null)
                {
                    if (resume)
                        throw new InvalidOperationException("The exact checkpoint run could not be found.");
                    var now = DateTimeOffset.UtcNow;
                    plan.RequireCurrentApproval(0, now);
                    plan.RequireCurrentApproval(1, now);
                    admission = CheckpointStore.Admit(directory, file, requestId, intent, bindMachine: true);
                }

                var store = new CheckpointProgressStore(directory, plan, requestId, admission.RunId);
                var progress = store.ReadLatest();
                if (progress.HasUnresolvedDispatch)
                    throw new InvalidOperationException("The checkpoint owns an unresolved directory read.");
                if (progress.Revision == 4)
                    throw new InvalidOperationException("The checkpoint owns unresolved worker settlement.");
                byte[] claim = MakeClaim(directory, admission, intent);
                if (progress.FinishedAt.HasValue)
                {
                    if (current != null)
                        ReleaseClaim(directory, claim);
                    throw new InvalidOperationException("The checkpoint run is already finished. Inspect the recorded result.");
                }
                if (!resume && progress.Revision != 0)
                    throw new InvalidOperationException("The request already owns a checkpoint. Resume it explicitly.");

                plan.RequireCurrentApproval(progress.NextSubject, DateTimeOffset.UtcNow);
                if (current == null)
                {
                    CheckpointStore.PublishProtected(directory, ActiveFile, claim);
                    VerifyClaim(claim, CheckpointStore.ReadProtected(directory, ActiveFile, claim.Length));
                }
                return new CheckpointSession(directory, lease, store, claim, admission, progress);
            }
            catch
            {
                if (lease != null)
                    lease.Dispose();
                directory.Dispose();
                throw;
            }
        }

        internal static CheckpointScanProgress Read(CheckpointScanPlan plan, Guid requestId, CheckpointProfile profile)
        {
            using (var directory = profile.Open())
            {
                byte[] intent = Fingerprint(plan);
                var admission = CheckpointStore.Read(directory, requestId.ToString("N") + ".scan", requestId, intent, bindMachine: true);
                if (admission == null)
                    throw new InvalidOperationException("The checkpoint run was not found.");
                using (var lease = directory.TryAcquireScanLease(create: false))
                {
                    if (lease == null)
                        throw new InvalidOperationException("The approved store is handling an active scan.");
                    var store = new CheckpointProgressStore(directory, plan, requestId, admission.RunId);
                    return new CheckpointScanProgress(admission, store.ReadLatest());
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
            Advance(Progress.Finish(now));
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
            using (var stream = new MemoryStream())
            {
                using (var writer = new BinaryWriter(stream, Bytes, true))
                {
                    writer.Write("ADAnalyzer.ActiveScan.v1");
                    writer.Write(directory.OwnerSid);
                    writer.Write(directory.StoreId);
                    writer.Write(admission.RequestId.ToByteArray());
                    writer.Write(admission.RunId.ToByteArray());
                    writer.Write(intent);
                }
                return stream.ToArray();
            }
        }

        private static byte[] Fingerprint(CheckpointScanPlan plan)
        {
            using (var stream = new MemoryStream())
            {
                using (var writer = new BinaryWriter(stream, Bytes, true))
                {
                    writer.Write("ADAnalyzer.CheckpointedScan.v1");
                    for (int index = 0; index < 2; index++)
                    {
                        writer.Write(CheckpointStore.Fingerprint(plan.Subject(index)));
                        writer.Write(plan.Approval(index).MaximumDuration.Ticks);
                    }
                }
                using (var hash = SHA256.Create())
                    return hash.ComputeHash(stream.GetBuffer(), 0, (int)stream.Length);
            }
        }
    }
}
