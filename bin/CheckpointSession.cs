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

        internal static void ReleaseClaim(CheckpointDirectory directory, byte[] claim)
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

        internal static void VerifyClaim(byte[] expected, byte[] actual)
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

        internal static byte[] MakeClaim(CheckpointDirectory directory, CheckpointReceipt admission, byte[] intent)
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

    // A deliberate pause is only available between confirmed page reads.
    public enum DomainCheckpointRead
    {
        FirstComputerPage = 1,
        RestartComputers = 2
    }

    internal sealed class DomainCheckpointStep
    {
        internal readonly DomainCheckpointRead? Next;
        private readonly CheckpointProfile storage;
        private readonly Guid request;
        internal readonly bool Resume;
        internal DomainCheckpointSession Session { get; private set; }

        internal DomainCheckpointStep(CheckpointProfile storage, Guid request, bool resume, DomainCheckpointRead? next)
        {
            Next = next;
            this.storage = storage;
            this.request = request;
            Resume = resume;
        }

        // Only the engine-owned worker opens the store, after it rebinds the approved Plan.
        internal void Open(Plan plan, ScanOperation execution)
        {
            Session = DomainCheckpointSession.Open(storage, plan, request, Resume, execution);
        }

        internal void Close(bool readOutstanding)
        {
            if (Session == null)
                return;
            if (readOutstanding)
                throw new InvalidOperationException("A checkpoint read has not settled.");
            Session.Settle();
            Session.Dispose();
        }
    }

    internal sealed class DomainCheckpointSession : IDisposable
    {
        private const int Format = 0x31435044; // DPC1
        private const int HeaderBytes = 80;
        private const int MaximumRecord = 4096;
        internal const int MaximumPayload = MaximumRecord - HeaderBytes;
        private readonly object gate = new object();
        private readonly CheckpointDirectory directory;
        private readonly SafeFileHandle lease;
        private readonly Guid requestId;
        private readonly bool resume;
        private readonly byte[][] digests = new byte[6][];
        private readonly FileStream[] pins = new FileStream[6];
        private FileStream active;
        private byte[] claim;
        private byte[] users;
        internal PausedComputers Paused { get; private set; }
        private DateTimeOffset committed;
        private int position;
        private bool read;
        private bool stopped;

        internal Guid RunId { get; private set; }
        internal Guid CollectionId { get; private set; }

        private DomainCheckpointSession(CheckpointDirectory directory, SafeFileHandle lease, Guid requestId, bool resume)
        {
            this.directory = directory;
            this.lease = lease;
            this.requestId = requestId;
            this.resume = resume;
        }

        internal static DomainCheckpointSession Open(CheckpointProfile store, Plan plan, Guid requestId, bool resume, ScanOperation execution)
        {
            var settings = plan == null ? null : plan.Domain;
            if (store == null || requestId == Guid.Empty || settings == null || settings.Population == null ||
                settings.OneLevel || settings.ReadsMembership || settings.ExplicitFamilies == null ||
                settings.ExplicitFamilies.Count != 2 || settings.ExplicitFamilies[0] != "Users" ||
                settings.ExplicitFamilies[1] != "Computers" ||
                !plan.MatchesDomainIntent(new Plan(plan.Profile, plan.Owner)))
                throw new ArgumentException("Select an exact approved User and Computer checkpoint.");
            byte[] intent = ScanCoordinator.FingerprintDomainPlan(plan);
            CheckpointDirectory directory = null;
            SafeFileHandle lease = null;
            DomainCheckpointSession session = null;
            try
            {
                directory = store.Open();
                lease = directory.TryAcquireScanLease(create: !resume);
                if (lease == null)
                    throw new InvalidOperationException("The approved store is already handling an active scan.");
                session = new DomainCheckpointSession(directory, lease, requestId, resume);
                session.Admit(intent, execution);
                return session;
            }
            catch
            {
                if (session != null)
                    session.Dispose();
                else
                {
                    if (lease != null)
                        lease.Dispose();
                    if (directory != null)
                        directory.Dispose();
                }
                throw;
            }
            finally
            {
                Array.Clear(intent, 0, intent.Length);
            }
        }

        private string Name(int revision)
        {
            return CheckpointRetentionTicket.JournalName(requestId, revision);
        }

        private void Sweep(ScanOperation execution)
        {
            CheckpointRetention.Sweep(directory, requestId, () => DateTimeOffset.UtcNow, () => execution.CancellationRequested);
            execution.RequireActive();
        }

        private void Admit(byte[] intent, ScanOperation execution)
        {
            active = CheckpointStore.OpenExisting(directory, CheckpointSession.ActiveFile);
            pins[0] = CheckpointStore.OpenExisting(directory, Name(0));
            if (!resume)
            {
                if (pins[0] != null || CheckpointRetention.HasResidualJournal(directory, requestId))
                    throw new InvalidOperationException("The request already owns a checkpoint.");
                if (active != null)
                    throw new InvalidOperationException("The approved store owns another unfinished scan.");
                Sweep(execution);
                CheckpointStore.Admit(directory, Name(0), requestId, intent, bindMachine: true);
                pins[0] = CheckpointStore.OpenExisting(directory, Name(0));
            }
            if (pins[0] == null)
                throw new InvalidOperationException("The exact checkpoint run could not be found.");
            var receipt = CheckpointStore.ReadRetentionAdmission(directory, Name(0), requestId, intent, out digests[0]);
            RunId = receipt.RunId;
            committed = receipt.CreatedAt;
            claim = CheckpointSession.MakeClaim(directory, receipt, intent);
            if (!resume)
            {
                CheckpointStore.EnsureProtected(directory, CheckpointSession.ActiveFile, claim, 1024);
                active = CheckpointStore.OpenExisting(directory, CheckpointSession.ActiveFile);
            }
            if (active == null)
                throw new InvalidOperationException("The selected checkpoint has no active claim.");
            CheckpointSession.VerifyClaim(claim, CheckpointStore.ReadProtected(active, 1024));
            if (!resume)
            {
                CollectionId = Guid.NewGuid();
                Advance(1, null);
                return;
            }

            for (int index = 1; index < pins.Length; index++)
            {
                pins[index] = CheckpointStore.OpenExisting(directory, Name(index));
                if (pins[index] != null)
                {
                    if (index != position + 1)
                        throw new InvalidDataException("Checkpoint history has a missing transition.");
                    Load(index, null);
                }
            }
            using (var ticket = CheckpointStore.OpenExisting(directory, CheckpointRetentionTicket.Name(requestId)))
            {
                if (ticket != null && position < 5)
                    throw new InvalidOperationException("The retained checkpoint is missing terminal records.");
            }
            // A pause reuses the six immutable names. Four holds history and five records
            // the replacement dispatch. Only a matching ticket proves it settled.
            bool restart = execution.DomainStep.Next == DomainCheckpointRead.RestartComputers;
            if (Paused != null)
            {
                if (position == 5)
                {
                    RecoverRestartSettlement();
                    throw new InvalidOperationException("The checkpoint run is already finished.");
                }
                if (!restart || position != 4)
                    throw new InvalidOperationException("The paused checkpoint requires explicit RestartComputers.");
                if (DateTimeOffset.UtcNow >= Paused.Until)
                    throw new InvalidOperationException("The paused checkpoint approval expired.");
                Sweep(execution);
                return;
            }
            if (restart)
                throw new InvalidOperationException("The checkpoint has no paused Computer page.");
            // Recover lost settlement acknowledgments without reopening a provider or returning expired evidence.
            if (position >= 4 || (users != null && users.Length == 1 && users[0] == 0))
            {
                // A sealed empty marker records a settled rejection, never a replayable User batch.
                CompleteRetirement();
                throw new InvalidOperationException("The checkpoint run is already finished.");
            }
            if (position != 2)
                throw new InvalidOperationException("The checkpoint has unresolved work and cannot be resumed.");
            Sweep(execution);
        }

        internal byte[] ReadCommitted()
        {
            lock (gate)
            {
                Require(Paused == null ? 2 : 4);
                var copy = (byte[])users.Clone();
                read = true;
                return copy;
            }
        }

        internal void CommitUsers(byte[] payload)
        {
            lock (gate)
            {
                if (resume || payload == null || payload.Length == 0 || payload.Length > MaximumPayload)
                    throw new ArgumentException("Select a bounded terminal User batch.", "payload");
                Advance(2, payload);
            }
        }

        internal void BeginComputers()
        {
            lock (gate)
            {
                if (!resume || !read)
                    throw new InvalidOperationException("Read and reauthorize the exact User batch before continuing.");
                Advance(Paused == null ? 3 : 5, null);
            }
        }

        internal void PauseComputers(byte[] history)
        {
            lock (gate)
            {
                if (!resume || !read || history == null || history.Length > MaximumPayload)
                    throw new InvalidOperationException("Select one bounded pending Computer batch.");
                Advance(4, history);
            }
        }

        // Local custody is independent of the current directory read approval.
        internal void RequirePage()
        {
            lock (gate)
                Require(Paused != null ? 5 : resume ? 3 : 1);
        }

        // Called only by the owner after synchronous reads and worker cleanup have settled.
        internal void Settle()
        {
            lock (gate)
            {
                Require(position);
                if (position == 2 || (Paused != null && position == 4))
                    return; // No outstanding read. The next acquisition still needs explicit approval.
                if (Paused != null)
                {
                    Require(5);
                    ConfirmFinished(DateTimeOffset.UtcNow);
                    return;
                }
                if (position == 1)
                    Advance(2, new byte[] { 0 });
                CompleteRetirement();
            }
        }

        private void CompleteRetirement()
        {
            if (position == 2)
                Advance(3, null);
            if (position == 3)
                Advance(4, null);
            if (position == 4)
                Advance(5, null);
            Require(5);
            ConfirmFinished(committed);
        }

        private void RecoverRestartSettlement()
        {
            Require(5);
            using (var input = CheckpointStore.OpenExisting(directory, CheckpointRetentionTicket.Name(requestId)))
            {
                if (input == null)
                    throw new InvalidOperationException("The checkpoint has unresolved work and cannot be resumed.");
                byte[] bytes = CheckpointStore.ReadProtected(input, 512);
                try
                {
                    var ticket = CheckpointRetentionTicket.Decode(bytes, CheckpointStore.HashCustody(directory), requestId);
                    if (ticket.RunId != RunId || ticket.FinishedUtc < committed || ticket.FinishedUtc > DateTimeOffset.UtcNow)
                        throw new InvalidDataException("The restart settlement does not match the checkpoint.");
                    CheckpointRetention.RequireTicket(directory,
                        new CheckpointRetentionTicket(requestId, RunId, ticket.FinishedUtc, digests));
                    ReleaseClaim();
                }
                finally
                {
                    Array.Clear(bytes, 0, bytes.Length);
                }
            }
        }

        private void ConfirmFinished(DateTimeOffset finished)
        {
            if (finished < committed)
                throw new InvalidOperationException("The checkpoint clock moved backward.");
            CheckpointRetention.EnsureTicket(directory, new CheckpointRetentionTicket(requestId, RunId, finished, digests));
            ReleaseClaim();
        }

        private void ReleaseClaim()
        {
            active.Dispose();
            active = null;
            CheckpointSession.ReleaseClaim(directory, claim);
        }

        private void Require(int expected)
        {
            if (stopped || lease.IsClosed || active == null || active.SafeFileHandle.IsClosed || position != expected)
                throw new InvalidOperationException("The checkpoint no longer owns this transition.");
            // Read sharing pins each identity. Recheck its location and private ACL on the held handle.
            directory.GetProtectedChildIdentity(active, CheckpointSession.ActiveFile);
            for (int i = 0; i <= position; i++)
                directory.GetProtectedChildIdentity(pins[i], Name(i));
            if (DateTimeOffset.UtcNow < committed)
                throw new InvalidOperationException("The checkpoint clock moved backward.");
        }

        private void Advance(int next, byte[] payload)
        {
            Require(next - 1);
            int length = HeaderBytes + (payload == null ? 0 : payload.Length);
            var bytes = new byte[length];
            try
            {
                using (var writer = new BinaryWriter(new MemoryStream(bytes)))
                {
                    writer.Write(Format);
                    writer.Write(next);
                    writer.Write(RunId.ToByteArray());
                    writer.Write(CollectionId.ToByteArray());
                    writer.Write(digests[position]);
                    // Repair of a lost finish acknowledgement cannot extend the original retention deadline.
                    writer.Write(next == 5 && Paused == null ? committed.UtcTicks : DateTimeOffset.UtcNow.UtcTicks);
                    if (payload != null)
                        writer.Write(payload);
                }
                using (var existing = CheckpointStore.OpenExisting(directory, Name(next)))
                {
                    if (existing != null)
                        throw new InvalidOperationException("This checkpoint transition already exists.");
                }
                CheckpointStore.EnsureProtected(directory, Name(next), bytes, MaximumRecord);
                pins[next] = CheckpointStore.OpenExisting(directory, Name(next));
                Load(next, bytes);
            }
            catch
            {
                stopped = true;
                throw;
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
        }

        private void Load(int next, byte[] expected)
        {
            // A pinned read handle prevents replacement from authentication through settlement.
            if (pins[next] == null)
                throw new IOException("The checkpoint publication could not be confirmed.");
            byte[] bytes = CheckpointStore.ReadRetentionRecord(directory, Name(next), MaximumRecord, out digests[next]);
            try
            {
                if (bytes.Length < HeaderBytes || (next != 4 && (next == 2) != (bytes.Length > HeaderBytes)) ||
                    (expected != null && !StructuralComparisons.StructuralEqualityComparer.Equals(bytes, expected)))
                    throw new InvalidDataException("Unexpected checkpoint record.");
                using (var reader = new BinaryReader(new MemoryStream(bytes, false)))
                {
                    if (reader.ReadInt32() != Format || reader.ReadInt32() != next ||
                        new Guid(reader.ReadBytes(16)) != RunId)
                        throw new InvalidDataException("Unexpected checkpoint transition.");
                    var collection = new Guid(reader.ReadBytes(16));
                    if (collection == Guid.Empty || (CollectionId != Guid.Empty && CollectionId != collection) ||
                        !StructuralComparisons.StructuralEqualityComparer.Equals(digests[next - 1], reader.ReadBytes(32)))
                        throw new InvalidDataException("The checkpoint generation or preceding record changed.");
                    long ticks = reader.ReadInt64();
                    if (ticks < committed.UtcTicks || ticks > DateTimeOffset.UtcNow.UtcTicks ||
                        (next == 5 && Paused == null && ticks != committed.UtcTicks))
                        throw new InvalidDataException("Invalid checkpoint transition time.");
                    committed = new DateTimeOffset(ticks, TimeSpan.Zero);
                    CollectionId = collection;
                    if (next == 2)
                        users = reader.ReadBytes(bytes.Length - HeaderBytes);
                    if (next == 4 && bytes.Length > HeaderBytes)
                    {
                        Paused = new PausedComputers(reader, committed, collection);
                        CollectionId = Paused.Replacement;
                    }
                    position = next;
                }
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                stopped = true;
                if (users != null)
                    Array.Clear(users, 0, users.Length);
                if (claim != null)
                    Array.Clear(claim, 0, claim.Length);
                if (active != null)
                    active.Dispose();
                foreach (var handle in pins)
                    if (handle != null)
                        handle.Dispose();
                directory.Dispose();
                lease.Dispose();
            }
        }
    }
}
