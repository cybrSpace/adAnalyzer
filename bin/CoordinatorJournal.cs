using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ADAnalyzer.Assessment
{
    internal sealed class CoordinatorRequest
    {
        internal readonly Guid Id;
        internal readonly Guid Route;
        internal readonly string OperatorSid;
        internal readonly byte[] Intent;
        internal readonly DateTimeOffset? DueUtc;

        internal CoordinatorRequest(Guid id, Guid route, string operatorSid, byte[] intent)
            : this(id, route, operatorSid, intent, null)
        {
        }

        internal CoordinatorRequest(Guid id, Guid route, string operatorSid, byte[] intent, DateTimeOffset? dueUtc)
        {
            Id = id;
            Route = route;
            OperatorSid = operatorSid;
            Intent = intent;
            DueUtc = dueUtc;
        }

        internal bool Matches(CoordinatorRequest other)
        {
            return Id == other.Id && Route == other.Route && OperatorSid == other.OperatorSid && DueUtc == other.DueUtc &&
                StructuralComparisons.StructuralEqualityComparer.Equals(Intent, other.Intent);
        }
    }

    internal sealed class CoordinatorRecord
    {
        internal readonly CoordinatorRequest Request;
        internal readonly CoordinatorProgress Progress;
        internal readonly DateTimeOffset? QueuedUtc;
        internal readonly DateTimeOffset? AdmittedUtc;
        internal readonly bool Skipped;

        internal CoordinatorRecord(CoordinatorRequest request, CoordinatorProgress progress,
            DateTimeOffset? queuedUtc = null, bool skipped = false, DateTimeOffset? admittedUtc = null)
        {
            Request = request;
            Progress = progress;
            QueuedUtc = queuedUtc;
            Skipped = skipped;
            AdmittedUtc = admittedUtc;
        }
    }

    internal sealed class CoordinatorJournal : IDisposable
    {
        private const string Seal = "coordinator.ready";
        private const string ScheduledTransition = "coordinator.schedule-v2";
        private const string Active = "coordinator.active";
        private const string Pending = "coordinator.pending";
        private const int MaximumRecord = 512;
        // Bound both retained histories and startup enumeration. Old IDs never become new work.
        private const int MaximumReceipts = 16384;
        // Retain the newest completed batch when making room for the next one.
        private const int BatchCapacity = MaximumReceipts / 2;
        private const string Batches = "coordinator.batches";
        private const string Turnover = "coordinator.turnover";
        private static readonly Encoding Utf8 = new UTF8Encoding(false, true);
        private readonly CheckpointDirectory directory;
        private readonly SafeFileHandle lease;
        private readonly byte[] custody;
        private int receipts;
        private Guid previous;
        private Guid current;

        private enum SealState { Empty, Ordinary, TransitionStarted, TransitionGap, Scheduling, Issued, Restricted }
        private readonly SealState issuedMode;
        private int IssuedVersion { get { return issuedMode == SealState.Restricted ? 4 : 3; } }

        internal CoordinatorRecord Outstanding { get; private set; }
        internal CoordinatorRecord ScheduledPending { get; private set; }
        internal bool SchedulingEnabled { get; private set; }
        internal bool IssuedRequests { get; private set; }

        internal static void Initialize(CheckpointProfile profile)
        {
            using (var directory = profile.OpenCoordinatorRoot())
            using (var lease = Acquire(directory))
            {
                var state = ReadSealState(directory);
                if (state == SealState.Ordinary || state == SealState.Scheduling)
                    return;
                if (state != SealState.Empty)
                    throw new InvalidOperationException("Finish the approved coordinator storage transition.");

                foreach (string entry in Directory.EnumerateFileSystemEntries(directory.Root))
                {
                    if (Path.GetFileName(entry) != "scan.lease")
                        throw new IOException("An existing coordinator journal cannot be initialized again.");
                }
                CheckpointStore.EnsureProtected(directory, Seal, SealBytes(directory), MaximumRecord);
            }
        }

        internal static void InitializeIssued(CheckpointProfile profile, bool restricted = false)
        {
            using (var directory = profile.OpenCoordinatorRoot())
            using (var lease = Acquire(directory))
            {
                var mode = ReadSealState(directory);
                if (mode == (restricted ? SealState.Restricted : SealState.Issued))
                    return;
                if (mode != SealState.Empty)
                    throw new InvalidOperationException("Issued requests require fresh coordinator storage.");

                // The explicit initializer can resume after its first protected write.
                foreach (string entry in Directory.EnumerateFileSystemEntries(directory.Root))
                {
                    var name = Path.GetFileName(entry);
                    if (name != "scan.lease" && name != Batches)
                        throw new IOException("An existing coordinator journal cannot be initialized again.");
                }
                var head = ReadBatchIds(directory, Batches);
                if (head == null)
                    CheckpointStore.EnsureProtected(directory, Batches,
                        BatchIds(directory, Guid.Empty, Guid.NewGuid()), MaximumRecord);
                else if (head[0] != Guid.Empty)
                    throw InvalidBatches();
                CheckpointStore.EnsureProtected(directory, Seal, IssuedSeal(directory, restricted), MaximumRecord);
            }
        }

        internal static void EnableScheduling(CheckpointProfile profile)
        {
            using (var directory = profile.OpenCoordinatorRoot())
            using (var lease = Acquire(directory))
            {
                var state = ReadSealState(directory);
                if (state == SealState.Scheduling)
                    return;
                if (state == SealState.Issued || state == SealState.Restricted)
                    throw new InvalidOperationException("Issued coordinator storage cannot accept scheduled occurrences.");
                if (state == SealState.Empty)
                    throw new InvalidOperationException("Initialize the approved coordinator journal first.");
                if (CheckpointStore.ReadProtected(directory, Active, MaximumRecord) != null ||
                    CheckpointStore.ReadProtected(directory, Pending, MaximumRecord) != null)
                    throw new InvalidOperationException("Resolve existing coordinator work before enabling scheduling.");

                // Keep the witness across the gap so an older initializer cannot create its v1 seal.
                CheckpointStore.EnsureProtected(directory, ScheduledTransition, TransitionBytes(directory), MaximumRecord);
                if (state != SealState.TransitionGap &&
                    !directory.DiscardAuthenticatedChild(Seal, input =>
                        RequireBytes(CheckpointStore.ReadProtected(input, MaximumRecord), SealBytes(directory))))
                    throw new IOException("The previous coordinator storage seal could not be confirmed for retirement.");

                CheckpointStore.EnsureProtected(directory, Seal, SealBytes(directory, scheduled: true), MaximumRecord);
                if (ReadSealState(directory) != SealState.Scheduling)
                    throw new IOException("The scheduling storage transition could not be confirmed.");
            }
        }

        internal CoordinatorJournal(CheckpointProfile profile) : this(profile, false)
        {
        }

        internal CoordinatorJournal(CheckpointProfile profile, bool restricted)
        {
            directory = profile.OpenCoordinatorRoot();
            try
            {
                lease = Acquire(directory);
                custody = CheckpointStore.HashCustody(directory);
                var sealState = ReadSealState(directory);
                // Reject a different operator boundary before recovery can settle or retire records.
                if (restricted != (sealState == SealState.Restricted))
                    throw new InvalidOperationException("The coordinator storage requires its original operator access mode.");
                issuedMode = sealState;
                IssuedRequests = sealState == SealState.Issued || sealState == SealState.Restricted;
                if (IssuedRequests)
                    OpenIssued();
                else
                {
                    if (sealState != SealState.Ordinary && sealState != SealState.Scheduling)
                        throw new InvalidDataException("The approved coordinator storage seal is incomplete.");
                    SchedulingEnabled = sealState == SealState.Scheduling;
                    foreach (string entry in Directory.EnumerateFiles(directory.Root, "complete-*.receipt"))
                    {
                        if (++receipts > MaximumReceipts)
                            throw new IOException("The coordinator receipt journal exceeds its size limit.");
                    }
                }
                Outstanding = Read(Active);
                if (Outstanding != null)
                {
                    if (Outstanding.Progress.State != CoordinatorPhase.Preparing || Outstanding.Skipped ||
                        (Outstanding.Request.DueUtc.HasValue && !Outstanding.AdmittedUtc.HasValue))
                        throw new InvalidDataException("The active coordinator record is not a reservation.");
                    var completed = IssuedRequests ? FindIssued(current, Outstanding.Request.Id) :
                        FindCompleted(Outstanding.Request.Id);
                    if (IssuedRequests && (FindIssued(previous, Outstanding.Request.Id) != null ||
                        (completed == null && !HasReceiptCapacity)))
                        throw InvalidBatches();
                    if (completed != null)
                    {
                        if (completed.Skipped || !SameReservation(Outstanding, completed))
                            throw new InvalidDataException("The coordinator receipt does not match the active reservation.");
                        ClearActive(Outstanding);
                        Outstanding = null;
                    }
                }
                if (IssuedRequests)
                    return;
                ScheduledPending = Read(Pending);
                if (ScheduledPending != null)
                {
                    if (!ScheduledPending.QueuedUtc.HasValue || ScheduledPending.AdmittedUtc.HasValue ||
                        ScheduledPending.Skipped ||
                        ScheduledPending.Progress.State != CoordinatorPhase.Preparing)
                        throw new InvalidDataException("The pending coordinator record is not a scheduled reservation.");

                    var terminal = FindCompleted(ScheduledPending.Request.Id);
                    if (HasScheduledSuccessor(ScheduledPending, Outstanding, terminal))
                        ClearScheduledPending();
                }
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        private static SafeFileHandle Acquire(CheckpointDirectory directory)
        {
            var owned = directory.TryAcquireScanLease();
            if (owned == null)
                throw new InvalidOperationException("This machine already has a coordinator storage owner.");
            return owned;
        }

        private static SealState ReadSealState(CheckpointDirectory directory)
        {
            byte[] ready = CheckpointStore.ReadProtected(directory, Seal, MaximumRecord);
            byte[] witness = CheckpointStore.ReadProtected(directory, ScheduledTransition, MaximumRecord);
            if (witness == null)
            {
                if (StructuralComparisons.StructuralEqualityComparer.Equals(ready, IssuedSeal(directory, false)))
                    return SealState.Issued;
                if (StructuralComparisons.StructuralEqualityComparer.Equals(ready, IssuedSeal(directory, true)))
                    return SealState.Restricted;
            }
            return ClassifySeal(ready, witness, SealBytes(directory), SealBytes(directory, scheduled: true),
                TransitionBytes(directory));
        }

        private static SealState ClassifySeal(byte[] ready, byte[] witness, byte[] legacySeal, byte[] scheduledSeal,
            byte[] expectedWitness)
        {
            if (witness != null)
                RequireBytes(witness, expectedWitness);
            if (ready == null)
                return witness == null ? SealState.Empty : SealState.TransitionGap;
            if (StructuralComparisons.StructuralEqualityComparer.Equals(ready, legacySeal))
                return witness == null ? SealState.Ordinary : SealState.TransitionStarted;
            if (witness != null && StructuralComparisons.StructuralEqualityComparer.Equals(ready, scheduledSeal))
                return SealState.Scheduling;
            throw new InvalidDataException("The approved coordinator storage seal does not match its generation.");
        }

        private static byte[] SealBytes(CheckpointDirectory directory, bool scheduled = false)
        {
            return Utf8.GetBytes((scheduled ? "ADAnalyzer.ScanCoordinator.v2|" : "ADAnalyzer.ScanCoordinator.v1|") +
                directory.OwnerSid + "|" + directory.StoreId);
        }

        private static byte[] TransitionBytes(CheckpointDirectory directory)
        {
            return Utf8.GetBytes("ADAnalyzer.ScanCoordinator.v1-to-v2|" + directory.OwnerSid + "|" + directory.StoreId);
        }

        private static byte[] IssuedSeal(CheckpointDirectory directory, bool restricted)
        {
            return Utf8.GetBytes((restricted ? "ADAnalyzer.ScanCoordinator.v4|" : "ADAnalyzer.ScanCoordinator.v3|") +
                directory.OwnerSid + "|" + directory.StoreId);
        }

        private static InvalidDataException InvalidBatches()
        {
            return new InvalidDataException("The issued coordinator receipt history cannot be verified.");
        }

        // A head binds previous/current. A turnover witness binds previous/current/next.
        private static byte[] BatchIds(CheckpointDirectory directory, params Guid[] ids)
        {
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream))
            {
                writer.Write((byte)ids.Length);
                writer.Write(CheckpointStore.HashCustody(directory));
                foreach (var id in ids)
                    writer.Write(id.ToByteArray());
                return stream.ToArray();
            }
        }

        private static Guid[] ReadBatchIds(CheckpointDirectory directory, string file)
        {
            var bytes = CheckpointStore.ReadProtected(directory, file, MaximumRecord);
            if (bytes == null)
                return null;
            int count = file == Batches ? 2 : 3;
            var custody = CheckpointStore.HashCustody(directory);
            if (bytes.Length != 1 + custody.Length + 16 * count || bytes[0] != count)
                throw InvalidBatches();
            using (var input = new BinaryReader(new MemoryStream(bytes, 1, bytes.Length - 1, false)))
            {
                RequireBytes(input.ReadBytes(custody.Length), custody);
                var ids = new Guid[count];
                for (int i = 0; i < count; i++)
                {
                    ids[i] = new Guid(input.ReadBytes(16));
                    if ((i != 0 && ids[i] == Guid.Empty) || Array.IndexOf(ids, ids[i], 0, i) >= 0)
                        throw InvalidBatches();
                }
                return ids;
            }
        }

        private void OpenIssued()
        {
            var move = ReadBatchIds(directory, Turnover);
            if (move != null)
            {
                FinishTurnover(move);
                return;
            }
            var head = ReadBatchIds(directory, Batches);
            if (head == null)
                throw InvalidBatches();
            previous = head[0];
            current = head[1];
            receipts = InspectBatches(previous, current, BatchPhase.Startup);
        }

        private enum BatchPhase { Startup, Sealed, Draining, Drained }

        // Keep this bounded index only during startup or turnover. A newly admitted
        // request cannot reuse a key from either retained generation.
        private int InspectBatches(Guid older, Guid newer, BatchPhase phase, List<Guid> retiring = null)
        {
            directory.RequireOwner();
            var seen = new HashSet<Guid>();
            int oldCount = 0, newCount = 0;
            foreach (string entry in Directory.EnumerateFileSystemEntries(directory.Root))
            {
                string name = Path.GetFileName(entry);
                if (name == Seal || name == Batches || name == "scan.lease" ||
                    (phase == BatchPhase.Startup ? name == Active : name == Turnover))
                    continue;
                var parts = name.Split('-', '.');
                Guid batch, id;
                if (parts.Length != 4 || parts[0] != "complete" || parts[3] != "receipt" ||
                    !Guid.TryParseExact(parts[1], "N", out batch) || !Guid.TryParseExact(parts[2], "N", out id) ||
                    batch == Guid.Empty || id == Guid.Empty || name != IssuedName(batch, id) || !seen.Add(id))
                    throw InvalidBatches();
                if (batch == newer)
                    newCount++;
                else if (batch == older)
                {
                    oldCount++;
                    if (retiring != null)
                        retiring.Add(id);
                }
                else
                    throw InvalidBatches();
                if (oldCount > BatchCapacity || newCount > BatchCapacity)
                    throw InvalidBatches();
                if (retiring != null && FindIssued(batch, id) == null)
                    throw InvalidBatches();
            }
            if ((older != Guid.Empty && phase != BatchPhase.Draining && oldCount != BatchCapacity) ||
                (retiring != null && newCount != BatchCapacity))
                throw InvalidBatches();
            return seen.Count;
        }

        private void RequireIssuedHead()
        {
            if (!IssuedRequests || ReadSealState(directory) != issuedMode ||
                ReadBatchIds(directory, Turnover) != null ||
                CheckpointStore.ReadProtected(directory, Pending, MaximumRecord) != null)
                throw InvalidBatches();
            RequireBytes(CheckpointStore.ReadProtected(directory, Batches, MaximumRecord),
                BatchIds(directory, previous, current));
        }

        internal Guid PrepareIssue()
        {
            if (!IssuedRequests || Outstanding != null)
                throw new InvalidOperationException("An idle issued coordinator is required.");
            RequireIssuedHead();
            if (Read(Active) != null)
                throw InvalidBatches();
            if (!HasReceiptCapacity)
            {
                var move = new[] { previous, current, Guid.NewGuid() };
                if (move[2] == Guid.Empty || move[2] == current || move[2] == previous)
                    throw InvalidBatches();
                CheckpointStore.EnsureProtected(directory, Turnover, BatchIds(directory, move), MaximumRecord);
                FinishTurnover(move);
            }
            return current;
        }

        private void FinishTurnover(Guid[] move)
        {
            var head = ReadBatchIds(directory, Batches);
            bool published = head != null && head[0] == move[1] && head[1] == move[2];
            if (!published && head != null && (head[0] != move[0] || head[1] != move[1]))
                throw InvalidBatches();

            var retiring = new List<Guid>();
            InspectBatches(move[0], move[1], published ? BatchPhase.Draining : BatchPhase.Sealed, retiring);
            if (!published)
            {
                if (head != null)
                    RetireControl(Batches, BatchIds(directory, head));
                CheckpointStore.EnsureProtected(directory, Batches, BatchIds(directory, move[1], move[2]), MaximumRecord);
            }

            // Pin the authority to retire this generation through the last deletion.
            var witness = BatchIds(directory, move);
            using (var mode = CheckpointStore.OpenExisting(directory, Seal))
            using (var activeHead = CheckpointStore.OpenExisting(directory, Batches))
            using (var authorized = CheckpointStore.OpenExisting(directory, Turnover))
            {
                if (mode == null || activeHead == null || authorized == null)
                    throw InvalidBatches();
                RequireBytes(CheckpointStore.ReadProtected(mode, MaximumRecord),
                    IssuedSeal(directory, issuedMode == SealState.Restricted));
                RequireBytes(CheckpointStore.ReadProtected(activeHead, MaximumRecord),
                    BatchIds(directory, move[1], move[2]));
                RequireBytes(CheckpointStore.ReadProtected(authorized, MaximumRecord), witness);
                foreach (Guid id in retiring)
                {
                    if (!directory.DiscardAuthenticatedChild(IssuedName(move[0], id), input =>
                        RequireTerminal(Decode(CheckpointStore.ReadProtected(input, MaximumRecord), move[0]), id)))
                        throw InvalidBatches();
                }
                if (InspectBatches(move[1], move[2], BatchPhase.Drained) != BatchCapacity)
                    throw InvalidBatches();
            }
            RetireControl(Turnover, witness);
            previous = move[1];
            current = move[2];
            receipts = BatchCapacity;
        }

        private void RetireControl(string name, byte[] expected)
        {
            if (!directory.DiscardAuthenticatedChild(name,
                input => RequireBytes(CheckpointStore.ReadProtected(input, MaximumRecord), expected)))
                throw InvalidBatches();
        }

        private static string IssuedName(Guid generation, Guid id)
        {
            return "complete-" + generation.ToString("N") + "-" + id.ToString("N") + ".receipt";
        }

        private static CoordinatorRecord RequireTerminal(CoordinatorRecord record, Guid id)
        {
            if (record == null || record.Request.Id != id || !record.Progress.Settled)
                throw new InvalidDataException("The coordinator terminal receipt has an invalid binding.");
            return record;
        }

        private CoordinatorRecord FindIssued(Guid generation, Guid id)
        {
            if (generation == Guid.Empty)
                return null;
            var bytes = CheckpointStore.ReadProtected(directory, IssuedName(generation, id), MaximumRecord);
            return bytes == null ? null : RequireTerminal(Decode(bytes, generation), id);
        }

        internal CoordinatorRecord FindCompleted(Guid id)
        {
            if (IssuedRequests)
            {
                RequireIssuedHead();
                return FindIssued(current, id) ?? FindIssued(previous, id);
            }
            var record = Read(ReceiptName(id));
            return record == null ? null : RequireTerminal(record, id);
        }

        internal bool HasReceiptCapacity
        {
            get
            {
                if (IssuedRequests)
                    return receipts < (previous == Guid.Empty ? BatchCapacity : MaximumReceipts);
                return receipts < MaximumReceipts - (ScheduledPending == null ? 0 : 1);
            }
        }

        internal bool HasScheduledReceiptCapacity { get { return SchedulingEnabled && receipts < MaximumReceipts; } }

        internal bool CanQueueScheduled
        {
            get { return SchedulingEnabled && ScheduledPending == null &&
                receipts < MaximumReceipts - (Outstanding == null ? 0 : 1); }
        }

        private static bool HasScheduledSuccessor(CoordinatorRecord pending, CoordinatorRecord active,
            CoordinatorRecord terminal)
        {
            bool matchesActiveId = active != null && active.Request.Id == pending.Request.Id;
            if ((matchesActiveId && (!SameOccurrence(pending, active) || !active.AdmittedUtc.HasValue)) ||
                (terminal != null && !SameOccurrence(pending, terminal)) ||
                (matchesActiveId && terminal != null && (terminal.Skipped || !SameReservation(active, terminal))))
                throw new InvalidDataException("The pending occurrence differs from its admission or receipt.");
            return matchesActiveId || terminal != null;
        }

        internal void QueueScheduled(CoordinatorRequest request, DateTimeOffset now)
        {
            if (!CanQueueScheduled || !request.DueUtc.HasValue || now.Offset != TimeSpan.Zero ||
                now < request.DueUtc.Value)
                throw new InvalidOperationException("The coordinator cannot queue this scheduled occurrence.");
            var record = new CoordinatorRecord(request, new CoordinatorProgress(CoordinatorPhase.Preparing), now);
            CheckpointStore.EnsureProtected(directory, Pending, Encode(record), MaximumRecord);
            ScheduledPending = record;
        }

        internal void Reserve(CoordinatorRequest request, DateTimeOffset? admittedUtc)
        {
            if (IssuedRequests)
                throw new InvalidOperationException("Only coordinator-issued requests may be admitted.");
            bool scheduled = request.DueUtc.HasValue;
            bool matchesPending = ScheduledPending != null && ScheduledPending.Request.Matches(request);
            bool canReserve = scheduled
                ? matchesPending && HasScheduledReceiptCapacity && admittedUtc.HasValue &&
                    ScheduledScanApproval.CanAdmitAt(request.DueUtc.Value, ScheduledPending.QueuedUtc.Value,
                        admittedUtc.Value)
                : !admittedUtc.HasValue && HasReceiptCapacity &&
                    (ScheduledPending == null || ScheduledPending.Request.Id != request.Id);
            if (Outstanding != null || !canReserve)
                throw new InvalidOperationException("The coordinator cannot admit another operation.");
            var record = new CoordinatorRecord(request, new CoordinatorProgress(CoordinatorPhase.Preparing),
                scheduled ? ScheduledPending.QueuedUtc : null, admittedUtc: admittedUtc);
            CheckpointStore.EnsureProtected(directory, Active, Encode(record), MaximumRecord);
            Outstanding = record;
            if (scheduled)
                ClearScheduledPending();
        }

        internal void ReserveIssued(CoordinatorRequest request, Guid generation)
        {
            if (!IssuedRequests || current != generation || !HasReceiptCapacity || Outstanding != null ||
                request == null || request.Id == Guid.Empty || request.Route == Guid.Empty || request.DueUtc.HasValue ||
                request.Intent == null || request.Intent.Length != 32 || string.IsNullOrEmpty(request.OperatorSid))
                throw new InvalidOperationException("The issued request cannot be admitted.");
            if (FindCompleted(request.Id) != null || Read(Active) != null)
                throw InvalidBatches();
            var record = new CoordinatorRecord(request, new CoordinatorProgress(CoordinatorPhase.Preparing));
            CheckpointStore.EnsureProtected(directory, Active, Encode(record), MaximumRecord);
            Outstanding = record;
        }

        internal void SkipExpiredSchedule(DateTimeOffset now)
        {
            if (!SchedulingEnabled || ScheduledPending == null || !ScheduledPending.Request.DueUtc.HasValue ||
                now.Offset != TimeSpan.Zero || now < ScheduledPending.QueuedUtc.Value ||
                now < ScheduledPending.Request.DueUtc.Value.Add(ScheduledScanApproval.WaitLimit) ||
                (Outstanding != null && Outstanding.Request.Id == ScheduledPending.Request.Id) ||
                !HasScheduledReceiptCapacity)
                throw new InvalidOperationException("The coordinator cannot confirm expiry before admission.");
            var receipt = new CoordinatorRecord(ScheduledPending.Request,
                new CoordinatorProgress(CoordinatorPhase.Cancelled), ScheduledPending.QueuedUtc, skipped: true);
            WriteTerminal(receipt);
            ClearScheduledPending();
        }

        internal void Complete(CoordinatorProgress progress)
        {
            if (Outstanding == null || !progress.Settled)
                throw new InvalidOperationException("The coordinator has no confirmed terminal work.");
            var receipt = new CoordinatorRecord(Outstanding.Request, progress, Outstanding.QueuedUtc,
                admittedUtc: Outstanding.AdmittedUtc);
            WriteTerminal(receipt);
            ClearActive(Outstanding);
            Outstanding = null;
        }

        private void WriteTerminal(CoordinatorRecord receipt)
        {
            if (IssuedRequests)
            {
                if (Outstanding == null || !HasReceiptCapacity || FindCompleted(receipt.Request.Id) != null)
                    throw InvalidBatches();
                RequireBytes(CheckpointStore.ReadProtected(directory, Active, MaximumRecord), Encode(Outstanding));
            }
            var name = IssuedRequests ? IssuedName(current, receipt.Request.Id) : ReceiptName(receipt.Request.Id);
            CheckpointStore.EnsureProtected(directory, name, Encode(receipt), MaximumRecord);
            ++receipts;
        }

        private static bool SameOccurrence(CoordinatorRecord left, CoordinatorRecord right)
        {
            return left.Request.Matches(right.Request) && left.QueuedUtc == right.QueuedUtc;
        }

        private static bool SameReservation(CoordinatorRecord left, CoordinatorRecord right)
        {
            return SameOccurrence(left, right) && left.AdmittedUtc == right.AdmittedUtc;
        }

        private void ClearActive(CoordinatorRecord record)
        {
            ClearReservation(Active, record);
        }

        private void ClearScheduledPending()
        {
            ClearReservation(Pending, ScheduledPending);
            ScheduledPending = null;
        }

        private void ClearReservation(string name, CoordinatorRecord record)
        {
            byte[] expected = Encode(record);
            if (!directory.DiscardAuthenticatedChild(name,
                input => RequireBytes(CheckpointStore.ReadProtected(input, MaximumRecord), expected)))
                throw new IOException("The coordinator reservation could not be confirmed for retirement.");
        }

        private static string ReceiptName(Guid id)
        {
            return "complete-" + id.ToString("N") + ".receipt";
        }

        private static void RequireBytes(byte[] current, byte[] expected)
        {
            if (current == null || !StructuralComparisons.StructuralEqualityComparer.Equals(current, expected))
                throw new InvalidDataException("The coordinator journal is missing, changed or belongs to another storage identity.");
        }

        private byte[] Encode(CoordinatorRecord record)
        {
            using (var bytes = new MemoryStream())
            using (var writer = new BinaryWriter(bytes, Utf8))
            {
                writer.Write((byte)(IssuedRequests ? IssuedVersion : record.Request.DueUtc.HasValue ? 2 : 1));
                writer.Write(custody);
                if (IssuedRequests)
                    writer.Write(current.ToByteArray());
                writer.Write(record.Request.Id.ToByteArray());
                writer.Write(record.Request.Route.ToByteArray());
                writer.Write(record.Request.OperatorSid);
                writer.Write(record.Request.Intent);
                writer.Write(record.Progress.ToFrame());
                if (record.Request.DueUtc.HasValue)
                {
                    writer.Write(record.Request.DueUtc.Value.UtcTicks);
                    writer.Write(record.QueuedUtc.Value.UtcTicks);
                    writer.Write(record.AdmittedUtc.HasValue ? record.AdmittedUtc.Value.UtcTicks : 0L);
                    writer.Write(record.Skipped);
                }
                return bytes.ToArray();
            }
        }

        private CoordinatorRecord Read(string name)
        {
            byte[] clear = CheckpointStore.ReadProtected(directory, name, MaximumRecord);
            if (clear == null)
                return null;
            return Decode(clear, current);
        }

        private CoordinatorRecord Decode(byte[] clear, Guid generation)
        {
            try
            {
                return ReadRecord(clear, generation);
            }
            catch (ArgumentException error)
            {
                if (!IssuedRequests)
                    throw;
                throw new InvalidDataException("The issued coordinator receipt is malformed.", error);
            }
            catch (FormatException error)
            {
                if (!IssuedRequests)
                    throw;
                throw new InvalidDataException("The issued coordinator receipt is malformed.", error);
            }
        }

        private CoordinatorRecord ReadRecord(byte[] clear, Guid generation)
        {
            using (var bytes = new MemoryStream(clear, false))
            using (var reader = new BinaryReader(bytes, Utf8))
            {
                byte version = reader.ReadByte();
                if (IssuedRequests ? version != IssuedVersion : version != 1 && version != 2)
                    throw new InvalidDataException("The coordinator record version is unsupported.");
                RequireBytes(reader.ReadBytes(custody.Length), custody);
                if (IssuedRequests)
                    RequireBytes(reader.ReadBytes(16), generation.ToByteArray());
                var id = new Guid(reader.ReadBytes(16));
                var route = new Guid(reader.ReadBytes(16));
                string sid = new SecurityIdentifier(reader.ReadString()).Value;
                byte[] intent = reader.ReadBytes(32);
                var progress = CoordinatorProgress.FromFrame(reader.ReadBytes(CoordinatorProgress.FrameLength));
                DateTimeOffset? dueUtc = null;
                DateTimeOffset? queuedUtc = null;
                DateTimeOffset? admittedUtc = null;
                bool skipped = false;
                if (version == 2)
                {
                    long dueTicks = reader.ReadInt64();
                    long queuedTicks = reader.ReadInt64();
                    long admittedTicks = reader.ReadInt64();
                    byte disposition = reader.ReadByte();
                    RequireScheduledTiming(dueTicks, queuedTicks, admittedTicks, disposition, progress);
                    dueUtc = new DateTimeOffset(dueTicks, TimeSpan.Zero);
                    queuedUtc = new DateTimeOffset(queuedTicks, TimeSpan.Zero);
                    if (!SchedulingEnabled)
                        throw new InvalidDataException("Scheduled records require the confirmed coordinator storage transition.");
                    if (admittedTicks != 0)
                        admittedUtc = new DateTimeOffset(admittedTicks, TimeSpan.Zero);
                    skipped = disposition == 1;
                }
                if (bytes.Position != bytes.Length || id == Guid.Empty || route == Guid.Empty || intent.Length != 32)
                    throw new InvalidDataException("The coordinator record is incomplete.");
                return new CoordinatorRecord(new CoordinatorRequest(id, route, sid, intent, dueUtc), progress,
                    queuedUtc, skipped, admittedUtc);
            }
        }

        private static void RequireScheduledTiming(long dueTicks, long queuedTicks, long admittedTicks,
            byte disposition, CoordinatorProgress progress)
        {
            if (dueTicks <= 0 || dueTicks > ScheduledScanApproval.LatestDueTicks ||
                queuedTicks < dueTicks || queuedTicks > DateTimeOffset.MaxValue.UtcTicks ||
                admittedTicks < 0 || (admittedTicks != 0 &&
                    (admittedTicks < queuedTicks ||
                        admittedTicks >= dueTicks + ScheduledScanApproval.WaitLimit.Ticks)) ||
                disposition > 1 || (disposition == 0 && admittedTicks == 0 &&
                    progress.State != CoordinatorPhase.Preparing) ||
                (disposition == 1 && (admittedTicks != 0 ||
                    progress.State != CoordinatorPhase.Cancelled || progress.DirectoryReadAttempts != 0 ||
                    progress.ResultAvailable || progress.CancellationRequested)))
                throw new InvalidDataException("The scheduled coordinator record has invalid timing or disposition.");
        }

        public void Dispose()
        {
            try
            {
                directory.Dispose();
            }
            finally
            {
                if (lease != null)
                    lease.Dispose();
            }
        }
    }
}
