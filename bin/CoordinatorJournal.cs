using System;
using System.Collections;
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

        internal CoordinatorRequest(Guid id, Guid route, string operatorSid, byte[] intent)
        {
            Id = id;
            Route = route;
            OperatorSid = operatorSid;
            Intent = intent;
        }

        internal bool Matches(CoordinatorRequest other)
        {
            return Id == other.Id && Route == other.Route && OperatorSid == other.OperatorSid &&
                StructuralComparisons.StructuralEqualityComparer.Equals(Intent, other.Intent);
        }
    }

    internal sealed class CoordinatorRecord
    {
        internal readonly CoordinatorRequest Request;
        internal readonly CoordinatorProgress Progress;

        internal CoordinatorRecord(CoordinatorRequest request, CoordinatorProgress progress)
        {
            Request = request;
            Progress = progress;
        }
    }

    internal sealed class CoordinatorJournal : IDisposable
    {
        private const string Seal = "coordinator.ready";
        private const string Active = "coordinator.active";
        private const int MaximumRecord = 512;
        // Bound both retained histories and startup enumeration. Old IDs never become new work.
        private const int MaximumReceipts = 16384;
        private static readonly Encoding Utf8 = new UTF8Encoding(false, true);
        private readonly CheckpointDirectory directory;
        private readonly SafeFileHandle lease;
        private readonly byte[] custody;
        private int receipts;

        internal CoordinatorRecord Outstanding { get; private set; }

        internal static void Initialize(CheckpointProfile profile)
        {
            using (var directory = profile.OpenCoordinatorRoot())
            using (var lease = Acquire(directory))
            {
                byte[] expected = SealBytes(directory);
                byte[] current = CheckpointStore.ReadProtected(directory, Seal, MaximumRecord);
                if (current != null)
                {
                    RequireBytes(current, expected);
                    return;
                }

                foreach (string entry in Directory.EnumerateFileSystemEntries(directory.Root))
                {
                    if (Path.GetFileName(entry) != "scan.lease")
                        throw new IOException("An existing coordinator journal cannot be initialized again.");
                }
                CheckpointStore.EnsureProtected(directory, Seal, expected, MaximumRecord);
            }
        }

        internal CoordinatorJournal(CheckpointProfile profile)
        {
            directory = profile.OpenCoordinatorRoot();
            try
            {
                lease = Acquire(directory);
                custody = CheckpointStore.HashCustody(directory);
                RequireBytes(CheckpointStore.ReadProtected(directory, Seal, MaximumRecord), SealBytes(directory));
                foreach (string entry in Directory.EnumerateFiles(directory.Root, "complete-*.receipt"))
                {
                    if (++receipts > MaximumReceipts)
                        throw new IOException("The coordinator receipt journal exceeds its size limit.");
                }
                Outstanding = Read(Active);
                if (Outstanding != null)
                {
                    if (Outstanding.Progress.State != CoordinatorPhase.Preparing)
                        throw new InvalidDataException("The active coordinator record is not a reservation.");
                    var completed = FindCompleted(Outstanding.Request.Id);
                    if (completed != null)
                    {
                        if (!Outstanding.Request.Matches(completed.Request))
                            throw new InvalidDataException("The coordinator receipt does not match the active reservation.");
                        ClearActive(Outstanding);
                        Outstanding = null;
                    }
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

        private static byte[] SealBytes(CheckpointDirectory directory)
        {
            return Utf8.GetBytes("ADAnalyzer.ScanCoordinator.v1|" + directory.OwnerSid + "|" + directory.StoreId);
        }

        internal CoordinatorRecord FindCompleted(Guid id)
        {
            var record = Read(ReceiptName(id));
            if (record != null && (record.Request.Id != id || !record.Progress.Settled))
                throw new InvalidDataException("The coordinator terminal receipt has an invalid binding.");
            return record;
        }

        internal bool HasReceiptCapacity { get { return receipts < MaximumReceipts; } }

        internal void Reserve(CoordinatorRequest request)
        {
            if (Outstanding != null || !HasReceiptCapacity)
                throw new InvalidOperationException("The coordinator cannot admit another operation.");
            var record = new CoordinatorRecord(request, new CoordinatorProgress(CoordinatorPhase.Preparing));
            CheckpointStore.EnsureProtected(directory, Active, Encode(record), MaximumRecord);
            Outstanding = record;
        }

        internal void Complete(CoordinatorProgress progress)
        {
            if (Outstanding == null || !progress.Settled)
                throw new InvalidOperationException("The coordinator has no confirmed terminal work.");
            var receipt = new CoordinatorRecord(Outstanding.Request, progress);
            CheckpointStore.EnsureProtected(directory, ReceiptName(receipt.Request.Id), Encode(receipt), MaximumRecord);
            ++receipts;
            ClearActive(Outstanding);
            Outstanding = null;
        }

        private void ClearActive(CoordinatorRecord record)
        {
            var expected = Encode(record);
            if (!directory.DiscardAuthenticatedChild(Active,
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
                writer.Write((byte)1);
                writer.Write(custody);
                writer.Write(record.Request.Id.ToByteArray());
                writer.Write(record.Request.Route.ToByteArray());
                writer.Write(record.Request.OperatorSid);
                writer.Write(record.Request.Intent);
                writer.Write(record.Progress.ToFrame());
                return bytes.ToArray();
            }
        }

        private CoordinatorRecord Read(string name)
        {
            byte[] clear = CheckpointStore.ReadProtected(directory, name, MaximumRecord);
            if (clear == null)
                return null;
            using (var bytes = new MemoryStream(clear, false))
            using (var reader = new BinaryReader(bytes, Utf8))
            {
                if (reader.ReadByte() != 1)
                    throw new InvalidDataException("The coordinator record version is unsupported.");
                RequireBytes(reader.ReadBytes(custody.Length), custody);
                var id = new Guid(reader.ReadBytes(16));
                var route = new Guid(reader.ReadBytes(16));
                string sid = new SecurityIdentifier(reader.ReadString()).Value;
                byte[] intent = reader.ReadBytes(32);
                var progress = CoordinatorProgress.FromFrame(reader.ReadBytes(CoordinatorProgress.FrameLength));
                if (bytes.Position != bytes.Length || id == Guid.Empty || route == Guid.Empty || intent.Length != 32)
                    throw new InvalidDataException("The coordinator record is incomplete.");
                return new CoordinatorRecord(new CoordinatorRequest(id, route, sid, intent), progress);
            }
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
