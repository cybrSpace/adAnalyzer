using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;

namespace ADAnalyzer.Assessment
{
    internal sealed class CheckpointRetentionCursor
    {
        private const int Domain = 0x31524353;
        private const int Format = 1;
        internal const int PayloadSize = 64;
        private const int BindingSize = 32;
        private static readonly CheckpointRetentionCursor Initial = new CheckpointRetentionCursor(0, Guid.Empty);

        internal long Version { get; private set; }
        internal Guid Anchor { get; private set; }

        internal int Slot { get { return (int)(Version & 1); } }

        private CheckpointRetentionCursor(long version, Guid anchor)
        {
            Version = version;
            Anchor = anchor;
        }

        internal static string Name(int slot)
        {
            return slot == 0 ? "retention.cursor.0" : "retention.cursor.1";
        }

        internal static CheckpointRetentionCursor Current(CheckpointRetentionCursor first, CheckpointRetentionCursor second)
        {
            if (first == null || second == null)
                return first ?? second ?? Initial;
            var newest = first.Version > second.Version ? first : second;
            var previous = first.Version > second.Version ? second : first;
            if (previous.Version != newest.Version - 1)
                throw new InvalidDataException("Checkpoint retention cursor versions are not consecutive.");
            return newest;
        }

        internal CheckpointRetentionCursor Advance(Guid anchor)
        {
            if (anchor == Guid.Empty || Version == long.MaxValue)
                throw new InvalidDataException("Checkpoint retention cannot advance its cursor.");
            return new CheckpointRetentionCursor(Version + 1, anchor);
        }

        internal byte[] Encode(byte[] binding)
        {
            if (binding == null || binding.Length != BindingSize || Version <= 0 || Anchor == Guid.Empty)
                throw new InvalidDataException("Checkpoint retention cursor cannot be encoded without an authenticated position.");
            using (var output = new MemoryStream(PayloadSize))
            using (var writer = new BinaryWriter(output))
            {
                writer.Write(Domain);
                writer.Write(Format);
                writer.Write(binding);
                writer.Write(Version);
                writer.Write(Anchor.ToByteArray());
                return output.ToArray();
            }
        }

        internal static CheckpointRetentionCursor Decode(byte[] bytes, byte[] binding, int slot)
        {
            if (bytes == null || bytes.Length != PayloadSize || binding == null || binding.Length != BindingSize)
                throw new InvalidDataException("Checkpoint retention cursor has an invalid length.");
            using (var input = new MemoryStream(bytes, false))
            using (var reader = new BinaryReader(input))
            {
                if (reader.ReadInt32() != Domain || reader.ReadInt32() != Format ||
                    !StructuralComparisons.StructuralEqualityComparer.Equals(reader.ReadBytes(BindingSize), binding))
                    throw new InvalidDataException("Checkpoint retention cursor belongs to another store or format.");
                long version = reader.ReadInt64();
                var anchor = new Guid(reader.ReadBytes(16));
                if (version <= 0 || (version & 1) != slot || anchor == Guid.Empty)
                    throw new InvalidDataException("Checkpoint retention cursor does not belong in its current slot.");
                return new CheckpointRetentionCursor(version, anchor);
            }
        }

        internal bool Matches(CheckpointRetentionCursor other)
        {
            return Version == other.Version && Anchor == other.Anchor;
        }

        internal Guid[] Select(IEnumerable<string> paths, Guid selectedRequest, Guid activeRequest,
            int maximum, Func<bool> canContinue)
        {
            string pivot = CheckpointRetentionTicket.Name(Anchor);
            var batch = new SortedSet<string>(Comparer<string>.Create((left, right) =>
            {
                bool leftWrapped = StringComparer.Ordinal.Compare(left, pivot) <= 0;
                bool rightWrapped = StringComparer.Ordinal.Compare(right, pivot) <= 0;
                if (leftWrapped != rightWrapped)
                    return leftWrapped ? 1 : -1;
                return StringComparer.Ordinal.Compare(left, right);
            }));
            foreach (string path in paths)
            {
                if (!canContinue())
                    return new Guid[0];
                string name = Path.GetFileName(path);
                Guid request;
                if (!CheckpointRetentionTicket.TryReadName(name, out request) ||
                    request == selectedRequest || request == activeRequest)
                    continue;
                if (batch.Add(name) && batch.Count > maximum)
                    batch.Remove(batch.Max);
            }

            var candidates = new Guid[batch.Count];
            int index = 0;
            foreach (string name in batch)
            {
                Guid request;
                CheckpointRetentionTicket.TryReadName(name, out request);
                candidates[index++] = request;
            }
            return candidates;
        }
    }

    internal sealed class CheckpointRetentionCursorStore
    {
        private readonly CheckpointDirectory directory;
        private readonly byte[] binding;
        private readonly CheckpointRetentionCursor[] slots;

        internal CheckpointRetentionCursor Cursor { get; private set; }

        private CheckpointRetentionCursorStore(CheckpointDirectory directory)
        {
            this.directory = directory;
            binding = CheckpointStore.HashCustody(directory);
            slots = new[] { Read(0), Read(1) };
            Cursor = CheckpointRetentionCursor.Current(slots[0], slots[1]);
        }

        internal static CheckpointRetentionCursorStore TryRead(CheckpointDirectory directory)
        {
            try
            {
                var store = new CheckpointRetentionCursorStore(directory);
                return store.Cursor.Version == long.MaxValue ? null : store;
            }
            catch (Exception error)
            {
                if (!IsUnavailable(error))
                    throw;
                return null;
            }
        }

        internal void TryAdvance(Guid anchor, Func<bool> canWrite)
        {
            if (anchor == Guid.Empty || Cursor.Anchor == anchor || !canWrite())
                return;
            var next = Cursor.Advance(anchor);
            var stale = slots[next.Slot];
            string name = CheckpointRetentionCursor.Name(next.Slot);
            try
            {
                if (stale != null && !directory.DiscardAuthenticatedChild(name, input =>
                {
                    var previous = Decode(CheckpointStore.ReadProtected(input, CheckpointRetentionCursor.PayloadSize), next.Slot);
                    if (!stale.Matches(previous))
                        throw new InvalidDataException("The former retention cursor changed before replacement.");
                    if (!canWrite())
                        throw new OperationCanceledException("The checkpoint maintenance cursor observation changed.");
                }))
                    return;

                if (!canWrite())
                    return;
                // Only the older slot was eligible for removal. The current slot survives a lost publish.
                byte[] encoded = next.Encode(binding);
                try
                {
                    CheckpointStore.EnsureProtected(directory, name, encoded, CheckpointRetentionCursor.PayloadSize);
                }
                finally
                {
                    Array.Clear(encoded, 0, encoded.Length);
                }
            }
            catch (Exception error)
            {
                if (!IsUnavailable(error) && !(error is OperationCanceledException))
                    throw;
                // A later sweep rereads both slots. An unconfirmed update never replaces the active slot.
            }
        }

        private CheckpointRetentionCursor Read(int slot)
        {
            byte[] bytes = CheckpointStore.ReadProtected(directory, CheckpointRetentionCursor.Name(slot),
                CheckpointRetentionCursor.PayloadSize);
            return bytes == null ? null : Decode(bytes, slot);
        }

        private CheckpointRetentionCursor Decode(byte[] bytes, int slot)
        {
            try
            {
                return CheckpointRetentionCursor.Decode(bytes, binding, slot);
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
        }

        private static bool IsUnavailable(Exception error)
        {
            return error is IOException || error is InvalidDataException ||
                error is UnauthorizedAccessException || error is CryptographicException;
        }
    }
}
