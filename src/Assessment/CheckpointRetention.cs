using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Globalization;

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

    internal static class CheckpointRetention
    {
        private const int MaximumCandidates = 64;
        private const int MaximumRetirementAttempts = 4;
        private const int MaximumTicketSize = 512;
        private static readonly TimeSpan ClockTolerance = TimeSpan.FromSeconds(1);

        internal static void EnsureTicket(CheckpointDirectory directory, CheckpointRetentionTicket ticket)
        {
            byte[] expected = ticket.Encode(CheckpointStore.HashCustody(directory));
            try
            {
                CheckpointStore.EnsureProtected(directory, CheckpointRetentionTicket.Name(ticket.RequestId), expected,
                    MaximumTicketSize);
            }
            finally
            {
                Array.Clear(expected, 0, expected.Length);
            }
        }

        internal static void RequireTicket(CheckpointDirectory directory, CheckpointRetentionTicket ticket)
        {
            byte[] expected = ticket.Encode(CheckpointStore.HashCustody(directory));
            try
            {
                byte[] actual = CheckpointStore.ReadProtected(directory, CheckpointRetentionTicket.Name(ticket.RequestId),
                    MaximumTicketSize);
                if (actual == null)
                    throw new InvalidOperationException("The checkpoint finish has no confirmed retention record.");
                try
                {
                    if (!StructuralComparisons.StructuralEqualityComparer.Equals(expected, actual))
                        throw new InvalidDataException("The checkpoint finish does not match the protected retention record.");
                }
                finally
                {
                    Array.Clear(actual, 0, actual.Length);
                }
            }
            finally
            {
                Array.Clear(expected, 0, expected.Length);
            }
        }

        internal static bool HasResidualJournal(CheckpointDirectory directory, Guid requestId)
        {
            if (Exists(directory, CheckpointRetentionTicket.Name(requestId)))
                return true;
            for (int revision = 1; revision <= 5; revision++)
            {
                if (Exists(directory, CheckpointRetentionTicket.JournalName(requestId, revision)))
                    return true;
            }
            return false;
        }

        internal static void RequireCompleteOrUnretired(CheckpointDirectory directory, Guid requestId,
            CheckpointProgressRecord progress)
        {
            // The last progress file can be gone while an interrupted retirement still holds the admission.
            if (!progress.FinishedAt.HasValue && Exists(directory, CheckpointRetentionTicket.Name(requestId)))
                throw new InvalidOperationException("The checkpoint is already finished and has outstanding retirement cleanup.");
        }

        internal static void RequireReadable(CheckpointDirectory directory, CheckpointReceipt admission,
            CheckpointProgressStore store, CheckpointProgressRecord progress, byte[] intent, DateTimeOffset observedUtc)
        {
            if (!progress.FinishedAt.HasValue || !CheckpointRetentionTicket.IsDue(progress.FinishedAt.Value, observedUtc))
                return;

            CheckpointRetentionTicket ticket;
            try
            {
                ticket = store.ConfirmRetention(admission, intent, progress);
                RequireTicket(directory, ticket);
            }
            catch (Exception error)
            {
                if (!(error is IOException || error is InvalidDataException || error is UnauthorizedAccessException ||
                    error is CryptographicException || error is InvalidOperationException))
                    throw;

                // Keep existing recovery readback when the completed journal and retention authority cannot be paired.
                return;
            }

            // Only the selected run's authenticated claim extends its recovery access.
            using (var active = CheckpointStore.OpenExisting(directory, CheckpointSession.ActiveFile))
            {
                Guid activeRequest;
                if (active != null && TryGetActiveRequest(directory, active, out activeRequest) &&
                    admission.RequestId == activeRequest)
                    return;
            }
            ticket.RequireUnexpired(observedUtc);
        }

        internal static void Sweep(CheckpointDirectory directory, Guid selectedRequest, Func<DateTimeOffset> readClock,
            Func<bool> cancelled)
        {
            if (cancelled())
                return;
            using (var active = CheckpointStore.OpenExisting(directory, CheckpointSession.ActiveFile))
            {
                Guid activeRequest = Guid.Empty;
                if (active != null && !TryGetActiveRequest(directory, active, out activeRequest))
                    return;

                // A verified active handle remains open without write or delete sharing through the sweep.
                SweepTickets(directory, selectedRequest, activeRequest, new SweepClock(readClock), cancelled,
                    () => active != null ? !active.SafeFileHandle.IsClosed : !Exists(directory, CheckpointSession.ActiveFile));
            }
        }

        private static void SweepTickets(CheckpointDirectory directory, Guid selectedRequest, Guid activeRequest,
            SweepClock clock, Func<bool> cancelled, Func<bool> claimUnchanged)
        {
            directory.RequireOwner();
            var cursor = CheckpointRetentionCursorStore.TryRead(directory);
            if (cursor == null)
                return;
            var candidates = cursor.Cursor.Select(Directory.EnumerateFiles(directory.Root, "*.retention",
                SearchOption.TopDirectoryOnly), selectedRequest, activeRequest, MaximumCandidates,
                () => !cancelled() && clock.IsCurrent());

            Guid lastExamined = Guid.Empty;
            int attempted = 0;
            foreach (Guid requestId in candidates)
            {
                if (attempted >= MaximumRetirementAttempts || cancelled() || !clock.IsCurrent() || !claimUnchanged())
                    break;
                bool ticketDue = false;
                try
                {
                    TryRetire(directory, requestId, clock, cancelled, claimUnchanged, out ticketDue);
                }
                catch (IOException)
                {
                    // Keep the ticket for a later opportunity. A damaged or busy retired run does not own new work.
                }
                catch (UnauthorizedAccessException)
                {
                    // A child outside the store's proven custody is never removed.
                }
                catch (InvalidDataException)
                {
                    // A structurally invalid ticket or changed digest leaves the journal in place.
                }
                catch (CryptographicException)
                {
                    // A different protection identity or invalid authenticated payload cannot authorize removal.
                }
                finally
                {
                    if (ticketDue)
                        attempted++;
                }
                lastExamined = requestId;
            }
            cursor.TryAdvance(lastExamined, () => !cancelled() && clock.IsCurrent() && claimUnchanged());
            directory.RequireOwner();
        }

        private static void TryRetire(CheckpointDirectory directory, Guid requestId, SweepClock clock,
            Func<bool> cancelled, Func<bool> claimUnchanged, out bool ticketDue)
        {
            bool eligible = false;
            string name = CheckpointRetentionTicket.Name(requestId);
            try
            {
                directory.DiscardAuthenticatedChild(name, input =>
                {
                    byte[] clear = CheckpointStore.ReadProtected(input, MaximumTicketSize);
                    CheckpointRetentionTicket ticket;
                    try
                    {
                        ticket = CheckpointRetentionTicket.Decode(clear, CheckpointStore.HashCustody(directory), requestId);
                    }
                    finally
                    {
                        Array.Clear(clear, 0, clear.Length);
                    }

                    if (cancelled() || !clock.IsEligible(ticket) || !claimUnchanged())
                        throw new OperationCanceledException("The checkpoint retention ticket is not yet eligible.");
                    eligible = true;
                    ticket.RemoveJournal(
                        file => CheckpointStore.OpenExisting(directory, file),
                        (file, authenticate) => directory.DiscardAuthenticatedChild(file, owned => authenticate(owned)),
                        () => !cancelled() && clock.IsEligible(ticket) && claimUnchanged());
                    for (int index = 0; index < 6; index++)
                    {
                        if (Exists(directory, CheckpointRetentionTicket.JournalName(requestId, index)))
                            throw new IOException("Checkpoint retirement did not confirm removal of its journal.");
                    }
                    if (cancelled() || !clock.IsEligible(ticket) || !claimUnchanged())
                        throw new OperationCanceledException("The checkpoint retirement observation changed.");
                });
            }
            catch (OperationCanceledException)
            {
                // Too young, an unsafe clock observation, or an interrupted pass leaves the receipt in place.
            }
            finally
            {
                ticketDue = eligible;
            }
        }

        private static bool TryGetActiveRequest(CheckpointDirectory directory, FileStream active, out Guid requestId)
        {
            requestId = Guid.Empty;
            byte[] clear = null;
            byte[] intent = null;
            try
            {
                clear = CheckpointStore.ReadProtected(active, 1024);
                Guid request;
                Guid run;
                if (!CheckpointActiveClaim.TryDecode(clear, directory.OwnerSid, directory.StoreId, out request, out run, out intent))
                    return false;
                var admission = CheckpointStore.Read(directory, CheckpointRetentionTicket.JournalName(request, 0),
                    request, intent, bindMachine: true);
                if (admission == null || admission.RunId != run)
                    return false;
                requestId = request;
                return true;
            }
            catch (IOException)
            {
                return false;
            }
            catch (InvalidDataException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }
            catch (CryptographicException)
            {
                return false;
            }
            catch (InvalidOperationException)
            {
                // An admission with a different intent does not qualify the active claim.
                return false;
            }
            finally
            {
                if (intent != null)
                    Array.Clear(intent, 0, intent.Length);
                if (clear != null)
                    Array.Clear(clear, 0, clear.Length);
            }
        }

        private static bool Exists(CheckpointDirectory directory, string name)
        {
            using (var stream = CheckpointStore.OpenExisting(directory, name))
                return stream != null;
        }

        private sealed class SweepClock
        {
            private readonly Func<DateTimeOffset> readClock;
            private readonly Stopwatch elapsed;
            private readonly DateTimeOffset started;
            private readonly TimeSpan startBefore;
            private readonly TimeSpan startAfter;
            private DateTimeOffset last;
            private bool refused;

            internal SweepClock(Func<DateTimeOffset> readClock)
            {
                this.readClock = readClock;
                refused = !Stopwatch.IsHighResolution;
                elapsed = Stopwatch.StartNew();
                startBefore = elapsed.Elapsed;
                started = last = readClock();
                startAfter = elapsed.Elapsed;
            }

            internal bool IsCurrent()
            {
                var before = elapsed.Elapsed;
                var now = readClock();
                var after = elapsed.Elapsed;
                var wallElapsed = now - started;
                refused = refused || started.Offset != TimeSpan.Zero || now.Offset != TimeSpan.Zero || now < last ||
                    wallElapsed < before - startAfter - ClockTolerance ||
                    wallElapsed > after - startBefore + ClockTolerance;
                last = now;
                return !refused;
            }

            internal bool IsEligible(CheckpointRetentionTicket ticket)
            {
                return IsCurrent() && ticket.IsEligible(started, last);
            }
        }
    }

    internal sealed class CheckpointRetentionTicket
    {
        private const int Domain = 0x31545243;
        private const int Version = 1;
        private const int DigestSize = 32;
        private const int RecordCount = 6;
        private const int TicketSize = 4 + 4 + DigestSize + 16 + 16 + 8 + RecordCount * DigestSize;
        private const int MaximumRecordSize = 8192;
        private static readonly TimeSpan Retention = TimeSpan.FromDays(30);
        private readonly byte[][] fingerprints;

        internal Guid RequestId { get; private set; }
        internal Guid RunId { get; private set; }
        internal DateTimeOffset FinishedUtc { get; private set; }

        // Call only after reading back the finished journal and authenticating each digest on that file's held handle.
        internal CheckpointRetentionTicket(Guid requestId, Guid runId, DateTimeOffset finishedUtc, byte[][] digests)
        {
            if (requestId == Guid.Empty || runId == Guid.Empty || finishedUtc.Offset != TimeSpan.Zero ||
                finishedUtc == DateTimeOffset.MinValue || digests == null || digests.Length != RecordCount)
                throw new ArgumentException("Select one confirmed finished checkpoint and its exact journal records.");
            RequestId = requestId;
            RunId = runId;
            FinishedUtc = finishedUtc;
            fingerprints = new byte[RecordCount][];
            for (int index = 0; index < RecordCount; index++)
            {
                if (digests[index] == null || digests[index].Length != DigestSize)
                    throw new ArgumentException("The checkpoint retirement record requires all six journal digests.");
                fingerprints[index] = (byte[])digests[index].Clone();
            }
        }

        internal static string Name(Guid requestId)
        {
            return requestId.ToString("N") + ".retention";
        }

        internal static bool TryReadName(string name, out Guid requestId)
        {
            requestId = Guid.Empty;
            Guid candidate;
            if (name == null || name.Length != 42 || !Guid.TryParseExact(name.Substring(0, 32), "N", out candidate) ||
                candidate == Guid.Empty || !StringComparer.Ordinal.Equals(name, Name(candidate)))
                return false;

            requestId = candidate;
            return true;
        }

        internal static string JournalName(Guid requestId, int index)
        {
            if (requestId == Guid.Empty || index < 0 || index >= RecordCount)
                throw new ArgumentException("Select one exact checkpoint journal record.");
            string prefix = requestId.ToString("N");
            return index == 0 ? prefix + ".scan" :
                prefix + "." + index.ToString(CultureInfo.InvariantCulture) + ".progress";
        }

        internal byte[] Encode(byte[] custodyBinding)
        {
            if (custodyBinding == null || custodyBinding.Length != DigestSize)
                throw new ArgumentException("The retention ticket requires an authenticated checkpoint store.");
            using (var stream = new MemoryStream(TicketSize))
            using (var writer = new BinaryWriter(stream))
            {
                writer.Write(Domain);
                writer.Write(Version);
                writer.Write(custodyBinding);
                writer.Write(RequestId.ToByteArray());
                writer.Write(RunId.ToByteArray());
                writer.Write(FinishedUtc.UtcTicks);
                foreach (byte[] digest in fingerprints)
                    writer.Write(digest);
                return stream.ToArray();
            }
        }

        // The caller must first unprotect the bytes read from the exact held ticket under the checkpoint identity.
        internal static CheckpointRetentionTicket Decode(byte[] payload, byte[] custodyBinding, Guid expectedRequest)
        {
            if (payload == null || payload.Length != TicketSize || custodyBinding == null ||
                custodyBinding.Length != DigestSize || expectedRequest == Guid.Empty)
                throw new InvalidDataException("The checkpoint retention ticket has an invalid shape.");
            using (var stream = new MemoryStream(payload, false))
            using (var reader = new BinaryReader(stream))
            {
                if (reader.ReadInt32() != Domain || reader.ReadInt32() != Version ||
                    !Same(reader.ReadBytes(DigestSize), custodyBinding))
                    throw new InvalidDataException("The retention ticket belongs to a different checkpoint store or format.");
                var request = new Guid(reader.ReadBytes(16));
                var run = new Guid(reader.ReadBytes(16));
                long finished = reader.ReadInt64();
                if (request != expectedRequest || run == Guid.Empty || finished <= 0 ||
                    finished > DateTimeOffset.MaxValue.UtcTicks)
                    throw new InvalidDataException("The retention ticket does not identify one finished checkpoint.");
                var digests = new byte[RecordCount][];
                for (int index = 0; index < RecordCount; index++)
                    digests[index] = reader.ReadBytes(DigestSize);

                return new CheckpointRetentionTicket(request, run,
                    new DateTimeOffset(finished, TimeSpan.Zero), digests);
            }
        }

        internal bool IsEligible(DateTimeOffset sweepStartedUtc, DateTimeOffset observedUtc)
        {
            return observedUtc.Offset == TimeSpan.Zero && observedUtc >= sweepStartedUtc &&
                IsDue(FinishedUtc, sweepStartedUtc);
        }

        internal static bool IsDue(DateTimeOffset finishedUtc, DateTimeOffset observedUtc)
        {
            return finishedUtc.Offset == TimeSpan.Zero && observedUtc.Offset == TimeSpan.Zero &&
                observedUtc >= finishedUtc && observedUtc - finishedUtc >= Retention;
        }

        internal void RequireUnexpired(DateTimeOffset observedUtc)
        {
            if (IsDue(FinishedUtc, observedUtc))
                throw new InvalidOperationException("The finished checkpoint retention period has expired.");
        }

        // The caller holds the store lease and ticket. Discard must authenticate and delete through the same child handle.
        internal void RemoveJournal(Func<string, Stream> openExisting, Action<string, Action<Stream>> discard,
            Func<bool> retirementStillAllowed)
        {
            // A changed child stops the sweep before the first removal. Missing children can be prior committed removals.
            for (int index = 0; index < RecordCount; index++)
            {
                RequireRetirement(retirementStillAllowed);
                using (var input = openExisting(JournalName(RequestId, index)))
                {
                    if (input != null)
                        RequireDigest(input, index);
                }
            }

            // Retain the admission until every progress record was processed. Remove the ticket last outside this method.
            for (int ordinal = 1; ordinal <= RecordCount; ordinal++)
            {
                RequireRetirement(retirementStillAllowed);
                int index = ordinal % RecordCount;
                discard(JournalName(RequestId, index), input =>
                {
                    RequireDigest(input, index);
                    RequireRetirement(retirementStillAllowed);
                });
            }
            RequireRetirement(retirementStillAllowed);
        }

        private static void RequireRetirement(Func<bool> retirementStillAllowed)
        {
            if (!retirementStillAllowed())
                throw new OperationCanceledException("The checkpoint retirement observation is no longer eligible.");
        }

        private void RequireDigest(Stream input, int index)
        {
            if (!input.CanRead || !input.CanSeek || input.Position != 0 ||
                input.Length <= 0 || input.Length > MaximumRecordSize)
                throw new InvalidDataException("A checkpoint retirement record has an unsupported length.");
            using (var hash = SHA256.Create())
            {
                if (!Same(hash.ComputeHash(input), fingerprints[index]))
                    throw new InvalidDataException("A checkpoint retirement record no longer identifies the settled journal.");
            }
        }

        private static bool Same(byte[] left, byte[] right)
        {
            return StructuralComparisons.StructuralEqualityComparer.Equals(left, right);
        }
    }
}
