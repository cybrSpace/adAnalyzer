using Microsoft.Win32.SafeHandles;
using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace ADAnalyzer.Assessment
{
    public sealed class CheckpointReceipt
    {
        public Guid RequestId { get; private set; }
        public Guid RunId { get; private set; }
        public DateTimeOffset CreatedAt { get; private set; }
        public string State { get { return "Admitted"; } }

        internal CheckpointReceipt(Guid requestId, Guid runId, DateTimeOffset createdAt)
        {
            RequestId = requestId;
            RunId = runId;
            CreatedAt = createdAt;
        }
    }

    internal static class CheckpointStore
    {
        private const int FormatVersion = 1;
        private const int RecordSize = 108;
        private const int MaximumProtectedSize = 8192;
        private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);

        internal static CheckpointReceipt Admit(CheckpointProfile profile, Plan plan, Guid requestId)
        {
            byte[] intent = Fingerprint(plan);
            string fileName = requestId.ToString("N") + ".checkpoint";
            using (var directory = profile.Open())
                return Admit(directory, fileName, requestId, intent);
        }

        internal static CheckpointReceipt Admit(CheckpointDirectory directory, string fileName,
            Guid requestId, byte[] intent, bool bindMachine = false)
        {
            var existing = Read(directory, fileName, requestId, intent, bindMachine);
            if (existing != null)
                return existing;

            var proposed = new CheckpointReceipt(requestId, Guid.NewGuid(), DateTimeOffset.UtcNow);
            byte[] clear = Encode(directory, proposed, intent);
            byte[] ciphertext;
            try
            {
                ciphertext = Protect(clear, bindMachine);
            }
            finally
            {
                Array.Clear(clear, 0, clear.Length);
            }

            try
            {
                Publish(directory, fileName, ciphertext);
            }
            catch (IOException commitError)
            {
                // A missing acknowledgement does not make another admission safe.
                try
                {
                    existing = Read(directory, fileName, requestId, intent, bindMachine);
                }
                catch (Exception readError)
                {
                    throw new IOException("Checkpoint admission could not be reconciled.",
                        new AggregateException(commitError, readError));
                }
                if (existing == null)
                    throw;
                return existing;
            }

            // Read the authoritative file even when another invocation won the same request key.
            existing = Read(directory, fileName, requestId, intent, bindMachine);
            if (existing == null)
                throw new IOException("Checkpoint admission could not be confirmed.");
            return existing;
        }

        private static void Publish(CheckpointDirectory directory, string fileName, byte[] ciphertext)
        {
            string stageName = Guid.NewGuid().ToString("N") + ".stage";
            using (var stage = directory.OpenChild(stageName, FileMode.CreateNew, FileAccess.Write))
            {
                try
                {
                    stage.Write(ciphertext, 0, ciphertext.Length);
                    stage.Flush(true);
                    directory.RequireOwner();
                }
                catch (Exception error)
                {
                    try
                    {
                        directory.DiscardChild(stage);
                    }
                    catch (Exception cleanup)
                    {
                        throw new IOException("Checkpoint staging and cleanup failed.", new AggregateException(error, cleanup));
                    }
                    throw;
                }

                // A false return means the destination already existed and the stage never moved.
                // An exception leaves the stage alone until its committed disposition can be checked.
                if (!directory.CommitChild(stage, fileName))
                    directory.DiscardChild(stage);
            }
        }

        internal static CheckpointReceipt Read(CheckpointDirectory directory, string fileName,
            Guid requestId, byte[] intent, bool bindMachine = false)
        {
            byte[] fingerprint;
            return Read(directory, fileName, requestId, intent, bindMachine, false, out fingerprint);
        }

        internal static CheckpointReceipt ReadRetentionAdmission(CheckpointDirectory directory, string fileName,
            Guid requestId, byte[] intent, out byte[] fingerprint)
        {
            return Read(directory, fileName, requestId, intent, true, true, out fingerprint);
        }

        private static CheckpointReceipt Read(CheckpointDirectory directory, string fileName,
            Guid requestId, byte[] intent, bool bindMachine, bool captureFingerprint, out byte[] fingerprint)
        {
            byte[] clear = ReadProtected(directory, fileName, RecordSize, bindMachine, captureFingerprint, out fingerprint);
            if (clear == null)
                return null;
            try
            {
                return Decode(clear, directory, requestId, intent);
            }
            finally
            {
                Array.Clear(clear, 0, clear.Length);
            }
        }

        internal static void EnsureProtected(CheckpointDirectory directory, string fileName,
            byte[] expected, int maximumOutput)
        {
            byte[] current = ReadProtected(directory, fileName, maximumOutput);
            if (current != null)
            {
                RequireProtectedRecord(expected, current);
                return;
            }

            IOException publishError = null;
            try
            {
                PublishProtected(directory, fileName, expected);
            }
            catch (IOException error)
            {
                publishError = error;
            }
            try
            {
                current = ReadProtected(directory, fileName, maximumOutput);
                if (current == null)
                    throw new IOException("The protected checkpoint record was not confirmed.", publishError);
                RequireProtectedRecord(expected, current);
            }
            catch (Exception error)
            {
                if (publishError != null && !ReferenceEquals(error.InnerException, publishError))
                    throw new IOException("The protected checkpoint record could not be reconciled.",
                        new AggregateException(publishError, error));
                throw;
            }
        }

        private static void RequireProtectedRecord(byte[] expected, byte[] actual)
        {
            try
            {
                if (!StructuralComparisons.StructuralEqualityComparer.Equals(expected, actual))
                    throw new InvalidDataException("The protected checkpoint record describes different work.");
            }
            finally
            {
                Array.Clear(actual, 0, actual.Length);
            }
        }

        internal static void PublishProtected(CheckpointDirectory directory, string fileName, byte[] clear)
        {
            Publish(directory, fileName, Protect(clear, true));
        }

        private static byte[] Protect(byte[] clear, bool bindMachine)
        {
            byte[] userProtected = UserDataProtection.Transform(clear, false, MaximumProtectedSize);
            if (!bindMachine)
                return userProtected;

            // The outer scope binds roaming Windows identities to this host.
            try
            {
                return UserDataProtection.Transform(userProtected, false, MaximumProtectedSize, localMachine: true);
            }
            finally
            {
                Array.Clear(userProtected, 0, userProtected.Length);
            }
        }

        internal static FileStream OpenExisting(CheckpointDirectory directory, string fileName)
        {
            directory.RequireOwner();
            try
            {
                return directory.OpenChild(fileName, FileMode.Open, FileAccess.Read);
            }
            catch (FileNotFoundException)
            {
                return null;
            }
        }

        internal static byte[] ReadProtected(CheckpointDirectory directory, string fileName, int maximumOutput,
            bool bindMachine = true)
        {
            byte[] fingerprint;
            return ReadProtected(directory, fileName, maximumOutput, bindMachine, false, out fingerprint);
        }

        internal static byte[] ReadRetentionRecord(CheckpointDirectory directory, string fileName, int maximumOutput,
            out byte[] fingerprint)
        {
            return ReadProtected(directory, fileName, maximumOutput, true, true, out fingerprint);
        }

        private static byte[] ReadProtected(CheckpointDirectory directory, string fileName, int maximumOutput,
            bool bindMachine, bool captureFingerprint, out byte[] fingerprint)
        {
            fingerprint = null;
            using (var input = OpenExisting(directory, fileName))
                return input == null ? null : ReadProtected(input, maximumOutput, bindMachine, captureFingerprint, out fingerprint);
        }

        internal static byte[] ReadProtected(FileStream input, int maximumOutput, bool bindMachine = true)
        {
            byte[] fingerprint;
            return ReadProtected(input, maximumOutput, bindMachine, false, out fingerprint);
        }

        private static byte[] ReadProtected(FileStream input, int maximumOutput, bool bindMachine,
            bool captureFingerprint, out byte[] fingerprint)
        {
            fingerprint = null;
            long length = input.Length;
            if (length <= 0 || length > MaximumProtectedSize)
                throw new InvalidDataException("The stored checkpoint has an unsupported length.");
            byte[] ciphertext = new byte[(int)length];
            int position = 0;
            while (position < ciphertext.Length)
            {
                int amount = input.Read(ciphertext, position, ciphertext.Length - position);
                if (amount == 0)
                    throw new EndOfStreamException("The stored checkpoint ended unexpectedly.");
                position += amount;
            }

            // The caller credits this fingerprint only after authenticating the decoded record and its lineage.
            if (captureFingerprint)
            {
                using (var digest = SHA256.Create())
                    fingerprint = digest.ComputeHash(ciphertext);
            }
            if (!bindMachine)
                return UserDataProtection.Transform(ciphertext, true, maximumOutput);
            byte[] userProtected = UserDataProtection.Transform(ciphertext, true, MaximumProtectedSize);
            try
            {
                return UserDataProtection.Transform(userProtected, true, maximumOutput);
            }
            finally
            {
                Array.Clear(userProtected, 0, userProtected.Length);
            }
        }

        private static byte[] Encode(CheckpointDirectory directory, CheckpointReceipt receipt, byte[] intent)
        {
            using (var output = new MemoryStream())
            {
                using (var writer = new BinaryWriter(output, StrictUtf8, true))
                {
                    writer.Write(FormatVersion);
                    writer.Write(HashCustody(directory));
                    writer.Write(receipt.RequestId.ToByteArray());
                    writer.Write(receipt.RunId.ToByteArray());
                    writer.Write(receipt.CreatedAt.UtcTicks);
                    writer.Write(intent);
                }
                return output.ToArray();
            }
        }

        private static CheckpointReceipt Decode(byte[] bytes, CheckpointDirectory directory, Guid requestId, byte[] intent)
        {
            if (bytes.Length != RecordSize)
                throw new InvalidDataException("The stored checkpoint has an invalid record length.");
            using (var stream = new MemoryStream(bytes, false))
            using (var reader = new BinaryReader(stream, StrictUtf8))
            {
                if (reader.ReadInt32() != FormatVersion)
                    throw new InvalidDataException("The stored checkpoint version is unsupported.");
                if (!StructuralComparisons.StructuralEqualityComparer.Equals(reader.ReadBytes(32), HashCustody(directory)))
                    throw new UnauthorizedAccessException("The checkpoint belongs to a different Windows identity or local store.");
                var recordedRequest = new Guid(reader.ReadBytes(16));
                var runId = new Guid(reader.ReadBytes(16));
                long created = reader.ReadInt64();
                byte[] recordedIntent = reader.ReadBytes(intent.Length);
                if (recordedRequest != requestId || runId == Guid.Empty || created <= 0 ||
                    created > DateTimeOffset.MaxValue.UtcTicks || stream.Position != stream.Length ||
                    recordedIntent.Length != intent.Length)
                    throw new InvalidDataException("The stored checkpoint has an invalid admission record.");
                if (!StructuralComparisons.StructuralEqualityComparer.Equals(recordedIntent, intent))
                    throw new InvalidOperationException("The request key belongs to a different assessment intent.");
                return new CheckpointReceipt(requestId, runId, new DateTimeOffset(created, TimeSpan.Zero));
            }
        }

        internal static byte[] HashCustody(CheckpointDirectory directory)
        {
            using (var sha256 = SHA256.Create())
                return sha256.ComputeHash(StrictUtf8.GetBytes(directory.OwnerSid + "|" + directory.StoreId));
        }

        internal static byte[] Fingerprint(Plan plan)
        {
            var profile = plan.Profile;
            using (var data = new MemoryStream())
            {
                using (var writer = new BinaryWriter(data, StrictUtf8, true))
                {
                    writer.Write(FormatVersion);
                    writer.Write(profile.ProfileId);
                    writer.Write(profile.CheckId);
                    writer.Write(profile.RuleId);
                    writer.Write(profile.DirectoryAuthority);
                    writer.Write(profile.SourceId);
                    writer.Write(profile.Server);
                    writer.Write(profile.NamingContext);
                    writer.Write(profile.ReaderViewId);
                    writer.Write(profile.ReaderIdentity);
                    writer.Write(profile.ScopeId);
                    writer.Write(profile.SearchBase);
                    writer.Write(profile.AllowPasswordNeverExpires);
                    writer.Write((plan.SubjectGuid ?? Guid.Empty).ToByteArray());
                    WriteRequest(writer, plan.IdentityRequest);
                    WriteRequest(writer, plan.UserRequest);
                }
                using (var sha256 = SHA256.Create())
                    return sha256.ComputeHash(data.GetBuffer(), 0, (int)data.Length);
            }
        }

        private static void WriteRequest(BinaryWriter writer, DirectoryRequest request)
        {
            writer.Write(request.Operation);
            writer.Write(request.SearchScope ?? "");
            writer.Write(request.PopulationFilter ?? "");
            writer.Write(request.PageSize);
            writer.Write(request.Properties.Count);
            foreach (string property in request.Properties)
                writer.Write(property);
        }
    }

    internal static class UserDataProtection
    {
        private const uint ForbidPrompt = 1;
        private const uint LocalMachine = 4;

        [StructLayout(LayoutKind.Sequential)]
        private struct DataBlob
        {
            internal int Length;
            internal IntPtr Data;
        }

        [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptProtectData(ref DataBlob input, IntPtr description, IntPtr entropy,
            IntPtr reserved, IntPtr prompt, uint flags, out DataBlob output);

        [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptUnprotectData(ref DataBlob input, IntPtr description, IntPtr entropy,
            IntPtr reserved, IntPtr prompt, uint flags, out DataBlob output);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr memory);

        internal static byte[] Transform(byte[] bytes, bool unprotect, int maximumOutput, bool localMachine = false)
        {
            var pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            var output = new DataBlob();
            try
            {
                var input = new DataBlob { Length = bytes.Length, Data = pin.AddrOfPinnedObject() };
                bool success = unprotect
                    ? CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, ForbidPrompt, out output)
                    : CryptProtectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                        localMachine ? ForbidPrompt | LocalMachine : ForbidPrompt, out output);
                if (!success)
                    throw new CryptographicException("Windows could not protect or open this checkpoint.",
                        new Win32Exception(Marshal.GetLastWin32Error()));
                if (output.Length <= 0 || output.Length > maximumOutput || output.Data == IntPtr.Zero)
                    throw new InvalidDataException("The Windows checkpoint data has an unsupported length.");
                byte[] result = new byte[output.Length];
                Marshal.Copy(output.Data, result, 0, result.Length);
                return result;
            }
            finally
            {
                if (output.Data != IntPtr.Zero)
                {
                    if (unprotect && output.Length > 0 && output.Length <= maximumOutput)
                        Marshal.Copy(new byte[output.Length], 0, output.Data, output.Length);
                    LocalFree(output.Data);
                }
                pin.Free();
            }
        }
    }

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

    public sealed class CheckpointScanPlan
    {
        private readonly Plan[] subjects;
        private readonly DirectoryReadApproval[] approvals;

        public ReadOnlyCollection<DirectoryRequest> Requests { get; private set; }
        internal object Owner { get; private set; }
        internal Guid Cohort { get; private set; }
        internal bool IsExpiry { get { return Cohort != Guid.Empty; } }

        // The existing ordered subject fingerprints bind both exact selectors and their settings.
        internal void WriteEvidenceBinding(BinaryWriter output)
        {
            if (IsExpiry)
            {
                output.Write(SavedAccountEvidence.PasswordExpiryRuleVersion);
                output.Write(Cohort.ToByteArray());
            }
        }

        internal CheckpointScanPlan(object owner, Profile first, Profile second,
            DirectoryReadApproval firstApproval, DirectoryReadApproval secondApproval)
        {
            if (firstApproval != null)
                Cohort = firstApproval.Cohort;
            if (IsExpiry)
            {
                if (first == null || second == null || secondApproval == null ||
                    secondApproval.Cohort != Cohort || firstApproval.CheckpointSubject == secondApproval.CheckpointSubject ||
                    !first.Matches(second))
                    throw new ArgumentException("Select two distinct expiry subjects under one approved profile and cohort.");
            }
            else if (first == null || second == null ||
                !first.AccountRule.IsDisabledState || !second.AccountRule.IsDisabledState ||
                !first.SubjectGuid.HasValue || !second.SubjectGuid.HasValue ||
                first.SubjectGuid == second.SubjectGuid)
                throw new ArgumentException("Select two distinct named account subjects for the disabled-state checkpoint.");
            if (first.DirectoryAuthority != second.DirectoryAuthority || first.SourceId != second.SourceId ||
                first.Server != second.Server || first.NamingContext != second.NamingContext ||
                first.ScopeId != second.ScopeId || first.SearchBase != second.SearchBase ||
                first.ReaderViewId != second.ReaderViewId || first.ReaderIdentity != second.ReaderIdentity)
                throw new ArgumentException("Checkpoint subjects must use one exact source, scope and reader view.");
            if (firstApproval == null)
                throw new ArgumentNullException("firstApproval");
            if (secondApproval == null)
                throw new ArgumentNullException("secondApproval");

            Owner = owner;
            approvals = new[] { firstApproval, secondApproval };
            subjects = new[] { Select(first, firstApproval), Select(second, secondApproval) };
            Requests = Plan.Freeze(new[] { subjects[0].UserRequest, subjects[1].UserRequest });
        }

        private Plan Select(Profile profile, DirectoryReadApproval approval)
        {
            if (!IsExpiry)
            {
                approval.Validate(profile);
                return new Plan(profile, Owner, authorizedRead: true);
            }

            var plan = new Plan(profile, Owner, approval.CheckpointSubject, authorizedRead: true);
            if (!approval.MatchesCheckpoint(plan))
                throw new ArgumentException("The checkpoint approval does not match this expiry profile.", "approval");
            return plan;
        }

        internal Plan Subject(int index)
        {
            return subjects[index];
        }

        internal DirectoryReadApproval Approval(int index)
        {
            return approvals[index];
        }

        internal void RequireCurrentApproval(int index, DateTimeOffset now)
        {
            if (!approvals[index].Window.Contains(now))
                throw new InvalidOperationException("The checkpoint subject does not have a current read approval.");
        }
    }

    // Retains a normalized result and its evidence identity across restart.
    public sealed class CheckpointWorkReceipt
    {
        public int Index { get; private set; }
        public Guid AttemptId { get; private set; }
        public Guid SubjectGuid { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }
        public string Coverage { get; private set; }
        public bool ReaderViewVerified { get; private set; }
        public bool TerminalPage { get; private set; }
        public Guid CaptureId { get; private set; }
        public Guid EvaluationId { get; private set; }
        public AccountResult Result { get; private set; }

        public string CheckId { get; private set; }
        public string RuleId { get; private set; }
        public string RuleVersion { get; private set; }
        public Guid Cohort { get; private set; }
        public Guid CollectionId { get; private set; }
        public DateTimeOffset? UserReadStartedAt { get; private set; }
        public DateTimeOffset? UserReadCompletedAt { get; private set; }
        private const string InvalidExpiry = "The checkpoint has invalid password expiry evidence.";
        private bool allowPasswordNeverExpires;

        private CheckpointWorkReceipt(int index, Guid attemptId, Guid subjectGuid,
            DateTimeOffset? observedAt, string coverage, bool readerViewVerified, bool terminalPage,
            Guid captureId, Guid evaluationId, AccountResult result)
        {
            Index = index;
            AttemptId = attemptId;
            SubjectGuid = subjectGuid;
            ObservedAt = observedAt;
            Coverage = coverage;
            ReaderViewVerified = readerViewVerified;
            TerminalPage = terminalPage;
            CaptureId = captureId;
            EvaluationId = evaluationId;
            Result = result;
        }

        internal static CheckpointWorkReceipt Capture(CheckpointScanPlan plan, int index,
            Guid attemptId, ScanResult scan)
        {
            var expected = plan.Subject(index);
            if (scan == null || !scan.Plan.AuthorizedRead || scan.Plan.SubjectGuid != expected.SubjectGuid ||
                !expected.Profile.Matches(scan.Plan.Profile) || scan.Results.Count != 1)
                throw new InvalidOperationException("The returned result does not match the pending checkpoint subject.");

            var receipt = new CheckpointWorkReceipt(index, attemptId, expected.SubjectGuid.Value, scan.ObservedAt,
                scan.Status, scan.ReaderViewVerified, scan.TerminalPage, scan.CaptureId, scan.EvaluationId,
                scan.Results[0]);
            if (plan.IsExpiry)
            {
                var dispatch = scan.Collection;
                if (dispatch == null || dispatch.RunId != attemptId || attemptId == Guid.Empty ||
                    !ReferenceEquals(expected, scan.Plan) || !plan.Approval(index).MatchesCheckpoint(expected))
                    throw new InvalidOperationException("The observation does not match the authorized checkpoint dispatch.");
                receipt.BindDispatch(plan, dispatch.Id, dispatch.UserReadStartedAt, dispatch.UserReadCompletedAt);
                if (receipt.ReaderViewVerified && (!plan.Approval(index).Window.Contains(receipt.UserReadStartedAt.Value) ||
                    !plan.Approval(index).Window.Contains(receipt.UserReadCompletedAt.Value)))
                    throw new InvalidOperationException("The observed interval is outside its approved read window.");
            }
            return receipt.BindRule(plan);
        }

        private CheckpointWorkReceipt BindRule(CheckpointScanPlan plan)
        {
            // The protected manifest binds the exact profile, subject, source, reader, scope and ordered requests.
            var profile = plan.Subject(Index).Profile;
            RuleId = profile.RuleId;
            CheckId = profile.CheckId;
            RuleVersion = plan.IsExpiry ? SavedAccountEvidence.PasswordExpiryRuleVersion : CheckpointProgressStore.RecordedRuleVersion;
            allowPasswordNeverExpires = profile.AllowPasswordNeverExpires;
            return this;
        }

        private void BindDispatch(CheckpointScanPlan plan, Guid collection, DateTimeOffset? started, DateTimeOffset? completed)
        {
            // A refused source can settle without an account read. Never invent an interval or observation.
            if (!plan.Subject(Index).Profile.AccountRule.IsPasswordNeverExpires || plan.Cohort == Guid.Empty ||
                collection == Guid.Empty || EvaluationId == Guid.Empty || started.HasValue != completed.HasValue ||
                started == DateTimeOffset.MinValue || started > completed || (ObservedAt.HasValue && ObservedAt != completed) ||
                ((ReaderViewVerified || TerminalPage || Result.ObjectGuid.HasValue) &&
                    (!ObservedAt.HasValue || CaptureId == Guid.Empty)) ||
                (Result.ObjectGuid.HasValue && Result.ObjectGuid != SubjectGuid) ||
                Result.Enabled.HasValue != Result.PasswordNeverExpires.HasValue ||
                (Result.Enabled.HasValue && (Result.Eligible != true || Result.ObjectGuid != SubjectGuid)) ||
                (Result.Outcome != "Unknown" && !ReaderViewVerified) ||
                (Result.Outcome == "ScopedNonfinding" && !TerminalPage) ||
                (!Result.Enabled.HasValue && Result.Outcome != "Unknown" &&
                    !(Result.Outcome == "NotApplicable" && Result.Reason == "SubjectIsNotUser" &&
                        Result.Eligible == false && Result.ObjectGuid == SubjectGuid && TerminalPage)))
                throw new InvalidDataException(InvalidExpiry);
            Cohort = plan.Cohort;
            CollectionId = collection;
            UserReadStartedAt = started;
            UserReadCompletedAt = completed;
        }

        // This is a new decision from retained facts, independent of the recorded outcome and provider.
        public AccountResult Evaluate()
        {
            if (Cohort == Guid.Empty || RuleVersion != SavedAccountEvidence.PasswordExpiryRuleVersion ||
                Result.Eligible != true || Result.ObjectGuid != SubjectGuid ||
                !Result.Enabled.HasValue || !Result.PasswordNeverExpires.HasValue)
                throw new InvalidOperationException("Evaluation requires committed password expiry facts.");
            return new AccountSettingEvaluator().EvaluateSetting(AccountRule.PasswordNeverExpires,
                allowPasswordNeverExpires, SubjectGuid, Result.Enabled.Value, Result.PasswordNeverExpires.Value,
                ReaderViewVerified, TerminalPage);
        }

        internal bool Matches(CheckpointWorkReceipt other)
        {
            return other != null && Index == other.Index && AttemptId == other.AttemptId &&
                SubjectGuid == other.SubjectGuid && ObservedAt == other.ObservedAt &&
                Coverage == other.Coverage && ReaderViewVerified == other.ReaderViewVerified &&
                TerminalPage == other.TerminalPage && CaptureId == other.CaptureId &&
                EvaluationId == other.EvaluationId && Result.Outcome == other.Result.Outcome &&
                Result.Reason == other.Result.Reason && Result.ObjectGuid == other.Result.ObjectGuid &&
                Result.Enabled == other.Result.Enabled && Result.Eligible == other.Result.Eligible &&
                Result.PasswordNeverExpires == other.Result.PasswordNeverExpires &&
                CheckId == other.CheckId && RuleId == other.RuleId && RuleVersion == other.RuleVersion &&
                Cohort == other.Cohort && CollectionId == other.CollectionId &&
                UserReadStartedAt == other.UserReadStartedAt && UserReadCompletedAt == other.UserReadCompletedAt &&
                allowPasswordNeverExpires == other.allowPasswordNeverExpires;
        }

        internal void Write(BinaryWriter output)
        {
            output.Write(Index);
            output.Write(AttemptId.ToByteArray());
            output.Write(SubjectGuid.ToByteArray());
            output.Write(ObservedAt.HasValue ? ObservedAt.Value.UtcTicks : 0);
            output.Write(Coverage);
            output.Write(ReaderViewVerified);
            output.Write(TerminalPage);
            output.Write(CaptureId.ToByteArray());
            output.Write(EvaluationId.ToByteArray());
            output.Write(Result.Outcome);
            output.Write(Result.Reason);
            output.Write((Result.ObjectGuid ?? Guid.Empty).ToByteArray());
            output.Write(Result.Enabled.HasValue ? Result.Enabled.Value ? (byte)2 : (byte)1 : (byte)0);
            output.Write(Result.Eligible.HasValue ? Result.Eligible.Value ? (byte)2 : (byte)1 : (byte)0);
            if (Cohort == Guid.Empty)
                return;
            output.Write(Result.PasswordNeverExpires.HasValue ? Result.PasswordNeverExpires.Value ? (byte)2 : (byte)1 : (byte)0);
            output.Write(RuleVersion);
            output.Write(Cohort.ToByteArray());
            output.Write(CollectionId.ToByteArray());
            output.Write(UserReadStartedAt.HasValue ? UserReadStartedAt.Value.UtcTicks : 0);
            output.Write(UserReadCompletedAt.HasValue ? UserReadCompletedAt.Value.UtcTicks : 0);
        }

        private static DateTimeOffset? ReadTime(BinaryReader input)
        {
            var ticks = input.ReadInt64();
            if (ticks < 0 || ticks > DateTimeOffset.MaxValue.UtcTicks)
                throw new InvalidDataException("The checkpoint contains an invalid read interval.");
            return ticks == 0 ? (DateTimeOffset?)null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }

        internal static CheckpointWorkReceipt Read(BinaryReader input, CheckpointScanPlan plan, int index)
        {
            if (input.ReadInt32() != index)
                throw new InvalidDataException("The checkpoint work receipt has an unexpected position.");
            var attemptId = new Guid(input.ReadBytes(16));
            var subjectGuid = new Guid(input.ReadBytes(16));
            long ticks = input.ReadInt64();
            string coverage = input.ReadString();
            byte view = input.ReadByte();
            byte page = input.ReadByte();
            if (plan.IsExpiry && (view > 1 || page > 1))
                throw new InvalidDataException(InvalidExpiry);
            bool verified = view != 0;
            bool terminal = page != 0;
            var captureId = new Guid(input.ReadBytes(16));
            var evaluationId = new Guid(input.ReadBytes(16));
            string outcome = input.ReadString();
            string reason = input.ReadString();
            var observedGuid = new Guid(input.ReadBytes(16));
            byte enabled = input.ReadByte();
            byte eligible = input.ReadByte();
            if (attemptId == Guid.Empty || subjectGuid != plan.Subject(index).SubjectGuid ||
                (observedGuid != Guid.Empty && observedGuid != subjectGuid) ||
                ticks < 0 || ticks > DateTimeOffset.MaxValue.UtcTicks || enabled > 2 || eligible > 2 ||
                (coverage != "Limited" && coverage != "Complete") ||
                (outcome != "Unknown" && outcome != "Finding" && outcome != "ScopedNonfinding" && outcome != "NotApplicable") ||
                (coverage == "Complete" && (!verified || !terminal || outcome == "Unknown")) ||
                ((outcome == "Finding" || outcome == "ScopedNonfinding") &&
                    (!verified || ticks == 0 || observedGuid == Guid.Empty || enabled == 0 ||
                        captureId == Guid.Empty || evaluationId == Guid.Empty)) ||
                string.IsNullOrEmpty(reason) || reason.Length > 128)
                throw new InvalidDataException("The checkpoint work receipt could not be qualified.");
            bool? expiry = null;
            if (plan.IsExpiry)
            {
                byte flag = input.ReadByte();
                if (flag > 2 || input.ReadString() != SavedAccountEvidence.PasswordExpiryRuleVersion ||
                    new Guid(input.ReadBytes(16)) != plan.Cohort)
                    throw new InvalidDataException(InvalidExpiry);
                if (flag != 0)
                    expiry = flag == 2;
            }
            var result = new AccountResult(outcome, reason,
                observedGuid == Guid.Empty ? (Guid?)null : observedGuid, enabled == 0 ? (bool?)null : enabled == 2,
                neverExpires: expiry, eligible: eligible == 0 ? (bool?)null : eligible == 2);
            var receipt = new CheckpointWorkReceipt(index, attemptId, subjectGuid,
                ticks == 0 ? (DateTimeOffset?)null : new DateTimeOffset(ticks, TimeSpan.Zero),
                coverage, verified, terminal, captureId, evaluationId, result);
            receipt.BindRule(plan);
            if (plan.IsExpiry)
            {
                receipt.BindDispatch(plan, new Guid(input.ReadBytes(16)), ReadTime(input), ReadTime(input));
                // An individually valid scalar can still contradict the stored decision.
                if (expiry.HasValue)
                {
                    var answer = receipt.Evaluate();
                    if (answer.Outcome != outcome || answer.Reason != reason)
                        throw new InvalidDataException(InvalidExpiry);
                }
            }
            return receipt;
        }
    }

    public sealed class CheckpointScanProgress
    {
        internal CheckpointScanProgress(CheckpointReceipt admission, CheckpointProgressRecord progress)
        {
            RequestId = admission.RequestId;
            RunId = admission.RunId;
            CreatedAt = admission.CreatedAt;
            Completed = progress.Completed;
            FinishedAt = progress.FinishedAt;
            UnresolvedDispatch = progress.HasUnresolvedDispatch;
            SettlementUnconfirmed = progress.Revision == 4;
        }

        public Guid RequestId { get; private set; }
        public Guid RunId { get; private set; }
        public DateTimeOffset CreatedAt { get; private set; }
        public DateTimeOffset? FinishedAt { get; private set; }
        public bool UnresolvedDispatch { get; private set; }
        public bool SettlementUnconfirmed { get; private set; }
        public ReadOnlyCollection<CheckpointWorkReceipt> Completed { get; private set; }
    }

    public sealed class CheckpointScanOperation : IDisposable
    {
        internal ScanOperation Operation { get; private set; }
        private readonly CheckpointStep step;

        internal CheckpointScanOperation(ScanOperation operation, CheckpointStep step)
        {
            Operation = operation;
            this.step = step;
        }

        public Guid AttemptId { get { return Operation.Id; } }
        public CheckpointScanProgress LastCommittedProgress { get { return step.ReadProgress(); } }

        public void Dispose()
        {
            Operation.Dispose();
        }
    }

    // The worker owns the protected session from acquisition through actual cleanup.
    internal sealed class CheckpointStep : IDisposable
    {
        private readonly CheckpointScanPlan plan;
        private readonly Guid requestId;
        private readonly CheckpointProfile profile;
        private readonly bool resume;
        private CheckpointSession session;
        private CheckpointScanProgress progress;

        internal CheckpointStep(CheckpointScanPlan plan, Guid requestId, CheckpointProfile profile, bool resume)
        {
            this.plan = plan;
            this.requestId = requestId;
            this.profile = profile;
            this.resume = resume;
        }

        internal CheckpointScanProgress ReadProgress()
        {
            return Volatile.Read(ref progress);
        }

        internal ScanResult Execute(ScanOperation operation, PSCredential credential,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            operation.RequireActive();
            session = CheckpointSession.Open(plan, requestId, profile, resume, () => operation.CancellationRequested);
            PublishProgress();
            int index = session.Progress.NextSubject;
            plan.RequireCurrentApproval(index, DateTimeOffset.UtcNow);
            operation.RequireActive();
            session.Advance(session.Progress.BeforeDispatch(operation.Id));
            PublishProgress();

            // Start commits the first work item. A separate explicit Resume admits the second.
            var result = Operations.ScanCheckpointSubject(plan.Subject(index), plan.Approval(index),
                credential, dispatch, operation);
            var receipt = CheckpointWorkReceipt.Capture(plan, index, operation.Id, result);
            session.Advance(session.Progress.AfterDispatch(receipt));
            PublishProgress();
            return result;
        }

        internal void Complete()
        {
            if (session == null)
                return;
            if (session.Progress.Revision == 4)
            {
                session.Finish(DateTimeOffset.UtcNow);
                PublishProgress();
            }
            Dispose();
        }

        private void PublishProgress()
        {
            var observed = new CheckpointScanProgress(session.Admission, session.Progress);
            Volatile.Write(ref progress, observed);
        }

        public void Dispose()
        {
            if (session == null)
                return;
            session.Dispose();
            session = null;
        }
    }
}
