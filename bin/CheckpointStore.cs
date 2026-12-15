using System;
using System.Collections;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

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
}
