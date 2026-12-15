using System;
using System.Collections;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;

namespace ADAnalyzer.Assessment
{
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
