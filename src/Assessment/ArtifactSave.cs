using System;
using System.Collections;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace ADAnalyzer.Assessment
{
    public sealed class ArtifactSaveApproval
    {
        internal CheckpointProfile Directory { get; private set; }
        internal string Leaf { get; private set; }

        public Guid RequestId { get; private set; }
        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string Sha256 { get; private set; }
        public string Destination { get; private set; }
        public string OwnerSid { get; private set; }
        public DateTimeOffset ValidThrough { get; private set; }

        public ArtifactSaveApproval(Guid requestId, string artifactId, string artifactVersion, string sha256,
            string destination, string ownerSid, DateTimeOffset validThrough)
        {
            if (requestId == Guid.Empty || !SavedFields.IsText(artifactId) || !SavedFields.IsText(artifactVersion) ||
                !Documents.IsDigest(sha256) || !SavedFields.IsText(ownerSid) ||
                !ownerSid.StartsWith("S-", StringComparison.Ordinal) || validThrough == DateTimeOffset.MinValue)
                throw new ArgumentException("Select the exact artifact, an originating Windows identity, and a Save approval.");

            int separator = destination == null ? -1 : destination.LastIndexOf('\\');
            if (separator < 4)
                throw new ArgumentException("Select an exact absolute Windows destination in an approved directory.", "destination");
            var directory = new CheckpointProfile(destination.Substring(0, separator));
            string leaf = destination.Substring(separator + 1);
            CheckpointDirectory.ValidateComponent(leaf, "destination");
            if (!leaf.EndsWith(".json", StringComparison.OrdinalIgnoreCase) || leaf.Length <= 5)
                throw new ArgumentException("Select an ordinary JSON artifact destination.", "destination");

            Directory = directory;
            Leaf = leaf;
            RequestId = requestId;
            ArtifactId = artifactId;
            ArtifactVersion = artifactVersion;
            Sha256 = sha256.ToLowerInvariant();
            Destination = char.ToUpperInvariant(destination[0]) + destination.Substring(1);
            OwnerSid = ownerSid;
            ValidThrough = validThrough;
        }

        internal void RequireCurrent()
        {
            if (DateTimeOffset.UtcNow > ValidThrough)
                throw new InvalidOperationException("The artifact Save approval is no longer current.");
        }

        internal void RequireOwner(CheckpointDirectory directory)
        {
            if (directory.OwnerSid != OwnerSid)
                throw new UnauthorizedAccessException("The artifact Save requires its approved originating Windows identity.");
            directory.RequireOwner();
        }
    }

    public sealed class ArtifactSaveReceipt
    {
        internal ArtifactSaveReceipt(Guid requestId, Guid? attemptId, string outcome, string destinationState)
        {
            RequestId = requestId;
            AttemptId = attemptId;
            Outcome = outcome;
            DestinationState = destinationState;
        }

        public Guid RequestId { get; private set; }
        public Guid? AttemptId { get; private set; }
        public string Outcome { get; private set; }
        public string DestinationState { get; private set; }
        public bool PublicationAttributed { get { return Outcome == "Published"; } }
    }

    internal static class ArtifactSave
    {
        private const string ActiveFile = "active.artifact-save";
        private const int MaximumBytes = 64 * 1024;
        private const int MaximumRecord = 512;
        private static readonly Encoding Text = new UTF8Encoding(false, true);

        internal static ArtifactSaveReceipt Execute(PreparedAccountEvidence artifact, ArtifactSaveApproval approval)
        {
            if (approval == null)
                throw new ArgumentNullException("approval");
            if (artifact == null)
                throw new ArgumentNullException("artifact");
            if (artifact.ArtifactId != approval.ArtifactId || artifact.ArtifactVersion != approval.ArtifactVersion ||
                !StringComparer.OrdinalIgnoreCase.Equals(artifact.Sha256, approval.Sha256))
                throw new ArgumentException("The prepared evidence does not match the exact artifact Save approval.", "artifact");

            approval.RequireCurrent();
            byte[] bytes = artifact.GetBytes();
            try
            {
                if (bytes.Length == 0 || bytes.Length > MaximumBytes || Digest(bytes) != approval.Sha256)
                    throw new InvalidDataException("The prepared evidence does not match the approved bounded bytes.");
                return ExecuteApproved(approval, bytes);
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
        }

        private static ArtifactSaveReceipt ExecuteApproved(ArtifactSaveApproval approval, byte[] bytes)
        {
            using (var directory = approval.Directory.Open())
            {
                approval.RequireOwner(directory);
                using (var lease = directory.TryAcquireScanLease())
                {
                    if (lease == null)
                        throw new InvalidOperationException("The approved directory is handling another operation.");

                    byte[] intent = Fingerprint(approval);
                    string prefix = approval.RequestId.ToString("N");
                    var previous = CheckpointStore.Read(directory, prefix + ".save", approval.RequestId, intent, bindMachine: true);
                    if (previous != null)
                    {
                        var receipt = ReadReceipt(directory, approval, previous, intent);
                        if (receipt.Outcome != "Unresolved")
                        {
                            // Release a settled attempt's own claim after interruption. The terminal record bars dispatch.
                            byte[] expectedClaim = Encode(previous, intent, "Admitted", "");
                            byte[] retainedClaim = CheckpointStore.ReadProtected(directory, ActiveFile, MaximumRecord);
                            if (retainedClaim != null &&
                                StructuralComparisons.StructuralEqualityComparer.Equals(retainedClaim, expectedClaim))
                            {
                                approval.RequireCurrent();
                                ReleaseOwnClaim(directory, expectedClaim);
                            }
                        }
                        return receipt;
                    }

                    byte[] active = CheckpointStore.ReadProtected(directory, ActiveFile, MaximumRecord);
                    if (active != null)
                        throw new InvalidOperationException("The approved directory retains an unresolved artifact Save.");

                    string visible = ObserveDestination(directory, approval);
                    if (visible != "Missing")
                    {
                        if (visible == "Unavailable")
                            throw new IOException("The approved artifact destination could not be verified.");
                        return new ArtifactSaveReceipt(approval.RequestId, null, "Conflict", visible);
                    }

                    approval.RequireCurrent();
                    var admission = CheckpointStore.Admit(directory, prefix + ".save", approval.RequestId, intent, bindMachine: true);
                    byte[] claim = Encode(admission, intent, "Admitted", "");
                    PublishRecord(directory, ActiveFile, claim);
                    string stageName = admission.RunId.ToString("N") + ".save-stage";
                    using (var stage = directory.OpenChild(stageName, FileMode.CreateNew, FileAccess.ReadWrite))
                    {
                        stage.Write(bytes, 0, bytes.Length);
                        stage.Flush(true);
                        string identity = directory.GetProtectedChildIdentity(stage, stageName);
                        stage.Position = 0;
                        if (!HasExactDigest(stage, approval.Sha256))
                            throw new IOException("The protected stage did not retain the authorized artifact bytes.");

                        PublishRecord(directory, prefix + ".save-staged", Encode(admission, intent, "Staged", identity));
                        approval.RequireCurrent();
                        approval.RequireOwner(directory);
                        if (directory.CommitChild(stage, approval.Leaf))
                        {
                            // The exclusive stage handle follows the new name. Attribute publication before releasing it.
                            if (directory.GetProtectedChildIdentity(stage, approval.Leaf) != identity)
                                throw new IOException("The published artifact no longer has the approved staging identity.");
                            stage.Position = 0;
                            if (!HasExactDigest(stage, approval.Sha256))
                                throw new IOException("The published artifact no longer has the approved bytes.");
                            PublishRecord(directory, prefix + ".save-done", Encode(admission, intent, "Published", identity));
                        }
                        else
                        {
                            directory.DiscardChild(stage);
                            PublishRecord(directory, prefix + ".save-done", Encode(admission, intent, "Conflict", identity));
                        }
                    }

                    ReleaseOwnClaim(directory, claim);
                    return ReadReceipt(directory, approval, admission, intent);
                }
            }
        }

        internal static ArtifactSaveReceipt Inspect(ArtifactSaveApproval approval)
        {
            if (approval == null)
                throw new ArgumentNullException("approval");
            using (var directory = approval.Directory.Open())
            {
                approval.RequireOwner(directory);
                byte[] intent = Fingerprint(approval);
                string prefix = approval.RequestId.ToString("N");
                var admission = CheckpointStore.Read(directory, prefix + ".save", approval.RequestId, intent, bindMachine: true);
                if (admission == null)
                    throw new InvalidOperationException("The exact artifact Save attempt was not found.");
                using (var lease = directory.TryAcquireScanLease(create: false))
                {
                    if (lease == null)
                        throw new InvalidOperationException("The approved directory is handling another operation.");
                    return ReadReceipt(directory, approval, admission, intent);
                }
            }
        }

        private static ArtifactSaveReceipt ReadReceipt(CheckpointDirectory directory, ArtifactSaveApproval approval,
            CheckpointReceipt admission, byte[] intent)
        {
            string prefix = approval.RequestId.ToString("N");
            string outcome = "Unresolved";
            byte[] staged = CheckpointStore.ReadProtected(directory, prefix + ".save-staged", MaximumRecord);
            string stagedIdentity = "";
            if (staged != null)
            {
                if (Decode(staged, admission, intent, out stagedIdentity) != "Staged")
                    throw new InvalidDataException("The protected Save stage record has an invalid state.");
            }

            byte[] done = CheckpointStore.ReadProtected(directory, prefix + ".save-done", MaximumRecord);
            if (done != null)
            {
                string publishedIdentity;
                outcome = Decode(done, admission, intent, out publishedIdentity);
                if ((outcome != "Published" && outcome != "Conflict") ||
                    stagedIdentity.Length == 0 || publishedIdentity != stagedIdentity)
                    throw new InvalidDataException("The terminal Save record does not bind the acknowledged stage.");
            }

            return new ArtifactSaveReceipt(approval.RequestId, admission.RunId, outcome, ObserveDestination(directory, approval));
        }

        private static string ObserveDestination(CheckpointDirectory directory, ArtifactSaveApproval approval)
        {
            try
            {
                using (var input = directory.OpenChild(approval.Leaf, FileMode.Open, FileAccess.Read))
                    return HasExactDigest(input, approval.Sha256) ? "ApprovedBytes" : "DifferentBytes";
            }
            catch (FileNotFoundException)
            {
                return "Missing";
            }
            catch (UnauthorizedAccessException)
            {
                return "Unavailable";
            }
            catch (IOException)
            {
                return "Unavailable";
            }
        }

        private static bool HasExactDigest(Stream input, string expected)
        {
            var buffer = new byte[MaximumBytes + 1];
            try
            {
                int count = 0;
                while (count < buffer.Length)
                {
                    int read = input.Read(buffer, count, buffer.Length - count);
                    if (read == 0)
                        break;
                    count += read;
                }
                if (count == 0 || count > MaximumBytes)
                    return false;
                using (var hash = SHA256.Create())
                    return Hex(hash.ComputeHash(buffer, 0, count)) == expected;
            }
            finally
            {
                Array.Clear(buffer, 0, buffer.Length);
            }
        }

        // A renewed approval changes permission for the call, while the durable request keeps the same selection.
        private static byte[] Fingerprint(ArtifactSaveApproval approval)
        {
            using (var stream = new MemoryStream())
            {
                using (var output = new BinaryWriter(stream, Text, true))
                {
                    output.Write("ADAnalyzer.ArtifactSave.v1");
                    output.Write(approval.Destination);
                    output.Write(approval.OwnerSid);
                    output.Write(approval.ArtifactId);
                    output.Write(approval.ArtifactVersion);
                    output.Write(approval.Sha256);
                }
                using (var hash = SHA256.Create())
                    return hash.ComputeHash(stream.GetBuffer(), 0, (int)stream.Length);
            }
        }

        private static string Digest(byte[] bytes)
        {
            using (var hash = SHA256.Create())
                return Hex(hash.ComputeHash(bytes));
        }

        private static string Hex(byte[] bytes)
        {
            return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
        }

        private static byte[] Encode(CheckpointReceipt admission, byte[] intent, string state, string identity)
        {
            using (var stream = new MemoryStream())
            {
                using (var output = new BinaryWriter(stream, Text, true))
                {
                    output.Write("ADAnalyzer.ArtifactSaveRecord.v1");
                    output.Write(admission.RequestId.ToByteArray());
                    output.Write(admission.RunId.ToByteArray());
                    output.Write(intent);
                    output.Write(state);
                    output.Write(identity);
                }
                return stream.ToArray();
            }
        }

        private static string Decode(byte[] bytes, CheckpointReceipt admission, byte[] intent, out string identity)
        {
            using (var input = new MemoryStream(bytes, false))
            using (var reader = new BinaryReader(input, Text))
            {
                if (reader.ReadString() != "ADAnalyzer.ArtifactSaveRecord.v1" ||
                    new Guid(reader.ReadBytes(16)) != admission.RequestId ||
                    new Guid(reader.ReadBytes(16)) != admission.RunId ||
                    !StructuralComparisons.StructuralEqualityComparer.Equals(reader.ReadBytes(intent.Length), intent))
                    throw new InvalidDataException("The protected Save record does not match the exact approved attempt.");

                string state = reader.ReadString();
                identity = reader.ReadString();
                if (input.Position != input.Length || identity.Length == 0 || identity.Length > 80)
                    throw new InvalidDataException("The protected Save record has an invalid file identity.");
                return state;
            }
        }

        private static void PublishRecord(CheckpointDirectory directory, string name, byte[] expected)
        {
            try
            {
                CheckpointStore.PublishProtected(directory, name, expected);
            }
            catch (IOException publishError)
            {
                // A late error does not authorize a second publish. Check the same protected record.
                try
                {
                    RequireBytes(CheckpointStore.ReadProtected(directory, name, MaximumRecord), expected);
                }
                catch (Exception readError)
                {
                    throw new IOException("The protected Save record could not be reconciled.",
                        new AggregateException(publishError, readError));
                }
                return;
            }
            RequireBytes(CheckpointStore.ReadProtected(directory, name, MaximumRecord), expected);
        }

        private static void RequireBytes(byte[] actual, byte[] expected)
        {
            if (actual == null || !StructuralComparisons.StructuralEqualityComparer.Equals(actual, expected))
                throw new IOException("The protected Save record did not match the acknowledged attempt.");
        }

        private static void ReleaseOwnClaim(CheckpointDirectory directory, byte[] claim)
        {
            if (!directory.DiscardAuthenticatedChild(ActiveFile, input => RequireBytes(
                CheckpointStore.ReadProtected(input, MaximumRecord), claim)))
                throw new IOException("The settled Save could not confirm its active record.");
        }
    }
}
