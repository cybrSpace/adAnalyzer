using System;
using System.Collections;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Security.Cryptography;
using System.Xml;

namespace ADAnalyzer.Assessment
{
    // Independent approval is for this local copy only. Never project the paths,
    // raw versions, reader or approved hash through the operator receipt.
    internal sealed class CopiedPolicyReceipt
    {
        public DateTimeOffset ReadStartedAt { get; private set; }
        public DateTimeOffset ReadFinishedAt { get; private set; }
        public string VersionStatus { get; private set; }
        public bool WithinApprovedInterval { get; private set; }
        public bool FullFileCoverage { get; private set; }
        public string Reason { get; private set; }

        internal static Hashtable Capture(object approval, string path, string sha256)
        {
            var fields = AssessmentInput.CaptureNativeMap(approval, 9, "approved copied policy");
            foreach (var name in new[] { "Path", "Sha256", "PhysicalFileId", "ReaderSid", "ValidFrom",
                                         "ValidThrough", "DirectoryVersion", "CopyVersion", "FullFileCoverage" })
            {
                if (!fields.ContainsKey(name))
                    throw new ArgumentException("The approved copied policy record is incomplete.");
                var wrapper = fields[name] as PSObject;
                if (wrapper != null)
                    fields[name] = wrapper.ImmediateBaseObject;
            }
            if (!StringComparer.Ordinal.Equals(fields["Path"] as string, path) ||
                !StringComparer.OrdinalIgnoreCase.Equals(fields["Sha256"] as string, sha256))
                throw new InvalidDataException("The approved copied policy does not match this selection.");
            return fields;
        }

        internal static void RequireSource(Hashtable fields, string identity, string reader)
        {
            if (!StringComparer.Ordinal.Equals(fields["PhysicalFileId"] as string, identity) ||
                !StringComparer.Ordinal.Equals(fields["ReaderSid"] as string, reader))
                throw new InvalidDataException("The approved copied policy does not match this file and reader.");
        }

        private static bool TryVersion(object raw, out uint version)
        {
            version = 0;
            var token = raw as string;
            if (string.IsNullOrEmpty(token) || token.Length > 32)
                return false;
            foreach (char c in token)
                if (c < '0' || c > '9')
                    return false;
            return uint.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out version);
        }

        internal CopiedPolicyReceipt(Hashtable fields, DateTimeOffset start, DateTimeOffset finish)
        {
            ReadStartedAt = start;
            ReadFinishedAt = finish;
            WithinApprovedInterval = fields["ValidFrom"] is DateTimeOffset && fields["ValidThrough"] is DateTimeOffset &&
                (DateTimeOffset)fields["ValidFrom"] > DateTimeOffset.MinValue &&
                (DateTimeOffset)fields["ValidThrough"] < DateTimeOffset.MaxValue &&
                (DateTimeOffset)fields["ValidFrom"] <= start && start <= finish && finish <= (DateTimeOffset)fields["ValidThrough"];
            FullFileCoverage = fields["FullFileCoverage"] is bool && (bool)fields["FullFileCoverage"];
            uint directory, copy;
            if (!TryVersion(fields["DirectoryVersion"], out directory) || !TryVersion(fields["CopyVersion"], out copy))
            {
                VersionStatus = "Unverified";
                Reason = "CopyVersionUnverified";
                return;
            }
            VersionStatus = directory == copy ? "Match" : "Mismatch";
            if (directory != copy)
                Reason = "CopyVersionMismatch";
            else if (!WithinApprovedInterval)
                Reason = "CopyIntervalUnverified";
            else if (!FullFileCoverage)
                Reason = "CopyCoverageUnverified";
        }
    }

    internal sealed class CopiedPreferenceInput : IDisposable
    {
        private const int MaximumBytes = 1024 * 1024;
        private const int MaximumDepth = 64;
        private readonly byte[] bytes;

        private CopiedPreferenceInput(byte[] bytes, string physicalId)
        {
            this.bytes = bytes;
            Content = new MemoryStream(bytes, false);
            PhysicalId = physicalId;
        }

        public MemoryStream Content { get; private set; }
        public string PhysicalId { get; private set; }
        public CopiedPolicyReceipt Provenance { get; private set; }

        internal static CopiedPreferenceInput Read(string path, string sha256)
        {
            return ReadWithApproval(path, sha256, null);
        }

        internal static CopiedPreferenceInput ReadWithApproval(string path, string sha256, object approval)
        {
            if (!Documents.IsExactLocalPathShape(path) || !path.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Select one exact absolute local preference XML file.");
            if (!Documents.IsDigest(sha256))
                throw new ArgumentException("An independently approved SHA-256 digest is required.");
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("Approved copied preferences require Windows local file admission.");

            var fields = approval == null ? null : CopiedPolicyReceipt.Capture(approval, path, sha256);
            byte[] captured = null;
            try
            {
                string identity;
                string leaf = Path.GetFileName(path);
                var start = DateTimeOffset.UtcNow;
                using (var directory = new CheckpointProfile(Path.GetDirectoryName(path)).Open())
                using (var file = directory.OpenChild(leaf, FileMode.Open, FileAccess.Read))
                {
                    identity = directory.GetProtectedChildIdentity(file, leaf);
                    if (fields != null)
                        CopiedPolicyReceipt.RequireSource(fields, identity, directory.OwnerSid);
                    long length = file.Length;
                    if (length < 1 || length > MaximumBytes)
                        throw new InvalidDataException("The approved preference file has an unsupported length.");

                    captured = new byte[(int)length];
                    int offset = 0;
                    while (offset < captured.Length)
                    {
                        int count = file.Read(captured, offset, captured.Length - offset);
                        if (count == 0)
                            throw new InvalidDataException("The approved preference file was not completely observed.");
                        offset += count;
                    }
                    if (file.ReadByte() != -1)
                        throw new InvalidDataException("The approved preference file was not completely observed.");

                    using (var hash = SHA256.Create())
                    {
                        string digest = BitConverter.ToString(hash.ComputeHash(captured)).Replace("-", string.Empty);
                        if (!StringComparer.OrdinalIgnoreCase.Equals(digest, sha256))
                            throw new InvalidDataException("The copied preference file does not match the approved bytes.");
                    }
                }
                var result = new CopiedPreferenceInput(captured, identity);
                if (fields != null)
                    result.Provenance = new CopiedPolicyReceipt(fields, start, DateTimeOffset.UtcNow);
                captured = null;
                return result;
            }
            catch (UnauthorizedAccessException)
            {
                throw new UnauthorizedAccessException("Access to the approved preference file was denied.");
            }
            catch (System.Security.SecurityException)
            {
                throw new UnauthorizedAccessException("Access to the approved preference file was denied.");
            }
            catch (IOException)
            {
                throw new IOException("The approved preference file or its physical identity could not be read.");
            }
            finally
            {
                if (captured != null)
                    Array.Clear(captured, 0, captured.Length);
            }
        }

        public void Dispose()
        {
            Content.Dispose();
            Array.Clear(bytes, 0, bytes.Length);
        }

        public void ValidateDepth(XmlDocument document)
        {
            // The shared redactor clones nodes recursively after the forward XML read.
            XmlNode node = document.DocumentElement;
            int depth = 1;
            while (node != null)
            {
                if (depth > MaximumDepth)
                    throw new InvalidDataException("The approved preference XML exceeds the supported nesting depth.");
                if (node.FirstChild != null)
                {
                    node = node.FirstChild;
                    depth++;
                    continue;
                }
                while (node.NextSibling == null && depth > 1)
                {
                    node = node.ParentNode;
                    depth--;
                }
                if (depth == 1)
                    return;
                node = node.NextSibling;
            }
        }
    }
}
