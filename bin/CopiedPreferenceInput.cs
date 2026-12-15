using System;
using System.IO;
using System.Security.Cryptography;
using System.Xml;

namespace ADAnalyzer.Assessment
{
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

        internal static CopiedPreferenceInput Read(string path, string sha256)
        {
            if (!Documents.IsExactLocalPathShape(path) || !path.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Select one exact absolute local preference XML file.");
            if (!Documents.IsDigest(sha256))
                throw new ArgumentException("An independently approved SHA-256 digest is required.");
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("Approved copied preferences require Windows local file admission.");

            byte[] captured = null;
            try
            {
                string identity;
                string leaf = Path.GetFileName(path);
                using (var directory = new CheckpointProfile(Path.GetDirectoryName(path)).Open())
                using (var file = directory.OpenChild(leaf, FileMode.Open, FileAccess.Read))
                {
                    identity = directory.GetProtectedChildIdentity(file, leaf);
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
