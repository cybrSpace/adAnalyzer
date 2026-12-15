using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;

namespace ADAnalyzer.Packaging
{
    public sealed class PackageInventory
    {
        public const string ProviderPath = "lib/Microsoft.ActiveDirectory.Management.dll";
        private const string Header = "ADANALYZER-PACKAGE/1";
        private const int MaxEnvelopeBytes = 256 * 1024;
        private const int MaxDocumentBytes = 128 * 1024;
        private const int MaxEntries = 128;
        private const int MaxFileBytes = 16 * 1024 * 1024;
        private const int MaxPayloadBytes = 64 * 1024 * 1024;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        private readonly Dictionary<string, InventoryEntry> files;

        private PackageInventory(string release, string digest, Dictionary<string, InventoryEntry> files)
        {
            Release = release;
            Sha256 = digest;
            this.files = files;
            ProviderSha256 = files[ProviderPath].Sha256;
        }

        public string Release { get; private set; }
        public string Sha256 { get; private set; }
        public string ProviderSha256 { get; private set; }
        public int FileCount { get { return files.Count; } }

        public static PackageInventory VerifySigned(byte[] envelope, string expectedSignerSha256,
            string expectedInventorySha256)
        {
            expectedSignerSha256 = NormalizeHash(expectedSignerSha256, "expectedSignerSha256");
            expectedInventorySha256 = NormalizeHash(expectedInventorySha256, "expectedInventorySha256");
            if (envelope == null || envelope.Length == 0 || envelope.Length > MaxEnvelopeBytes)
                throw new InvalidDataException("The signed inventory has an unsupported size.");

            var cms = new SignedCms();
            cms.Decode((byte[])envelope.Clone());
            if (cms.Detached || cms.ContentInfo.ContentType.Value != "1.2.840.113549.1.7.1" ||
                cms.SignerInfos.Count != 1 || cms.Certificates.Count != 1 ||
                cms.SignerInfos[0].CounterSignerInfos.Count != 0 ||
                cms.SignerInfos[0].DigestAlgorithm.Value != "2.16.840.1.101.3.4.2.1")
                throw new InvalidDataException("The inventory signature has an unsupported structure.");

            var signer = cms.SignerInfos[0].Certificate;
            if (signer == null)
                throw new InvalidDataException("The inventory signature must include its certificate.");
            using (signer)
            {
                if (!StringComparer.Ordinal.Equals(Hash(signer.RawData), expectedSignerSha256))
                    throw new UnauthorizedAccessException("The inventory signer differs from the independent approval.");

                using (var key = System.Security.Cryptography.X509Certificates.RSACertificateExtensions.GetRSAPublicKey(signer))
                {
                    if (key == null || key.KeySize < 2048)
                        throw new InvalidDataException("The signing key is outside the supported inventory format.");
                }

                byte[] document = cms.ContentInfo.Content;
                if (document.Length == 0 || document.Length > MaxDocumentBytes)
                    throw new InvalidDataException("The signed inventory content has an unsupported size.");
                if (!StringComparer.Ordinal.Equals(Hash(document), expectedInventorySha256))
                    throw new UnauthorizedAccessException("The inventory differs from the approved release.");

                // The independent certificate pin supplies publisher trust without changing Windows trust stores.
                cms.CheckSignature(true);
                return Parse(document, expectedInventorySha256);
            }
        }

        private static PackageInventory Parse(byte[] document, string digest)
        {
            string[] lines = Utf8.GetString(document).Split('\n');
            if (lines.Length < 8 || lines.Length > MaxEntries + 3 ||
                lines[0] != Header || !lines[1].StartsWith("release=", StringComparison.Ordinal) ||
                lines[lines.Length - 1] != string.Empty)
                throw new InvalidDataException("The signed inventory has an unsupported format.");

            string release = lines[1].Substring("release=".Length);
            Version version;
            if (!Version.TryParse(release, out version) || version.ToString() != release)
                throw new InvalidDataException("The signed inventory release value is invalid.");

            var files = new Dictionary<string, InventoryEntry>(StringComparer.OrdinalIgnoreCase);
            long totalBytes = 0;
            string previous = string.Empty;
            for (int i = 2; i < lines.Length - 1; i++)
            {
                string[] fields = lines[i].Split('\t');
                if (fields.Length != 3)
                    throw new InvalidDataException("A signed inventory entry has an unsupported format.");

                string path = fields[2];
                long length;
                if (!IsPackageFile(path) || StringComparer.Ordinal.Compare(previous, path) >= 0 ||
                    files.ContainsKey(path) ||
                    !long.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out length) ||
                    length <= 0 || length > MaxFileBytes || length.ToString(CultureInfo.InvariantCulture) != fields[1])
                    throw new InvalidDataException("A signed inventory file is ambiguous or unsupported.");

                string sha256 = NormalizeHash(fields[0], "inventory digest");
                if (sha256 != fields[0])
                    throw new InvalidDataException("A signed inventory digest has a noncanonical representation.");
                files.Add(path, new InventoryEntry(path, sha256, length));
                previous = path;
                totalBytes += length;
                if (totalBytes > MaxPayloadBytes)
                    throw new InvalidDataException("The signed package size exceeds its supported limit.");
            }

            foreach (string required in new[] { "ADEnvironment.psd1", "README.md", "bin/ADEnvironment.psm1",
                "bin/Start-ADAnalyzer.ps1", ProviderPath, "profiles/default.psd1" })
            {
                InventoryEntry file;
                if (!files.TryGetValue(required, out file) || required != file.Path)
                    throw new InvalidDataException("The signed inventory omits a required package file.");
            }
            return new PackageInventory(release, digest, files);
        }

        private static bool IsPackageFile(string path)
        {
            if (path == "ADEnvironment.psd1" || path == "README.md" || path == ProviderPath)
                return true;
            int slash = path.IndexOf('/');
            if (slash <= 0 || slash != path.LastIndexOf('/') || path.Length > 120)
                return false;

            string folder = path.Substring(0, slash);
            string file = path.Substring(slash + 1);
            int dot = file.IndexOf('.');
            if (dot <= 0 || dot != file.LastIndexOf('.'))
                return false;
            string extension = file.Substring(dot);
            if (folder == "bin")
            {
                if (extension != ".ps1" && extension != ".psm1" && extension != ".cs")
                    return false;
            }
            else if (folder != "profiles" || extension != ".psd1")
            {
                return false;
            }

            string name = file.Substring(0, dot);
            foreach (char c in name)
            {
                if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') &&
                    !(c >= '0' && c <= '9') && c != '-' && c != '_')
                    return false;
            }

            string device = name.ToUpperInvariant();
            return device != "CON" && device != "PRN" && device != "AUX" && device != "NUL" &&
                !(device.Length == 4 && (device.StartsWith("COM", StringComparison.Ordinal) ||
                device.StartsWith("LPT", StringComparison.Ordinal)) && device[3] >= '1' && device[3] <= '9');
        }

        public string[] Paths()
        {
            var result = new string[files.Count];
            files.Keys.CopyTo(result, 0);
            Array.Sort(result, StringComparer.Ordinal);
            return result;
        }

        public void VerifyConfiguredProvider(string configuredSha256)
        {
            if (configuredSha256 != null &&
                !StringComparer.Ordinal.Equals(NormalizeHash(configuredSha256, "configuredSha256"), ProviderSha256))
                throw new UnauthorizedAccessException("The configured provider pin differs from the approved release.");
        }

        public void VerifyFile(string path, Stream openedBytes)
        {
            InventoryEntry file = RequireFile(path);
            if (openedBytes == null || !openedBytes.CanRead || !openedBytes.CanSeek)
                throw new ArgumentException("Select the opened package file.", "openedBytes");

            long position = openedBytes.Position;
            try
            {
                openedBytes.Position = 0;
                if (openedBytes.Length != file.Length)
                    throw new InvalidDataException("An opened package file differs from the signed inventory.");
                VerifyContent(openedBytes, file, null);
            }
            finally
            {
                openedBytes.Position = position;
            }
        }

        internal void WriteToStage(Stream openedArchive, Func<string, Stream> openOwnedStageFile)
        {
            if (openOwnedStageFile == null)
                throw new ArgumentNullException("openOwnedStageFile");

            using (var archive = ReadArchive(openedArchive))
            {
                var entries = MatchArchive(archive);
                foreach (string path in Paths())
                {
                    using (var input = entries[path].Open())
                    using (var output = openOwnedStageFile(path))
                    {
                        if (output == null || !output.CanWrite)
                            throw new IOException("The owned package stage is not writable.");
                        VerifyContent(input, files[path], output);
                        var file = output as FileStream;
                        if (file != null)
                            file.Flush(true);
                        else
                            output.Flush();
                    }
                }
            }
        }

        public void VerifyArchive(Stream openedArchive)
        {
            using (var archive = ReadArchive(openedArchive))
            {
                var entries = MatchArchive(archive);
                foreach (string path in Paths())
                {
                    using (var input = entries[path].Open())
                        VerifyContent(input, files[path], null);
                }
            }
        }

        private static ZipArchive ReadArchive(Stream openedArchive)
        {
            if (openedArchive == null || !openedArchive.CanRead || !openedArchive.CanSeek ||
                openedArchive.Position != 0 || openedArchive.Length <= 0 || openedArchive.Length > MaxPayloadBytes)
                throw new ArgumentException("Select an opened, bounded archive at its beginning.", "openedArchive");
            return new ZipArchive(openedArchive, ZipArchiveMode.Read, true, Utf8);
        }

        private Dictionary<string, ZipArchiveEntry> MatchArchive(ZipArchive archive)
        {
            if (archive.Entries.Count > files.Count + 3)
                throw new InvalidDataException("The archive includes too many entries.");

            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var entries = new Dictionary<string, ZipArchiveEntry>(StringComparer.Ordinal);
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                string path = entry.FullName;
                bool folder = path == "bin/" || path == "lib/" || path == "profiles/";
                int unixType = (entry.ExternalAttributes >> 16) & 0xF000;
                int windowsType = entry.ExternalAttributes & 0x450;
                if (!names.Add(path) ||
                    (unixType != 0 && unixType != (folder ? 0x4000 : 0x8000)) ||
                    (windowsType != 0 && windowsType != (folder ? 0x10 : 0)))
                    throw new InvalidDataException("The package archive contains an ambiguous or unsupported object.");

                if (folder)
                {
                    if (entry.Length != 0)
                        throw new InvalidDataException("The package archive directory is not empty metadata.");
                    continue;
                }

                InventoryEntry file = RequireFile(path);
                if (entry.Length != file.Length)
                    throw new InvalidDataException("The package archive entry differs from the signed inventory.");
                entries.Add(path, entry);
            }
            if (entries.Count != files.Count)
                throw new InvalidDataException("The package archive omits a signed inventory file.");
            return entries;
        }

        private InventoryEntry RequireFile(string path)
        {
            InventoryEntry file;
            if (path == null || !files.TryGetValue(path, out file) || path != file.Path)
                throw new InvalidDataException("The requested package file is absent from the signed inventory.");
            return file;
        }

        private static void VerifyContent(Stream input, InventoryEntry file, Stream output)
        {
            var buffer = new byte[65536];
            long remaining = file.Length;
            using (var sha256 = SHA256.Create())
            {
                int amount;
                while ((amount = input.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining))) != 0)
                {
                    remaining -= amount;
                    sha256.TransformBlock(buffer, 0, amount, null, 0);
                    if (output != null)
                        output.Write(buffer, 0, amount);
                }

                sha256.TransformFinalBlock(buffer, 0, 0);
                if (remaining != 0 || input.ReadByte() != -1 ||
                    !StringComparer.Ordinal.Equals(FormatDigest(sha256.Hash), file.Sha256))
                    throw new InvalidDataException("A package file differs from the signed inventory.");
            }
        }

        private static string Hash(byte[] bytes)
        {
            using (var sha256 = SHA256.Create())
                return FormatDigest(sha256.ComputeHash(bytes));
        }

        private static string FormatDigest(byte[] value)
        {
            return BitConverter.ToString(value).Replace("-", string.Empty);
        }

        private static string NormalizeHash(string value, string parameter)
        {
            if (value == null || value.Length != 64)
                throw new ArgumentException("Select an exact SHA-256 digest.", parameter);
            foreach (char c in value)
            {
                if (!(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'F') && !(c >= 'a' && c <= 'f'))
                    throw new ArgumentException("Select an exact SHA-256 digest.", parameter);
            }
            return value.ToUpperInvariant();
        }

        private sealed class InventoryEntry
        {
            internal readonly string Path;
            internal readonly string Sha256;
            internal readonly long Length;

            internal InventoryEntry(string path, string sha256, long length)
            {
                Path = path;
                Sha256 = sha256;
                Length = length;
            }
        }
    }
}
