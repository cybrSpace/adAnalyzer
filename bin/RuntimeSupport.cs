#if ADANALYZER_CONFIGURATION
using System;
using System.Collections;

namespace ADAnalyzer
{
    // Public methods deliberately expose no automatically serialized properties.
    // This is a serialization contract, not an access-control boundary.
    public sealed class ConfigurationState
    {
        private readonly object profile;

        public ConfigurationState(object profile)
        {
            if (profile == null)
            {
                throw new ArgumentNullException("profile");
            }

            this.profile = profile;
        }

        public object GetProfile()
        {
            return this.profile;
        }
    }

    // Reusable internal state without properties that serializers enumerate.
    public sealed class InternalState
    {
        private readonly object value;

        public InternalState(object value)
        {
            if (value == null)
            {
                throw new ArgumentNullException("value");
            }

            this.value = value;
        }

        public object GetValue()
        {
            return this.value;
        }
    }
}

namespace ADAnalyzer.Directory
{
    public static class DomainSettings
    {
        // The schema-defined quota at the domain root is a single 32-bit count.
        public static object BindMachineAccountQuota(string expectedRoot, object reportedRoot, object quota)
        {
            if (string.IsNullOrEmpty(expectedRoot) ||
                !string.Equals(expectedRoot, reportedRoot as string, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            if (quota is int && (int)quota >= 0 ||
                quota is uint && (uint)quota <= int.MaxValue ||
                quota is long && (long)quota >= 0 && (long)quota <= int.MaxValue)
            {
                return quota;
            }

            return null;
        }

        public static Hashtable EvaluateMachineAccountQuota(string target, long? quota, long maximum)
        {
            string status = "Unknown";
            if (quota.HasValue && quota.Value >= 0 && quota.Value <= int.MaxValue)
            {
                status = quota.Value > maximum ? "Fail" : "Pass";
            }

            return new Hashtable(StringComparer.OrdinalIgnoreCase)
            {
                { "RuleId", "DOMAIN.MACHINE_ACCOUNT_QUOTA" },
                { "Status", status },
                { "Severity", "High" },
                { "Category", "Domain" },
                { "Target", target },
                { "Evidence", new object[0] },
                { "Message", "Configured quota; join rights may also be delegated through directory ACLs." },
                { "Object", null },
                { "Applicability", "Configured" }
            };
        }
    }
}
#elif ADANALYZER_FILE_IDENTITY
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ADAnalyzer
{
    public static class MacFileIdentity
    {
        private const ushort AttrBitmapCount = 5;
        private const uint AttrCommonDeviceId = 0x00000002;
        private const uint AttrCommonFileId = 0x02000000;
        private const uint NoFollow = 1;
        private const int ResultSize = 16;
        private const int NoEntry = 2;
        private const int NotDirectory = 20;

        [StructLayout(LayoutKind.Sequential)]
        private struct AttributeList
        {
            public ushort BitmapCount;
            public ushort Reserved;
            public uint Common;
            public uint Volume;
            public uint Directory;
            public uint File;
            public uint Fork;
        }

        [DllImport("/usr/lib/libSystem.B.dylib", EntryPoint = "getattrlist", SetLastError = true)]
        private static extern int GetAttributes(
            [MarshalAs(UnmanagedType.LPUTF8Str)] string path,
            ref AttributeList attributes,
            [Out] byte[] result,
            UIntPtr resultSize,
            UIntPtr options);

        public static bool IsSameEntry(string source, string destination)
        {
            // Publication replaces the final entry itself.
            return IsSameObject(source, destination, NoFollow);
        }

        public static bool IsSameDirectory(string source, string destination)
        {
            // The staging and destination paths traverse links in their parent directories.
            return IsSameObject(source, destination, 0);
        }

        private static bool IsSameObject(string source, string destination, uint options)
        {
            int sourceDevice;
            ulong sourceId;
            int destinationDevice;
            ulong destinationId;
            return TryRead(source, options, out sourceDevice, out sourceId)
                && TryRead(destination, options, out destinationDevice, out destinationId)
                && sourceDevice == destinationDevice
                && sourceId == destinationId;
        }

        private static bool TryRead(string path, uint options, out int device, out ulong fileId)
        {
            var attributes = new AttributeList
            {
                BitmapCount = AttrBitmapCount,
                Common = AttrCommonDeviceId | AttrCommonFileId
            };
            var result = new byte[ResultSize];
            if (GetAttributes(path, ref attributes, result, new UIntPtr(ResultSize), new UIntPtr(options)) != 0)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == NoEntry || error == NotDirectory)
                {
                    device = 0;
                    fileId = 0;
                    return false;
                }

                throw new IOException(
                    "Could not verify the saved report destination identity.",
                    new Win32Exception(error));
            }

            // Darwin returns a length word followed by the requested fixed-size fields.
            if (BitConverter.ToUInt32(result, 0) != ResultSize)
            {
                throw new IOException("Could not verify the saved report destination identity.");
            }

            device = BitConverter.ToInt32(result, 4);
            fileId = BitConverter.ToUInt64(result, 8);
            return true;
        }
    }

    public static class WindowsDirectoryIdentity
    {
        private const uint BackupSemantics = 0x02000000;
        private const int FileIdInfo = 18;
        private const int FileNotFound = 2;
        private const int PathNotFound = 3;
        private const int InvalidDirectory = 267;
        private const string MetadataError = "Could not verify the saved report destination identity.";

        [StructLayout(LayoutKind.Sequential)]
        private struct Identity
        {
            public ulong VolumeSerial;
            public ulong FileIdLow;
            public ulong FileIdHigh;
        }

        [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode,
            ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle OpenDirectory(
            string path,
            uint access,
            FileShare share,
            IntPtr securityAttributes,
            FileMode mode,
            uint flags,
            IntPtr templateFile);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(
            SafeFileHandle handle, int informationClass, out Identity identity, uint bufferSize);

        public static bool IsSameDirectory(string source, string destination)
        {
            Identity sourceIdentity;
            Identity destinationIdentity;
            return TryRead(source, out sourceIdentity) && TryRead(destination, out destinationIdentity)
                && sourceIdentity.VolumeSerial == destinationIdentity.VolumeSerial
                && sourceIdentity.FileIdLow == destinationIdentity.FileIdLow
                && sourceIdentity.FileIdHigh == destinationIdentity.FileIdHigh;
        }

        private static bool TryRead(string path, out Identity identity)
        {
            // Open a metadata-only handle and follow the parent junction as the writer would.
            using (var directory = OpenDirectory(path, 0, FileShare.ReadWrite | FileShare.Delete,
                IntPtr.Zero, FileMode.Open, BackupSemantics, IntPtr.Zero))
            {
                if (directory.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == FileNotFound || error == PathNotFound || error == InvalidDirectory)
                    {
                        identity = default(Identity);
                        return false;
                    }
                    throw new IOException(MetadataError, new Win32Exception(error));
                }
                if (!GetFileInformationByHandleEx(directory, FileIdInfo, out identity,
                    (uint)Marshal.SizeOf(typeof(Identity))))
                {
                    throw new IOException(MetadataError, new Win32Exception(Marshal.GetLastWin32Error()));
                }
                if (identity.FileIdLow == 0 && identity.FileIdHigh == 0)
                {
                    throw new IOException(MetadataError);
                }
                return true;
            }
        }
    }
}
#elif ADANALYZER_JOURNAL_LEASE
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;

namespace ADAnalyzer
{
    public sealed class JournalLease : IDisposable
    {
        private readonly object gate = new object();
        private readonly string path;
        private readonly string planId;
        private readonly string server;
        private readonly object owner;
        private FileStream stream;
        private string journalId;
        private string initialJson;
        private bool fileExpected;

        private JournalLease(string path, string planId, string server, object owner)
        {
            this.path = path;
            this.planId = planId;
            this.server = server;
            this.owner = owner;
            this.stream = File.Open(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }

        public static JournalLease Open(string path, string planId, string server, object owner)
        {
            if (String.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path))
            {
                throw new ArgumentException("An absolute journal path is required.", "path");
            }
            if (owner == null)
            {
                throw new ArgumentNullException("owner");
            }
            return new JournalLease(Path.GetFullPath(path), planId, server, owner);
        }

        public bool IsOwnedBy(object owner)
        {
            return Object.ReferenceEquals(this.owner, owner);
        }

        public void BindInitialRecord(string journalId, string json, bool fileExists)
        {
            RequireOpen();
            if (this.initialJson != null)
            {
                throw new InvalidOperationException("The remediation journal identity is already bound.");
            }
            if (String.IsNullOrEmpty(journalId) || String.IsNullOrEmpty(json))
            {
                throw new ArgumentException("A journal identity and initial record are required.");
            }
            this.journalId = journalId;
            this.initialJson = json;
            this.fileExpected = fileExists;
        }

        public IDisposable EnterOperation()
        {
            if (Monitor.IsEntered(this.gate))
            {
                throw new InvalidOperationException("A remediation journal operation is active.");
            }
            Monitor.Enter(this.gate);
            try
            {
                RequireOpen();
                return new Operation(this.gate);
            }
            catch
            {
                Monitor.Exit(this.gate);
                throw;
            }
        }

        public string GetPath()
        {
            RequireOpen();
            return this.path;
        }

        public string GetInitialJson()
        {
            RequireOpen();
            return this.initialJson;
        }

        public bool ExpectsFile()
        {
            RequireOpen();
            return this.fileExpected;
        }

        public void MarkWritten()
        {
            RequireOpen();
            this.fileExpected = true;
        }

        public bool MatchesIdentity(string planId, string server, string journalId)
        {
            RequireOpen();
            return String.Equals(this.planId, planId, StringComparison.OrdinalIgnoreCase)
                && String.Equals(this.server, server, StringComparison.OrdinalIgnoreCase)
                && String.Equals(this.journalId, journalId, StringComparison.OrdinalIgnoreCase);
        }

        public void Dispose()
        {
            if (Monitor.IsEntered(this.gate))
            {
                throw new InvalidOperationException("A remediation journal operation is active.");
            }
            lock (this.gate)
            {
                FileStream owner = this.stream;
                this.stream = null;
                this.initialJson = null;
                if (owner != null)
                {
                    owner.Dispose();
                }
            }
        }

        private void RequireOpen()
        {
            if (this.stream == null)
            {
                throw new ObjectDisposedException("JournalLease");
            }
        }

        private sealed class Operation : IDisposable
        {
            private object gate;

            public Operation(object gate)
            {
                this.gate = gate;
            }

            public void Dispose()
            {
                if (this.gate != null)
                {
                    Monitor.Exit(this.gate);
                    this.gate = null;
                }
            }
        }
    }

    // The persistent account reservation is independent of the caller's journal.
    // A missing disposition after reservation is treated as uncertain on restart.
    public sealed class AccountEffectReservation
    {
        private const int MaxRecordBytes = 1024;
        private const string FailureContextKey = "ADAnalyzer.RemediationReservation";
        private static readonly Encoding RecordEncoding = new UTF8Encoding(false, true);
        private readonly string path;
        private readonly string record;
        private readonly Guid account;
        private readonly Guid attempt;
        private bool mayHaveDispatched;

        private AccountEffectReservation(string path, string record, Guid account, Guid attempt)
        {
            this.path = path;
            this.record = record;
            this.account = account;
            this.attempt = attempt;
        }

        public static AccountEffectReservation Acquire(string directory, Guid account, bool undo)
        {
            string path = ReservationPath(directory, account);
            Guid attempt = Guid.NewGuid();
            string record = "Status=Uncertain\n"
                + "AttemptId=" + attempt.ToString("D") + "\n"
                + "Account=" + account.ToString("D") + "\n"
                + "Operation=" + (undo ? "Undo" : "Apply") + "\n"
                + "CreatedUtc=" + DateTimeOffset.UtcNow.ToString("o", CultureInfo.InvariantCulture) + "\n"
                + "LastConfirmedStep=AccountReserved\n";

            FileStream stream;
            try
            {
                // CreateNew is the only admission decision. An unreadable or
                // incomplete existing reservation also prevents dispatch.
                stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read,
                    4096, FileOptions.WriteThrough);
            }
            catch (IOException failure)
            {
                if (File.Exists(path) || Directory.Exists(path))
                {
                    throw new InvalidOperationException(ConflictMessage(path, account), failure);
                }
                throw;
            }
            catch (UnauthorizedAccessException failure)
            {
                if (File.Exists(path) || Directory.Exists(path))
                {
                    throw new InvalidOperationException(ConflictMessage(path, account), failure);
                }
                throw;
            }

            // Keep any file that survives a failed write or flush. Its owner
            // cannot prove that a complete reservation was established.
            using (stream)
            {
                byte[] bytes = RecordEncoding.GetBytes(record);
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true);
            }
            return new AccountEffectReservation(path, record, account, attempt);
        }

        public static Dictionary<string, object> Inspect(string directory, Guid account)
        {
            string path = ReservationPath(directory, account);
            Dictionary<string, object> observation = new Dictionary<string, object>
            {
                { "Status", "Indeterminate" },
                { "AttemptId", null },
                { "Operation", null },
                { "CreatedUtc", null },
                { "LastConfirmedStep", null }
            };
            try
            {
                if (Environment.OSVersion.Platform == PlatformID.Win32NT
                    && !IsFixedInspectionDirectory(directory))
                {
                    return observation;
                }
                File.GetAttributes(path);
            }
            catch (FileNotFoundException)
            {
                if (Directory.Exists(directory))
                {
                    observation["Status"] = "NotObserved";
                }
                return observation;
            }
            catch (IOException)
            {
                return observation;
            }
            catch (UnauthorizedAccessException)
            {
                return observation;
            }

            // A record observed here can disappear or become unreadable before
            // the bounded read. Preserve Indeterminate in that case.
            Guid attempt;
            string operation;
            DateTimeOffset created;
            if (TryReadValidatedRecord(path, account, out attempt, out operation, out created))
            {
                observation["Status"] = "Held";
                observation["AttemptId"] = attempt;
                observation["Operation"] = operation;
                observation["CreatedUtc"] = created;
                observation["LastConfirmedStep"] = "AccountReserved";
            }
            return observation;
        }

        private static bool TryReadValidatedRecord(string path, Guid account, out Guid attempt,
            out string operation, out DateTimeOffset created)
        {
            attempt = Guid.Empty;
            operation = null;
            created = default(DateTimeOffset);
            string record = ReadRecord(path);
            if (record == null)
            {
                return false;
            }
            string[] lines = record.Split('\n');
            if (lines.Length == 7
                && lines[0] == "Status=Uncertain"
                && lines[1].StartsWith("AttemptId=", StringComparison.Ordinal)
                && Guid.TryParseExact(lines[1].Substring("AttemptId=".Length), "D", out attempt)
                && attempt != Guid.Empty
                && lines[2] == "Account=" + account.ToString("D")
                && (lines[3] == "Operation=Apply" || lines[3] == "Operation=Undo")
                && lines[4].StartsWith("CreatedUtc=", StringComparison.Ordinal)
                && DateTimeOffset.TryParseExact(lines[4].Substring("CreatedUtc=".Length), "o",
                    CultureInfo.InvariantCulture, DateTimeStyles.None, out created)
                && created.Offset == TimeSpan.Zero
                && lines[5] == "LastConfirmedStep=AccountReserved"
                && lines[6] == String.Empty)
            {
                operation = lines[3].Substring("Operation=".Length);
                return true;
            }
            return false;
        }

        private static bool IsFixedInspectionDirectory(string directory)
        {
            string root = Path.GetPathRoot(directory);
            if (root == null || root.Length != 3 || root[1] != ':' || new DriveInfo(root).DriveType != DriveType.Fixed)
            {
                return false;
            }

            // Inspect ancestors before descendants so a redirected path cannot
            // lead this low-level read into a different authority or drive.
            Stack<DirectoryInfo> components = new Stack<DirectoryInfo>();
            for (DirectoryInfo component = new DirectoryInfo(directory); component != null; component = component.Parent)
            {
                components.Push(component);
            }
            foreach (DirectoryInfo component in components)
            {
                if ((component.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    return false;
                }
            }
            return true;
        }

        private static string ReservationPath(string directory, Guid account)
        {
            if (account == Guid.Empty)
            {
                throw new ArgumentException("A canonical account GUID is required.", "account");
            }
            if (String.IsNullOrEmpty(directory) || !Path.IsPathRooted(directory))
            {
                throw new ArgumentException("The remediation authority must use a local absolute path.", "directory");
            }
            return Path.Combine(directory, account.ToString("N") + ".hold");
        }

        public void BeginDispatch()
        {
            if (mayHaveDispatched)
            {
                throw new InvalidOperationException("This account reservation already admitted a dispatch.");
            }
            // Verify ownership again immediately before entering the provider.
            RequireOwnedRecord();
            mayHaveDispatched = true;
        }

        public void ReleaseBeforeDispatch()
        {
            if (!mayHaveDispatched)
            {
                Release();
            }
        }

        public void TryAttachFailureContext(Exception failure)
        {
            if (!mayHaveDispatched || failure == null)
            {
                return;
            }

            try
            {
                // Exception implementations can supply executable or read-only
                // Data. Optional diagnostics must keep the original failure.
                var property = failure.GetType().GetProperty("Data");
                var getter = property == null ? null : property.GetGetMethod();
                if (getter == null || getter.DeclaringType != typeof(Exception))
                {
                    return;
                }

                IDictionary data = failure.Data;
                if (!data.IsReadOnly && !data.Contains(FailureContextKey))
                {
                    data.Add(FailureContextKey, new Dictionary<string, object>
                    {
                        { "ObjectGuid", account },
                        { "AttemptId", attempt },
                        { "Status", "Uncertain" },
                        { "LastConfirmedStep", "AccountReserved" }
                    });
                }
            }
            catch (Exception)
            {
                // Preserve the original exception if its metadata is unavailable.
            }
        }

        public void ReleaseAfterRecordedCompletion()
        {
            if (!mayHaveDispatched)
            {
                throw new InvalidOperationException("No account dispatch was recorded for this reservation.");
            }

            try
            {
                Release();
            }
            catch (Exception failure)
            {
                throw new InvalidOperationException(
                    "The verified result was recorded, but the account reservation could not be released.", failure);
            }
        }

        private void Release()
        {
            RequireOwnedRecord();
            File.Delete(path);
        }

        private void RequireOwnedRecord()
        {
            if (!String.Equals(ReadRecord(path), record, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("The remediation account reservation changed or is unavailable.");
            }
        }

        private static string ConflictMessage(string path, Guid account)
        {
            string message = "An earlier remediation attempt for account " + account.ToString("D")
                + " is active or Uncertain. No directory write was attempted.";
            Guid attempt;
            string operation;
            DateTimeOffset created;
            // Occupancy blocks admission even when the record cannot support an attempt ID.
            if (TryReadValidatedRecord(path, account, out attempt, out operation, out created))
            {
                message += " Attempt " + attempt.ToString("D") + ". Last confirmed step: AccountReserved.";
            }
            return message;
        }

        private static string ReadRecord(string path)
        {
            try
            {
                if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                {
                    return null;
                }
                using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete))
                {
                    long length = stream.Length;
                    if (length < 1 || length > MaxRecordBytes)
                    {
                        return null;
                    }
                    byte[] bytes = new byte[(int)length];
                    int offset = 0;
                    while (offset < bytes.Length)
                    {
                        int count = stream.Read(bytes, offset, bytes.Length - offset);
                        if (count == 0)
                        {
                            return null;
                        }
                        offset += count;
                    }
                    return stream.ReadByte() == -1 ? RecordEncoding.GetString(bytes) : null;
                }
            }
            catch (IOException)
            {
                return null;
            }
            catch (UnauthorizedAccessException)
            {
                return null;
            }
            catch (DecoderFallbackException)
            {
                return null;
            }
        }
    }
}
#elif ADANALYZER_JSON_TEXT
using System;
using System.IO;
using System.Text;

namespace ADAnalyzer
{
    public static class JsonTextDecoder
    {
        public static string Decode(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0)
            {
                return String.Empty;
            }

            Encoding encoding;
            int offset = 0;

            // The little-endian UTF-32 preamble starts with the UTF-16 preamble.
            if (bytes.Length >= 4 &&
                bytes[0] == 0xFF && bytes[1] == 0xFE && bytes[2] == 0 && bytes[3] == 0)
            {
                encoding = new UTF32Encoding(false, false, true);
                offset = 4;
            }
            else if (bytes.Length >= 4 &&
                bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0xFE && bytes[3] == 0xFF)
            {
                encoding = new UTF32Encoding(true, false, true);
                offset = 4;
            }
            else if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            {
                encoding = new UnicodeEncoding(false, false, true);
                offset = 2;
            }
            else if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            {
                encoding = new UnicodeEncoding(true, false, true);
                offset = 2;
            }
            else
            {
                encoding = new UTF8Encoding(false, true);
                if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
                {
                    offset = 3;
                }
            }

            try
            {
                return encoding.GetString(bytes, offset, bytes.Length - offset);
            }
            catch (DecoderFallbackException)
            {
                // The runtime exception can include bytes from the input.
                throw new InvalidDataException("JSON input contains invalid encoded text.");
            }
        }
    }
}
#elif ADANALYZER_REMEDIATION_PREVIEW
using System;

namespace ADAnalyzer.Remediation
{
    public sealed class PreviewAction
    {
        public PreviewAction(Guid actionId, Guid objectGuid, string distinguishedName, string server,
            bool? reviewedEnabled)
        {
            ActionId = actionId;
            ObjectGuid = objectGuid;
            DistinguishedName = distinguishedName;
            Server = server;
            ReviewedEnabled = reviewedEnabled;
        }

        public Guid ActionId { get; private set; }
        public Guid ObjectGuid { get; private set; }
        public string DistinguishedName { get; private set; }
        public string Server { get; private set; }
        public string Action { get { return "DisableAccount"; } }
        public bool? ReviewedEnabled { get; private set; }
        public bool ProposedEnabled { get { return false; } }
        public bool CurrentStateVerified { get { return false; } }
        public bool PostconditionVerified { get { return false; } }
        public string NextVerification
        {
            get { return "Verify the account's current state independently before any separate approval."; }
        }
    }
}
#elif ADANALYZER_REVIEWED_PLAN
using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Management.Automation;
using System.Numerics;
using System.Reflection;

namespace ADAnalyzer
{
    public static class ReviewedPlanInput
    {
        private const int MaximumDepth = 40;
        private const string PassiveDataRequired = "Reviewed remediation plans must contain only passive data.";
        private const string InvalidConsentTarget =
            "Remediation target distinguished name is missing or differs from the verified identity.";
        private const PSMemberTypes ExtendedScalarMembers = PSMemberTypes.AliasProperty | PSMemberTypes.NoteProperty |
            PSMemberTypes.ScriptProperty | PSMemberTypes.CodeProperty | PSMemberTypes.ScriptMethod | PSMemberTypes.CodeMethod;
        private static readonly Type HalfType = typeof(object).Assembly.GetType("System.Half");
        private static readonly Type Signed128Type = typeof(object).Assembly.GetType("System.Int128");
        private static readonly Type Unsigned128Type = typeof(object).Assembly.GetType("System.UInt128");
        private static readonly PropertyInfo HashtableComparer = typeof(Hashtable).GetProperty(
            "EqualityComparer", BindingFlags.Instance | BindingFlags.NonPublic);
        // OrderedDictionary keeps its comparer private on both supported .NET families.
        private static readonly FieldInfo OrderedComparer = typeof(OrderedDictionary).GetField(
            "_comparer", BindingFlags.Instance | BindingFlags.NonPublic);

        public static object Capture(PSObject plan)
        {
            return CaptureValue(plan, 0);
        }

        private static object CaptureValue(object value, int depth)
        {
            if (value == null)
            {
                return null;
            }
            if (depth > MaximumDepth)
            {
                throw new ArgumentException(PassiveDataRequired);
            }

            PSObject input = PSObject.AsPSObject(value);
            object data = input.BaseObject;
            Type type = data.GetType();
            if (type == typeof(PSCustomObject))
            {
                return CaptureRecord(input, depth);
            }
            if (type == typeof(Hashtable) || type == typeof(OrderedDictionary) ||
                (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Dictionary<,>) &&
                    type.GetGenericArguments()[0] == typeof(string)))
            {
                return CaptureDictionary((IDictionary)data, type, depth);
            }
            if (type.IsArray)
            {
                var array = (Array)data;
                if (array.Rank != 1)
                {
                    throw new ArgumentException(PassiveDataRequired);
                }

                var copy = new object[array.Length];
                int lowerBound = array.GetLowerBound(0);
                for (int index = 0; index < copy.Length; index++)
                {
                    copy[index] = CaptureValue(array.GetValue(lowerBound + index), depth + 1);
                }
                return copy;
            }
            if (type.IsPrimitive || type.IsEnum || type == typeof(string) || type == typeof(decimal) ||
                type == typeof(Guid) || type == typeof(DateTime) || type == typeof(DateTimeOffset) ||
                type == typeof(TimeSpan) || type == typeof(BigInteger) || type == HalfType ||
                type == Signed128Type || type == Unsigned128Type)
            {
                foreach (PSMemberInfo member in input.Members.Match("*", ExtendedScalarMembers))
                {
                    if (member.IsInstance)
                    {
                        throw new ArgumentException(PassiveDataRequired);
                    }
                }
                return data;
            }

            throw new ArgumentException(PassiveDataRequired);
        }

        private static PSObject CaptureRecord(PSObject input, int depth)
        {
            var copy = new PSObject();
            foreach (PSPropertyInfo property in input.Properties)
            {
                if (property.GetType() != typeof(PSNoteProperty))
                {
                    bool isConsentTarget = String.Equals(property.Name, "DistinguishedName", StringComparison.OrdinalIgnoreCase);
                    throw new ArgumentException(isConsentTarget ? InvalidConsentTarget : PassiveDataRequired);
                }
                copy.Properties.Add(new PSNoteProperty(property.Name, CaptureValue(property.Value, depth + 1)));
            }
            return copy;
        }

        private static OrderedDictionary CaptureDictionary(IDictionary input, Type type, int depth)
        {
            var copy = new OrderedDictionary(ReadStandardComparer(input, type));
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry entry in input)
            {
                string name = entry.Key as string;
                if (String.IsNullOrEmpty(name) || !names.Add(name))
                {
                    throw new ArgumentException(PassiveDataRequired);
                }
                copy.Add(name, CaptureValue(entry.Value, depth + 1));
            }
            return copy;
        }

        private static StringComparer ReadStandardComparer(IDictionary input, Type type)
        {
            // The exact supported native types are checked before reaching this method.
            // Read their comparer references without looking up any caller-owned keys.
            object comparer;
            if (type == typeof(Hashtable) && HashtableComparer != null)
            {
                comparer = HashtableComparer.GetValue(input, null);
            }
            else if (type == typeof(OrderedDictionary) && OrderedComparer != null)
            {
                comparer = OrderedComparer.GetValue(input);
            }
            else if (type.IsGenericType)
            {
                comparer = type.GetProperty("Comparer").GetValue(input, null);
            }
            else
            {
                throw new ArgumentException(PassiveDataRequired);
            }

            if (comparer == null || Object.ReferenceEquals(comparer, EqualityComparer<string>.Default))
            {
                return StringComparer.Ordinal;
            }
            var standard = comparer as StringComparer;
            if (standard == null || standard.GetType().Assembly != typeof(string).Assembly)
            {
                throw new ArgumentException(PassiveDataRequired);
            }
            return standard;
        }
    }
}
#else
#error Select an ADAnalyzer runtime support group.
#endif
