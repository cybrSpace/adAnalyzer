using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Globalization;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

#if ADANALYZER_INSTALLER
namespace ADAnalyzer.Packaging.Windows
#else
namespace ADAnalyzer.Assessment
#endif
{
    public sealed class CheckpointProfile
    {
        private readonly string root;

        public CheckpointProfile(string root)
        {
            if (root == null || root.Length < 4 || root.Length > 259 ||
                !IsDriveLetter(root[0]) || root[1] != ':' || root[2] != '\\')
                throw new ArgumentException("Select an exact absolute Windows checkpoint directory.", "root");

            foreach (string component in root.Substring(3).Split('\\'))
                CheckpointDirectory.ValidateComponent(component, "root");
            this.root = char.ToUpperInvariant(root[0]) + root.Substring(1);
        }

        public void Verify()
        {
            using (Open())
            {
            }
        }

        internal CheckpointDirectory Open()
        {
            return CheckpointDirectory.Open(root);
        }

        internal CheckpointDirectory OpenCoordinatorRoot()
        {
            return CheckpointDirectory.Open(root, coordinator: true);
        }

        internal CheckpointDirectory OpenInstallationRoot()
        {
            return CheckpointDirectory.Open(root, true);
        }

#if ADANALYZER_INSTALLER
        internal CheckpointDirectory ProvisionCurrentUserInstallationRoot()
        {
            return CheckpointDirectory.ProvisionCurrentUserInstallationRoot(root);
        }
#endif

        private static bool IsDriveLetter(char value)
        {
            return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z');
        }
    }

    internal sealed partial class CheckpointDirectory : IDisposable
    {
        private const uint ReadAttributes = 0x80;
        private const uint ListDirectory = 0x1;
        private const uint AddFile = 0x2;
        private const uint AddSubdirectory = 0x4;
        private const uint DeleteAccess = 0x00010000;
        private const uint ReadControl = 0x00020000;
        private const uint Synchronize = 0x00100000;
        private const uint GenericRead = 0x80000000;
        private const uint GenericWrite = 0x40000000;
        private const uint Existing = 1;
        private const uint New = 2;
        private const uint ExistingOrNew = 3;
        private const uint DirectoryRequest = 0x1;
        private const uint NonDirectoryRequest = 0x40;
        private const uint Synchronous = 0x20;
        private const uint OpenReparsePoint = 0x00200000;
        private const uint BackupSemantics = 0x02000000;
        private const uint ReadShare = 0x1;
        private const uint WriteShare = 0x2;
        private const int FullControl = (int)FileSystemRights.FullControl;
        private const uint FileObject = 1;
        private const uint OwnerAndDacl = 0x5;
        private const uint DriveFixed = 3;
        private const int RenameInformation = 10;
        private const int FileDispositionInfo = 4;
        private const int NameCollision = unchecked((int)0xC0000035);
        private const int SharingViolation = unchecked((int)0xC0000043);
        private const string ScanLeaseName = "scan.lease";

        private readonly object gate = new object();
        private readonly List<SafeFileHandle> handles;
        private readonly SecurityIdentifier owner;
        private readonly HashSet<FileStream> staging = new HashSet<FileStream>();
        private bool disposed;

        private CheckpointDirectory(string path, SecurityIdentifier owner, List<SafeFileHandle> handles)
        {
            StoreId = ReadStoreId(handles[handles.Count - 1]);
            Root = path;
            OwnerSid = owner.Value;
            this.owner = owner;
            this.handles = handles;
        }

        internal string Root { get; private set; }
        internal string OwnerSid { get; private set; }
        internal string StoreId { get; private set; }

        private static string ReadStoreId(SafeFileHandle handle)
        {
            FileInformation identity;
            if (!GetFileInformationByHandle(handle, out identity))
                throw LastError("Could not bind the checkpoint directory identity.");
            return string.Format(CultureInfo.InvariantCulture, "{0:X8}/{1:X8}{2:X8}",
                identity.VolumeSerial, identity.FileIndexHigh, identity.FileIndexLow);
        }

        internal static CheckpointDirectory Open(string root, bool allowSubdirectory = false, bool coordinator = false)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("Protected checkpoint storage requires Windows.");

            SecurityIdentifier owner = CurrentOwner();
            uint access = ReadControl | AddFile;
            if (allowSubdirectory)
                access |= AddSubdirectory;
            var handles = OpenExistingTree(root, access, coordinator);
            try
            {
                if (coordinator)
                {
                    for (int index = 0; index < handles.Count - 1; index++)
                        VerifyCoordinatorAncestor(handles[index], owner, index == handles.Count - 2);
                }
                VerifyPrivateAcl(handles[handles.Count - 1], owner);
                return new CheckpointDirectory(root, owner, handles);
            }
            catch
            {
                CloseHandles(handles);
                throw;
            }
        }

        private static List<SafeFileHandle> OpenExistingTree(string root, uint finalAccess, bool readAncestorSecurity = false)
        {
            string path = root.Substring(0, 3);
            if (GetDriveTypeW(path) != DriveFixed)
                throw new IOException("The checkpoint directory must be on a fixed local NTFS volume.");

            var handles = new List<SafeFileHandle>();
            try
            {
                // A directory-data handle participates in sharing checks.
                uint treeAccess = ListDirectory | ReadAttributes | (readAncestorSecurity ? ReadControl : 0);
                var volume = CreateFileW(path, treeAccess, ReadShare | WriteShare, IntPtr.Zero,
                    3, BackupSemantics | OpenReparsePoint, IntPtr.Zero);
                handles.Add(volume);
                if (volume.IsInvalid)
                    throw LastError("The checkpoint volume could not be opened.");
                VerifyObject(volume, path, true);
                VerifyVolume(volume);

                // Open each name relative to the previously verified directory.
                var components = root.Substring(3).Split('\\');
                foreach (string component in components)
                {
                    path = Path.Combine(path, component);
                    uint access = treeAccess;
                    if (path == root)
                        access |= finalAccess;
                    var handle = OpenRelative(handles[handles.Count - 1], component, access,
                        ReadShare | WriteShare, Existing, DirectoryRequest, IntPtr.Zero);
                    handles.Add(handle);
                    VerifyObject(handle, path, true);
                }
                return handles;
            }
            catch
            {
                CloseHandles(handles);
                throw;
            }
        }

        internal void RequireOwner()
        {
            lock (gate)
                RequireOwnerLocked();
        }

        private void RequireOwnerLocked()
        {
            if (disposed)
                throw new ObjectDisposedException("CheckpointDirectory");
            if (!owner.Equals(CurrentOwner()))
                throw new UnauthorizedAccessException("The checkpoint directory requires the originating Windows user.");
            VerifyObject(handles[handles.Count - 1], Root, true);
            VerifyPrivateAcl(handles[handles.Count - 1], owner);
        }

        internal SafeFileHandle TryAcquireScanLease(bool create = true)
        {
            lock (gate)
            {
                RequireOwnerLocked();
                GCHandle security = default(GCHandle);
                SafeFileHandle handle = null;
                try
                {
                    if (create)
                        security = GCHandle.Alloc(NewPrivateFileDescriptor(), GCHandleType.Pinned);
                    // The worker keeps this handle and the approved directory until settlement.
                    handle = OpenRelative(handles[handles.Count - 1], ScanLeaseName,
                        GenericRead | ReadAttributes | ReadControl, 0, create ? ExistingOrNew : Existing, NonDirectoryRequest,
                        security.IsAllocated ? security.AddrOfPinnedObject() : IntPtr.Zero, true);
                    if (handle == null)
                        return null;

                    FileInformation information = VerifyObject(handle, Path.Combine(Root, ScanLeaseName), false);
                    VerifyPrivateAcl(handle, owner);
                    if (information.FileSizeHigh != 0 || information.FileSizeLow != 0)
                        throw new IOException("The checkpoint scan lease must be an empty file.");

                    SafeFileHandle lease = handle;
                    handle = null;
                    return lease;
                }
                finally
                {
                    if (handle != null)
                        handle.Dispose();
                    if (security.IsAllocated)
                        security.Free();
                }
            }
        }

        internal FileStream OpenChild(string name, FileMode mode, FileAccess access)
        {
            ValidateComponent(name, "name");
            bool create = mode == FileMode.CreateNew &&
                (access == FileAccess.Write || access == FileAccess.ReadWrite);
            if (!create && (mode != FileMode.Open || access != FileAccess.Read))
                throw new ArgumentException("Select a new staging file or an existing read-only checkpoint.");

            lock (gate)
            {
                RequireOwnerLocked();
                SafeFileHandle handle = null;
                GCHandle security = default(GCHandle);
                try
                {
                    if (create)
                        security = GCHandle.Alloc(NewPrivateFileDescriptor(), GCHandleType.Pinned);
                    uint rights = ReadAttributes | ReadControl;
                    if (access != FileAccess.Write)
                        rights |= GenericRead;
                    if (create)
                        rights |= GenericWrite | DeleteAccess;
                    handle = OpenRelative(handles[handles.Count - 1], name, rights,
                        create ? 0 : ReadShare, create ? New : Existing, NonDirectoryRequest,
                        security.IsAllocated ? security.AddrOfPinnedObject() : IntPtr.Zero);
                    VerifyObject(handle, Path.Combine(Root, name), false);
                    VerifyPrivateAcl(handle, owner);
                    var stream = new FileStream(handle, access);
                    handle = null;
                    if (create)
                        staging.Add(stream);
                    return stream;
                }
                finally
                {
                    if (handle != null)
                        handle.Dispose();
                    if (security.IsAllocated)
                        security.Free();
                }
            }
        }

        internal bool DiscardAuthenticatedChild(string name, Action<FileStream> authenticate)
        {
            ValidateComponent(name, "name");
            if (authenticate == null)
                throw new ArgumentNullException("authenticate");
            lock (gate)
            {
                RequireOwnerLocked();
                SafeFileHandle handle;
                try
                {
                    handle = OpenRelative(handles[handles.Count - 1], name,
                        GenericRead | ReadControl | DeleteAccess, 0, Existing, NonDirectoryRequest, IntPtr.Zero);
                }
                catch (FileNotFoundException)
                {
                    return false;
                }
                using (handle)
                {
                    VerifyObject(handle, Path.Combine(Root, name), false);
                    VerifyPrivateAcl(handle, owner);
                    using (var stream = new FileStream(handle, FileAccess.Read))
                    {
                        authenticate(stream);
                        RequireOwnerLocked();
                        VerifyPrivateAcl(handle, owner);
                        Discard(handle);
                    }
                    return true;
                }
            }
        }

        internal bool CommitChild(FileStream staged, string destinationName)
        {
            ValidateComponent(destinationName, "destinationName");
            lock (gate)
            {
                RequireStage(staged);
                VerifyPrivateAcl(staged.SafeFileHandle, owner);
                bool committed = RenameRelative(handles[handles.Count - 1], staged.SafeFileHandle, destinationName,
                    "Could not commit the checkpoint without replacing an existing record.");
                if (committed)
                    staging.Remove(staged);
                return committed;
            }
        }

        private static bool RenameRelative(SafeFileHandle parent, SafeFileHandle child, string destinationName,
            string failureMessage)
        {
            var name = destinationName.ToCharArray();
            int nameOffset = Marshal.OffsetOf(typeof(FileRenameHeader), "FirstCharacter").ToInt32();
            int bufferLength = nameOffset + (name.Length + 1) * sizeof(char);
            IntPtr buffer = Marshal.AllocHGlobal(bufferLength);
            try
            {
                var header = new FileRenameHeader
                {
                    ReplaceIfExists = 0,
                    RootDirectory = parent.DangerousGetHandle(),
                    FileNameLength = (uint)(name.Length * sizeof(char))
                };
                Marshal.StructureToPtr(header, buffer, false);
                Marshal.Copy(name, 0, IntPtr.Add(buffer, nameOffset), name.Length);
                Marshal.WriteInt16(buffer, nameOffset + name.Length * sizeof(char), 0);
                IoStatus status;
                int result = NtSetInformationFile(child, out status, buffer, (uint)bufferLength, RenameInformation);
                if (result == NameCollision)
                    return false;
                if (result != 0)
                    throw NativeError(failureMessage, result);
                return true;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        internal void DiscardChild(FileStream staged)
        {
            lock (gate)
            {
                RequireStage(staged);
                Discard(staged.SafeFileHandle);
                staging.Remove(staged);
            }
        }

        internal string GetProtectedChildIdentity(FileStream input, string name)
        {
            ValidateComponent(name, "name");
            lock (gate)
            {
                RequireOwnerLocked();
                var handle = input.SafeFileHandle;
                var identity = VerifyObject(handle, Path.Combine(Root, name), false);
                VerifyPrivateAcl(handle, owner);
                return string.Format(CultureInfo.InvariantCulture, "{0:X8}/{1:X8}{2:X8}/{3:X8}{4:X8}",
                    identity.VolumeSerial, identity.FileIndexHigh, identity.FileIndexLow,
                    identity.CreationTime.dwHighDateTime, identity.CreationTime.dwLowDateTime);
            }
        }

        private void RequireStage(FileStream staged)
        {
            RequireOwnerLocked();
            if (staged == null || !staging.Contains(staged))
                throw new ArgumentException("Select an uncommitted staging file opened by this directory.", "staged");
        }

        private static void Discard(SafeFileHandle handle)
        {
            byte deleteFile = 1;
            if (!SetFileInformationByHandle(handle, FileDispositionInfo, ref deleteFile, sizeof(byte)))
                throw LastError("Could not discard the owned checkpoint staging file.");
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed)
                    return;

                disposed = true;
                ExceptionDispatchInfo failure = null;
                foreach (var stream in staging)
                {
                    try
                    {
                        stream.Dispose();
                    }
                    catch (Exception error)
                    {
                        if (failure == null)
                            failure = ExceptionDispatchInfo.Capture(error);
                    }
                }
                staging.Clear();
                CloseHandles(handles);
                if (failure != null)
                    failure.Throw();
            }
        }

        private static void CloseHandles(List<SafeFileHandle> handles)
        {
            for (int i = handles.Count - 1; i >= 0; i--)
                handles[i].Dispose();
        }

        private static SecurityIdentifier CurrentOwner()
        {
            // NT path ownership and user-scoped protection must both refer to the
            // actual worker process identity.
            using (WindowsIdentity impersonation = WindowsIdentity.GetCurrent(true))
            {
                if (impersonation != null)
                    throw new UnauthorizedAccessException("Checkpoint storage requires the originating process identity.");
            }

            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                SecurityIdentifier sid = identity.User;
                if (sid == null)
                    throw new UnauthorizedAccessException("The originating Windows user could not be verified.");
                return sid;
            }
        }

        internal static void ValidateComponent(string name, string parameter)
        {
            if (string.IsNullOrEmpty(name) || name.Length > 255 ||
                name.EndsWith(".", StringComparison.Ordinal) || name.EndsWith(" ", StringComparison.Ordinal))
                throw new ArgumentException("Checkpoint paths require ordinary Windows names.", parameter);
            foreach (char character in name)
            {
                if (char.IsControl(character) || "<>:\"/\\|?*".IndexOf(character) >= 0)
                    throw new ArgumentException("Checkpoint paths require ordinary Windows names.", parameter);
            }

            string device = name.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
            if (device == "CON" || device == "PRN" || device == "AUX" || device == "NUL" ||
                device == "CONIN$" || device == "CONOUT$" ||
                (device.Length == 4 &&
                 (device.StartsWith("COM", StringComparison.Ordinal) || device.StartsWith("LPT", StringComparison.Ordinal)) &&
                 "123456789\u00b9\u00b2\u00b3".IndexOf(device[3]) >= 0))
                throw new ArgumentException("Checkpoint paths cannot name a DOS device.", parameter);
        }

        private static SafeFileHandle OpenRelative(SafeFileHandle parent, string name, uint access, uint share,
            uint disposition, uint kind, IntPtr security, bool allowContention = false)
        {
            IntPtr text = Marshal.StringToHGlobalUni(name);
            IntPtr buffer = IntPtr.Zero;
            try
            {
                int bytes = name.Length * sizeof(char);
                var path = new NativeString
                {
                    Length = (ushort)bytes,
                    MaximumLength = (ushort)(bytes + sizeof(char)),
                    Buffer = text
                };
                buffer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeString)));
                Marshal.StructureToPtr(path, buffer, false);
                var attributes = new ObjectAttributes
                {
                    Length = (uint)Marshal.SizeOf(typeof(ObjectAttributes)),
                    RootDirectory = parent.DangerousGetHandle(),
                    ObjectName = buffer,
                    Attributes = 0x40,
                    SecurityDescriptor = security
                };
                SafeFileHandle handle;
                IoStatus status;
                int result = NtCreateFile(out handle, access | Synchronize, ref attributes, out status,
                    IntPtr.Zero, 0, share, disposition, kind | Synchronous | OpenReparsePoint, IntPtr.Zero, 0);
                if (result == 0 && handle != null && !handle.IsInvalid)
                    return handle;
                if (handle != null)
                    handle.Dispose();
                if (allowContention && result == SharingViolation)
                    return null;
                if (result != 0 && disposition == Existing)
                {
                    uint error = RtlNtStatusToDosError(result);
                    if (error == 2 || error == 3)
                        throw new FileNotFoundException("The checkpoint file or directory does not exist.");
                }
                throw NativeError("Could not open the exact checkpoint file or directory.", result);
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);
                Marshal.FreeHGlobal(text);
            }
        }

        private static void VerifyVolume(SafeFileHandle volume)
        {
            var fileSystem = new StringBuilder(32);
            uint serial;
            uint componentLength;
            uint flags;
            if (!GetVolumeInformationByHandleW(volume, null, 0, out serial, out componentLength,
                    out flags, fileSystem, (uint)fileSystem.Capacity) ||
                !StringComparer.Ordinal.Equals(fileSystem.ToString(), "NTFS"))
                throw new IOException("The checkpoint directory must be on a fixed local NTFS volume.");
        }

        private static FileInformation VerifyObject(SafeFileHandle handle, string path, bool directory)
        {
            FileInformation information;
            if (!GetFileInformationByHandle(handle, out information))
                throw LastError("Could not verify the checkpoint file or directory.");
            var attributes = (FileAttributes)information.Attributes;
            if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) != 0 ||
                directory != ((attributes & FileAttributes.Directory) != 0) ||
                (!directory && information.LinkCount != 1))
                throw new IOException("A checkpoint path component is not an ordinary unaliased local object.");

            string expected = @"\\?\" + path;
            var buffer = new StringBuilder(expected.Length + 2);
            uint count = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 0);
            if (count != expected.Length)
                throw new IOException("The opened checkpoint path does not match its exact local name.");
            string actual = buffer.ToString();
            // Windows may vary the drive-letter casing. Every other component is exact.
            if (actual.Length != expected.Length || !actual.StartsWith(@"\\?\", StringComparison.Ordinal) ||
                char.ToUpperInvariant(actual[4]) != expected[4] ||
                string.CompareOrdinal(actual, 5, expected, 5, expected.Length - 5) != 0)
                throw new IOException("The opened checkpoint path does not match its exact local name.");
            return information;
        }

        private byte[] NewPrivateFileDescriptor()
        {
            return NewPrivateFileDescriptor(owner);
        }

        private static byte[] NewPrivateFileDescriptor(SecurityIdentifier owner)
        {
            var acl = new RawAcl(2, 1);
            acl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, FullControl, owner, false, null));
            var descriptor = new RawSecurityDescriptor(
                ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected,
                owner, null, null, acl);
            var bytes = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(bytes, 0);
            return bytes;
        }

        private static void VerifyPrivateAcl(SafeFileHandle handle, SecurityIdentifier owner)
        {
            var descriptor = ReadObjectSecurity(handle);
            var required = ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected;
            if ((descriptor.ControlFlags & required) != required || !owner.Equals(descriptor.Owner) ||
                descriptor.DiscretionaryAcl == null)
                throw new UnauthorizedAccessException("Checkpoint storage requires a protected owner-only DACL.");

            int directAccess = 0;
            foreach (GenericAce entry in descriptor.DiscretionaryAcl)
            {
                var ace = entry as CommonAce;
                if (ace == null || ace.AceType != AceType.AccessAllowed || !owner.Equals(ace.SecurityIdentifier) ||
                    (ace.AceFlags & AceFlags.Inherited) != 0)
                    throw new UnauthorizedAccessException("Checkpoint storage requires a protected owner-only DACL.");
                if ((ace.AceFlags & AceFlags.InheritOnly) == 0)
                    directAccess |= ace.AccessMask;
            }
            if ((directAccess & FullControl) != FullControl)
                throw new UnauthorizedAccessException("Checkpoint storage requires full control for its originating Windows user.");
        }

        private static void VerifyCoordinatorAncestor(SafeFileHandle handle, SecurityIdentifier owner,
            bool isProgramData)
        {
            var descriptor = ReadObjectSecurity(handle);
            const int replacementRights = (int)(FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
                FileSystemRights.TakeOwnership);
            const int attributeRights = (int)(FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes);
            const int genericWriteOrAll = 0x50000000;
            if (descriptor.DiscretionaryAcl == null || !IsCoordinatorAncestorOwner(descriptor.Owner, owner))
                throw new UnauthorizedAccessException("The coordinator requires a system-managed storage path.");

            foreach (GenericAce entry in descriptor.DiscretionaryAcl)
            {
                var ace = entry as CommonAce;
                if (ace == null || (ace.AceType != AceType.AccessAllowed && ace.AceType != AceType.AccessDenied))
                    throw new UnauthorizedAccessException("The coordinator storage ancestor has an unsupported access rule.");
                // The fixed ProgramData parent already contains a pinned child. NTFS refuses
                // reparse creation on a nonempty directory, so retain the stock Users attributes ACE.
                bool stockAttributes = isProgramData && ace.SecurityIdentifier.IsWellKnown(WellKnownSidType.BuiltinUsersSid);
                int unsafeRights = replacementRights | genericWriteOrAll | (stockAttributes ? 0 : attributeRights);
                if (ace.AceType == AceType.AccessAllowed && (ace.AceFlags & AceFlags.InheritOnly) == 0 &&
                    (ace.AccessMask & unsafeRights) != 0 &&
                    !IsCoordinatorAncestorOwner(ace.SecurityIdentifier, owner))
                    throw new UnauthorizedAccessException("An unapproved identity can replace a coordinator storage ancestor.");
            }
        }

        private static bool IsCoordinatorAncestorOwner(SecurityIdentifier sid, SecurityIdentifier owner)
        {
            const string trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
            return sid != null && (sid.Equals(owner) || sid.Value == trustedInstaller ||
                sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                sid.IsWellKnown(WellKnownSidType.LocalSystemSid));
        }

        private static RawSecurityDescriptor ReadObjectSecurity(SafeFileHandle handle)
        {
            IntPtr address;
            uint result = GetSecurityInfo(handle, FileObject, OwnerAndDacl,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out address);
            try
            {
                if (result != 0 || address == IntPtr.Zero)
                    throw new IOException("Could not verify the checkpoint object's permissions.", new Win32Exception((int)result));
                uint length = GetSecurityDescriptorLength(address);
                if (length < 20 || length > 128 * 1024)
                    throw new IOException("The checkpoint security descriptor has an unsupported size.");
                var bytes = new byte[length];
                Marshal.Copy(address, bytes, 0, bytes.Length);
                return new RawSecurityDescriptor(bytes, 0);
            }
            finally
            {
                if (address != IntPtr.Zero)
                    LocalFree(address);
            }
        }

        private static IOException LastError(string message)
        {
            return new IOException(message, new Win32Exception(Marshal.GetLastWin32Error()));
        }

        private static IOException NativeError(string message, int result)
        {
            return new IOException(message, new Win32Exception((int)RtlNtStatusToDosError(result)));
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeString
        {
            internal ushort Length;
            internal ushort MaximumLength;
            internal IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ObjectAttributes
        {
            internal uint Length;
            internal IntPtr RootDirectory;
            internal IntPtr ObjectName;
            internal uint Attributes;
            internal IntPtr SecurityDescriptor;
            internal IntPtr SecurityQualityOfService;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IoStatus
        {
            internal IntPtr Status;
            internal UIntPtr Information;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            internal uint Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            internal System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            internal System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            internal uint VolumeSerial;
            internal uint FileSizeHigh;
            internal uint FileSizeLow;
            internal uint LinkCount;
            internal uint FileIndexHigh;
            internal uint FileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileRenameHeader
        {
            internal uint ReplaceIfExists;
            internal IntPtr RootDirectory;
            internal uint FileNameLength;
            internal ushort FirstCharacter;
        }

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint GetDriveTypeW(string rootPath);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeInformationByHandleW(SafeFileHandle handle, StringBuilder volumeName,
            uint volumeNameLength, out uint volumeSerial, out uint maximumComponentLength, out uint flags,
            StringBuilder fileSystem, uint fileSystemLength);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation information);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint length,
            uint flags);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int type, ref byte information,
            uint length);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern uint GetSecurityInfo(SafeFileHandle handle, uint type, uint information, IntPtr owner,
            IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr buffer);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int NtCreateFile(out SafeFileHandle output, uint access, ref ObjectAttributes attributes,
            out IoStatus status, IntPtr allocationSize, uint fileAttributes, uint share, uint disposition, uint options,
            IntPtr ea, uint eaLength);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int NtSetInformationFile(SafeFileHandle handle, out IoStatus status,
            IntPtr information, uint length, int type);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern uint RtlNtStatusToDosError(int status);
    }
}
