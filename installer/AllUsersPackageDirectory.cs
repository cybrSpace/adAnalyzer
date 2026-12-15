using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace ADAnalyzer.Packaging.Windows
{
    internal sealed partial class CheckpointDirectory
    {
        internal sealed class AllUsersPackageDirectory : IDisposable
        {
            private const string AppName = "ADAnalyzer";
            private const int ReadExecute = (int)(FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize);
            private const int GenericExecute = 0x20000000;
            private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

            private readonly List<SafeFileHandle> handles;
            private readonly object gate = new object();
            private readonly bool writeAccess;
            private readonly AllUsersPackageDirectory parent;
            private bool disposed;

            private AllUsersPackageDirectory(string path, List<SafeFileHandle> handles, bool writeAccess,
                AllUsersPackageDirectory parent = null)
            {
                PathName = path;
                this.handles = handles;
                this.writeAccess = writeAccess;
                this.parent = parent;
            }

            internal string PathName { get; private set; }
            internal string Identity { get { return ReadStoreId(Require(false)); } }

            internal InstallDirectoryStage CreateInstallStage()
            {
                return new InstallDirectoryStage(gate, PathName, () => Require(true),
                    NewPackageSecurityDescriptor, VerifyPackagePolicy);
            }

            internal static AllUsersPackageDirectory OpenAppRoot(string root, bool provision)
            {
                if (Environment.OSVersion.Platform != PlatformID.Win32NT || !Environment.Is64BitProcess)
                    throw new PlatformNotSupportedException("All-users package storage requires a 64-bit Windows host.");
                RequireProcessIdentity();
                if (provision)
                    RequireAdministrator();

                // The common path parser rejects nonordinary names before native path handling.
                new CheckpointProfile(root);
                root = char.ToUpperInvariant(root[0]) + root.Substring(1);
                if (System.IO.Path.GetFileName(root) != AppName)
                    throw new ArgumentException("Select the fixed all-users package directory.", "root");
                string parentPath = System.IO.Path.GetDirectoryName(root);
                var handles = OpenExistingTree(parentPath, ReadControl | (provision ? AddSubdirectory : 0));
                try
                {
                    SafeFileHandle programFiles = handles[handles.Count - 1];
                    VerifyParentPolicy(programFiles);
                    uint access = ListDirectory | ReadAttributes | ReadControl;
                    if (provision)
                        access |= AddFile | AddSubdirectory;

                    var app = provision
                        ? OpenNewOrExistingDirectory(programFiles, AppName, access, ExistingOrNew)
                        : OpenRelative(programFiles, AppName, access, ReadShare | WriteShare,
                            Existing, DirectoryRequest, IntPtr.Zero);
                    handles.Add(app);
                    VerifyObject(app, root, true);
                    VerifyPackagePolicy(app);
                    return new AllUsersPackageDirectory(root, handles, provision);
                }
                catch
                {
                    CloseHandles(handles);
                    throw;
                }
            }

            internal AllUsersPackageDirectory OpenDirectory(string name)
            {
                ValidateComponent(name, "name");
                SafeFileHandle root = Require(false);
                var child = OpenRelative(root, name, ListDirectory | ReadAttributes | ReadControl,
                    ReadShare | WriteShare, Existing, DirectoryRequest, IntPtr.Zero);
                return AcceptChild(child, name);
            }

            internal FileStream OpenFile(string name)
            {
                ValidateComponent(name, "name");
                var child = OpenRelative(Require(false), name, GenericRead | ReadAttributes | ReadControl,
                    ReadShare, Existing, NonDirectoryRequest, IntPtr.Zero);
                return AcceptReadFile(child, name);
            }

            private static SafeFileHandle OpenNewOrExistingDirectory(SafeFileHandle parentHandle,
                string name, uint access, uint disposition)
            {
                var security = GCHandle.Alloc(NewPackageSecurityDescriptor(), GCHandleType.Pinned);
                try
                {
                    return OpenRelative(parentHandle, name, access, ReadShare | WriteShare,
                        disposition, DirectoryRequest, security.AddrOfPinnedObject());
                }
                finally
                {
                    security.Free();
                }
            }

            private FileStream AcceptReadFile(SafeFileHandle handle, string name)
            {
                try
                {
                    VerifyObject(handle, System.IO.Path.Combine(PathName, name), false);
                    VerifyPackagePolicy(handle);
                    return new FileStream(handle, FileAccess.Read);
                }
                catch
                {
                    handle.Dispose();
                    throw;
                }
            }

            private AllUsersPackageDirectory AcceptChild(SafeFileHandle handle, string name)
            {
                string path = System.IO.Path.Combine(PathName, name);
                try
                {
                    VerifyObject(handle, path, true);
                    VerifyPackagePolicy(handle);
                    return new AllUsersPackageDirectory(path, new List<SafeFileHandle> { handle }, false, this);
                }
                catch
                {
                    handle.Dispose();
                    throw;
                }
            }

            private SafeFileHandle Require(bool write)
            {
                if (disposed)
                    throw new ObjectDisposedException("AllUsersPackageDirectory");
                if (parent != null)
                    parent.Require(false);
                if (write)
                {
                    if (!writeAccess)
                        throw new InvalidOperationException("Select an all-users installation handle.");
                    RequireAdministrator();
                }

                SafeFileHandle own = handles[handles.Count - 1];
                VerifyObject(own, PathName, true);
                VerifyPackagePolicy(own);
                return own;
            }

            private static void RequireAdministrator()
            {
                RequireProcessIdentity();
                using (WindowsIdentity user = WindowsIdentity.GetCurrent())
                {
                    if (user.User == null ||
                        !new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator))
                        throw new UnauthorizedAccessException("All-users installation requires an enabled administrator token.");
                }
            }

            private static void RequireProcessIdentity()
            {
                using (WindowsIdentity impersonation = WindowsIdentity.GetCurrent(true))
                {
                    if (impersonation != null)
                        throw new UnauthorizedAccessException("All-users package selection requires a process token.");
                }
            }

            private static bool IsAdministratorOrSystem(SecurityIdentifier sid)
            {
                return sid != null && (sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                    sid.IsWellKnown(WellKnownSidType.LocalSystemSid));
            }

            private static bool IsProgramFilesWriter(SecurityIdentifier sid)
            {
                return IsAdministratorOrSystem(sid) || (sid != null && sid.Value == TrustedInstaller);
            }

            private static void VerifyParentPolicy(SafeFileHandle root)
            {
                var security = ReadObjectSecurity(root);
                if (!IsProgramFilesWriter(security.Owner) || security.DiscretionaryAcl == null)
                    throw new UnauthorizedAccessException("The Program Files parent has unqualified ownership.");

                foreach (GenericAce entry in security.DiscretionaryAcl)
                {
                    var ace = entry as CommonAce;
                    if (ace == null || (ace.AceType != AceType.AccessAllowed && ace.AceType != AceType.AccessDenied))
                        throw new UnauthorizedAccessException("The Program Files parent has an unsupported access rule.");
                    if (ace.AceType == AceType.AccessAllowed && (ace.AceFlags & AceFlags.InheritOnly) == 0 &&
                        !IsProgramFilesWriter(ace.SecurityIdentifier) &&
                        (ace.AccessMask & ~(ReadExecute | unchecked((int)GenericRead) | GenericExecute)) != 0)
                        throw new UnauthorizedAccessException("The Program Files parent allows an unqualified writer.");
                }
            }

            private static byte[] NewPackageSecurityDescriptor()
            {
                var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var readers = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                var dacl = new RawAcl(2, 3);
                dacl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, FullControl, administrators, false, null));
                dacl.InsertAce(1, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, FullControl, system, false, null));
                dacl.InsertAce(2, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, ReadExecute, readers, false, null));
                var security = new RawSecurityDescriptor(
                    ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected,
                    administrators, null, null, dacl);
                var bytes = new byte[security.BinaryLength];
                security.GetBinaryForm(bytes, 0);
                return bytes;
            }

            private static void VerifyPackagePolicy(SafeFileHandle handle)
            {
                var security = ReadObjectSecurity(handle);
                var required = ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected;
                if (!IsAdministratorOrSystem(security.Owner) || (security.ControlFlags & required) != required ||
                    security.DiscretionaryAcl == null || security.DiscretionaryAcl.Count != 3)
                    throw new UnauthorizedAccessException("The all-users package object has unqualified ownership.");

                bool administrator = false;
                bool system = false;
                bool readers = false;
                foreach (GenericAce entry in security.DiscretionaryAcl)
                {
                    var ace = entry as CommonAce;
                    if (ace == null || ace.AceType != AceType.AccessAllowed || ace.AceFlags != AceFlags.None)
                        throw new UnauthorizedAccessException("The all-users package object's access rule is unsupported.");

                    if (ace.SecurityIdentifier.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) &&
                        ace.AccessMask == FullControl)
                        administrator = true;
                    else if (ace.SecurityIdentifier.IsWellKnown(WellKnownSidType.LocalSystemSid) &&
                        ace.AccessMask == FullControl)
                        system = true;
                    else if (ace.SecurityIdentifier.IsWellKnown(WellKnownSidType.BuiltinUsersSid) &&
                        ace.AccessMask == ReadExecute)
                        readers = true;
                    else
                        throw new UnauthorizedAccessException("The all-users package object allows an unqualified principal or right.");
                }
                if (!administrator || !system || !readers)
                    throw new UnauthorizedAccessException("The all-users package object lacks its required writer and reader policy.");
            }

            public void Dispose()
            {
                lock (gate)
                {
                    if (disposed)
                        return;

                    disposed = true;
                    CloseHandles(handles);
                }
            }
        }
    }
}
