using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

#if ADANALYZER_INSTALLER
namespace ADAnalyzer.Packaging.Windows
#else
namespace ADAnalyzer.Assessment
#endif
{
    internal sealed partial class CheckpointDirectory
    {
        internal static CheckpointDirectory ProvisionCurrentUserInstallationRoot(string root)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("Current-user package provisioning requires Windows.");

            const string directoryName = "ADAnalyzer";
            string parentPath = Path.GetDirectoryName(root);
            if (string.IsNullOrEmpty(parentPath) || Path.GetFileName(root) != directoryName)
                throw new ArgumentException("Select the fixed current-user package directory.", "root");

            SecurityIdentifier owner = CurrentOwner();
            var handles = OpenExistingTree(parentPath, ReadControl | AddSubdirectory);
            try
            {
                SafeFileHandle parent = handles[handles.Count - 1];
                SecurityIdentifier parentOwner = ReadObjectSecurity(parent).Owner;
                if (parentOwner == null || (!owner.Equals(parentOwner) &&
                    !parentOwner.IsWellKnown(WellKnownSidType.LocalSystemSid) &&
                    !parentOwner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)))
                    throw new UnauthorizedAccessException("The current-user package parent is outside the approved Windows ownership.");

                var security = GCHandle.Alloc(NewPrivateFileDescriptor(owner), GCHandleType.Pinned);
                try
                {
                    // An existing object is opened and validated with its existing DACL.
                    var child = OpenRelative(parent, directoryName,
                        ListDirectory | ReadAttributes | ReadControl | AddFile | AddSubdirectory,
                        ReadShare | WriteShare, ExistingOrNew, DirectoryRequest, security.AddrOfPinnedObject());
                    handles.Add(child);
                    VerifyObject(child, root, true);
                    VerifyPrivateAcl(child, owner);
                    return new CheckpointDirectory(root, owner, handles);
                }
                finally
                {
                    security.Free();
                }
            }
            catch
            {
                CloseHandles(handles);
                throw;
            }
        }

        internal InstallDirectoryStage CreateInstallStage()
        {
            return new InstallDirectoryStage(gate, Root, () =>
            {
                RequireOwnerLocked();
                return handles[handles.Count - 1];
            }, NewPrivateFileDescriptor, handle => VerifyPrivateAcl(handle, owner));
        }

        internal sealed class InstallDirectoryStage : IDisposable
        {
            private readonly object syncRoot;
            private readonly Func<SafeFileHandle> requireRoot;
            private readonly Func<byte[]> createDescriptor;
            private readonly Action<SafeFileHandle> verifyPermissions;
            private readonly SafeFileHandle stage;
            private readonly string path;
            private readonly Dictionary<string, SafeFileHandle> childDirectories =
                new Dictionary<string, SafeFileHandle>(StringComparer.Ordinal);
            private readonly List<FileStream> childFiles = new List<FileStream>();
            private bool sealedStage;
            private bool attempted;
            private bool disposedStage;

            internal InstallDirectoryStage(object syncRoot, string rootPath, Func<SafeFileHandle> requireRoot,
                Func<byte[]> createDescriptor, Action<SafeFileHandle> verifyPermissions)
            {
                this.syncRoot = syncRoot;
                this.requireRoot = requireRoot;
                this.createDescriptor = createDescriptor;
                this.verifyPermissions = verifyPermissions;
                string name = "stage-" + Guid.NewGuid().ToString("N");
                path = Path.Combine(rootPath, name);

                lock (syncRoot)
                {
                    stage = CreateChild(requireRoot(), rootPath, name,
                        ListDirectory | AddFile | AddSubdirectory | ReadAttributes | ReadControl | DeleteAccess,
                        ReadShare | WriteShare, true);
                    try
                    {
                        Id = ReadStoreId(stage);
                    }
                    catch
                    {
                        stage.Dispose();
                        throw;
                    }
                }
            }

            internal string Id { get; private set; }

            internal Stream CreateFile(string relativePath)
            {
                if (relativePath == null)
                    throw new ArgumentNullException("relativePath");
                int separator = relativePath.IndexOf('/');
                if (separator == 0 || separator != relativePath.LastIndexOf('/'))
                    throw new ArgumentException("Package staging supports one folder level.", "relativePath");

                lock (syncRoot)
                {
                    RequireWritable();
                    string name = relativePath.Substring(separator + 1);
                    string folder = separator < 0 ? string.Empty : relativePath.Substring(0, separator);
                    SafeFileHandle parent = stage;
                    string parentPath = path;
                    if (folder.Length != 0)
                    {
                        if (folder != "bin" && folder != "lib" && folder != "profiles")
                            throw new ArgumentException("The package stage folder is outside its allow-list.", "relativePath");
                        if (!childDirectories.TryGetValue(folder, out parent))
                        {
                            parent = CreateChild(stage, path, folder,
                                ListDirectory | AddFile | ReadAttributes | ReadControl, ReadShare | WriteShare, true);
                            childDirectories.Add(folder, parent);
                        }
                        parentPath = Path.Combine(path, folder);
                        VerifyObject(parent, parentPath, true);
                        verifyPermissions(parent);
                    }

                    var handle = CreateChild(parent, parentPath, name,
                        GenericWrite | ReadAttributes | ReadControl, 0, false);
                    try
                    {
                        var file = new FileStream(handle, FileAccess.Write);
                        childFiles.Add(file);
                        return file;
                    }
                    catch
                    {
                        handle.Dispose();
                        throw;
                    }
                }
            }

            private SafeFileHandle CreateChild(SafeFileHandle parent, string parentPath, string name, uint access,
                uint share, bool directory)
            {
                ValidateComponent(name, "name");
                var security = GCHandle.Alloc(createDescriptor(), GCHandleType.Pinned);
                SafeFileHandle handle = null;
                try
                {
                    handle = OpenRelative(parent, name, access, share, New,
                        directory ? DirectoryRequest : NonDirectoryRequest, security.AddrOfPinnedObject());
                    VerifyObject(handle, Path.Combine(parentPath, name), directory);
                    verifyPermissions(handle);
                    var owned = handle;
                    handle = null;
                    return owned;
                }
                finally
                {
                    if (handle != null)
                        handle.Dispose();
                    security.Free();
                }
            }

            internal void Seal()
            {
                lock (syncRoot)
                {
                    RequireWritable();
                    CloseDescendants();
                    sealedStage = true;
                }
            }

            internal bool TryPublish(string destination)
            {
                ValidateComponent(destination, "destination");
                lock (syncRoot)
                {
                    SafeFileHandle parent = requireRoot();
                    if (disposedStage || !sealedStage || attempted)
                        throw new InvalidOperationException("Select a sealed package stage that has not been submitted.");

                    VerifyObject(stage, path, true);
                    verifyPermissions(stage);
                    attempted = true;
                    return RenameRelative(parent, stage, destination,
                        "The package generation could not be committed without replacement.");
                }
            }

            private void RequireWritable()
            {
                requireRoot();
                if (disposedStage || sealedStage || attempted)
                    throw new InvalidOperationException("Select an open package stage.");
                VerifyObject(stage, path, true);
                verifyPermissions(stage);
            }

            private void CloseDescendants()
            {
                ExceptionDispatchInfo failure = null;
                foreach (FileStream file in childFiles)
                {
                    try
                    {
                        file.Dispose();
                    }
                    catch (Exception error)
                    {
                        if (failure == null)
                            failure = ExceptionDispatchInfo.Capture(error);
                    }
                }

                childFiles.Clear();
                foreach (SafeFileHandle child in childDirectories.Values)
                    child.Dispose();
                childDirectories.Clear();
                if (failure != null)
                    failure.Throw();
            }

            public void Dispose()
            {
                lock (syncRoot)
                {
                    if (disposedStage)
                        return;

                    disposedStage = true;
                    try
                    {
                        CloseDescendants();
                    }
                    finally
                    {
                        stage.Dispose();
                    }
                }
            }
        }
    }
}
