using System;
using System.Collections.Generic;
using System.IO;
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
            private readonly Dictionary<string, SafeFileHandle> childFiles =
                new Dictionary<string, SafeFileHandle>(StringComparer.Ordinal);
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

            internal void WriteFile(string relativePath, Action<FileStream> write)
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
                                ListDirectory | AddFile | ReadAttributes | ReadControl | DeleteAccess,
                                ReadShare | WriteShare, true);
                            childDirectories.Add(folder, parent);
                        }
                        parentPath = Path.Combine(path, folder);
                        VerifyObject(parent, parentPath, true);
                        verifyPermissions(parent);
                    }

                    var handle = CreateChild(parent, parentPath, name,
                        GenericWrite | ReadAttributes | ReadControl | DeleteAccess, 0, false);
                    try
                    {
                        childFiles.Add(relativePath, handle);
                    }
                    catch
                    {
                        handle.Dispose();
                        throw;
                    }

                    // The stage owns the original handle. Its stream borrow ends inside this
                    // lock, including failures, before another stage operation can close it.
                    bool borrowedReference = false;
                    try
                    {
                        handle.DangerousAddRef(ref borrowedReference);
                        using (var borrowed = new SafeFileHandle(handle.DangerousGetHandle(), false))
                        {
                            var output = new FileStream(borrowed, FileAccess.Write);
                            WriteAndClose(output, () => write(output));
                        }
                    }
                    finally
                    {
                        if (borrowedReference)
                            handle.DangerousRelease();
                    }
                }
            }

            private static void WriteAndClose(IDisposable output, Action write)
            {
                Exception failure = null;
                try
                {
                    write();
                }
                catch (Exception error)
                {
                    failure = error;
                    throw;
                }
                finally
                {
                    try
                    {
                        output.Dispose();
                    }
                    catch (Exception cleanup)
                    {
                        if (failure == null)
                            throw;
                        throw new IOException("The package file write and its stream cleanup failed.",
                            new AggregateException(failure, cleanup));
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
                    CloseDescendants();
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

            private void DiscardUnsubmittedStage()
            {
                requireRoot();
                VerifyObject(stage, path, true);
                verifyPermissions(stage);
                if (ReadStoreId(stage) != Id)
                    throw new UnauthorizedAccessException("The unsubmitted package stage identity changed.");

                RequireExactChildren(path, string.Empty);
                foreach (var child in childDirectories)
                {
                    string childPath = Path.Combine(path, child.Key);
                    VerifyObject(child.Value, childPath, true);
                    verifyPermissions(child.Value);
                    RequireExactChildren(childPath, child.Key);
                }
                foreach (var child in childFiles)
                {
                    string childPath = Path.Combine(path, child.Key.Replace('/', Path.DirectorySeparatorChar));
                    VerifyObject(child.Value, childPath, false);
                    verifyPermissions(child.Value);
                }

                foreach (var file in childFiles.Values)
                    DiscardCreatedObject(file);
                foreach (var directory in childDirectories.Values)
                    DiscardCreatedObject(directory);
                DiscardCreatedObject(stage);
            }

            private void RequireExactChildren(string folderPath, string folder)
            {
                var expected = new HashSet<string>(StringComparer.Ordinal);
                if (folder.Length == 0)
                    expected.UnionWith(childDirectories.Keys);
                foreach (string file in childFiles.Keys)
                {
                    int separator = file.IndexOf('/');
                    string parent = separator < 0 ? string.Empty : file.Substring(0, separator);
                    if (parent == folder)
                        expected.Add(file.Substring(separator + 1));
                }

                foreach (string entry in Directory.EnumerateFileSystemEntries(folderPath))
                {
                    if (!expected.Remove(Path.GetFileName(entry)))
                        throw new UnauthorizedAccessException("The unsubmitted package stage contains an unowned object.");
                }
                if (expected.Count != 0)
                    throw new UnauthorizedAccessException("An owned package stage object is missing.");
            }

            private static void DiscardCreatedObject(SafeFileHandle handle)
            {
                byte deleteFile = 1;
                if (!SetFileInformationByHandle(handle, FileDispositionInfo, ref deleteFile, sizeof(byte)))
                    throw LastError("Could not discard an owned unsubmitted package object.");
                handle.Dispose();
            }

            private void CloseDescendants()
            {
                foreach (SafeFileHandle file in childFiles.Values)
                    file.Dispose();
                childFiles.Clear();

                foreach (SafeFileHandle directory in childDirectories.Values)
                    directory.Dispose();
                childDirectories.Clear();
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
                        if (!attempted)
                            DiscardUnsubmittedStage();
                    }
                    finally
                    {
                        CloseDescendants();
                        stage.Dispose();
                    }
                }
            }
        }
    }
}
