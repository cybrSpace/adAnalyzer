using System;
using System.Collections.Generic;
using System.IO;
using System.Management.Automation;
using System.Reflection;
using System.Security.Principal;
#if ADANALYZER_INSTALLER
using ADAnalyzer.Packaging.Windows;
#else
using ADAnalyzer.Assessment;
#endif

namespace ADAnalyzer.Packaging
{
    public enum InstallationScope
    {
        CurrentUser,
        AllUsers
    }

    public static class PackageTarget
    {
        public static string PlanInstallation(InstallationScope scope)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("Managed package installation requires Windows.");
            if (scope != InstallationScope.CurrentUser && scope != InstallationScope.AllUsers)
                throw new ArgumentOutOfRangeException("scope");

            using (WindowsIdentity impersonation = WindowsIdentity.GetCurrent(true))
            {
                if (impersonation != null)
                    throw new UnauthorizedAccessException("Managed package installation requires the process identity.");
            }
            using (WindowsIdentity current = WindowsIdentity.GetCurrent())
            {
                if (current.User == null)
                    throw new UnauthorizedAccessException("The Windows installation identity could not be verified.");
                if (scope == InstallationScope.AllUsers &&
                    !new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UnauthorizedAccessException("All-users installation requires elevation.");
            }

            return KnownRoot(scope);
        }

        internal static string KnownRoot(InstallationScope scope)
        {
            var knownFolder = scope == InstallationScope.AllUsers
                ? Environment.SpecialFolder.ProgramFiles
                : Environment.SpecialFolder.LocalApplicationData;
            string path = Environment.GetFolderPath(knownFolder, Environment.SpecialFolderOption.DoNotVerify);
            if (string.IsNullOrEmpty(path) || path.Length < 4 ||
                !((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) ||
                path[1] != ':' || path[2] != '\\' ||
                new DriveInfo(path.Substring(0, 3)).DriveType != DriveType.Fixed ||
                !StringComparer.OrdinalIgnoreCase.Equals(Path.GetFullPath(path), path))
                throw new IOException("The approved Windows installation folder is unavailable.");
            return Path.Combine(path, "ADAnalyzer");
        }
    }

    public sealed class PinnedPackage : IDisposable
    {
        private const string ProviderName = "Microsoft.ActiveDirectory.Management";
        private readonly string root;
        private readonly List<IReadDirectory> directories = new List<IReadDirectory>();
        private readonly List<FileStream> files = new List<FileStream>();
        private Assembly acceptedAssembly;
        private bool disposed;

        internal string DirectoryIdentity { get; private set; }

        private PinnedPackage(string root)
        {
            this.root = root;
        }

        public string ManifestPath
        {
            get
            {
                RequireHeld();
                return Path.Combine(root, "ADEnvironment.psd1");
            }
        }

        public static PinnedPackage OpenCurrentUser(PackageInventory inventory, Guid approvedGeneration,
            string configuredProviderSha256)
        {
            string installRoot = PackageTarget.PlanInstallation(InstallationScope.CurrentUser);
            if (approvedGeneration == Guid.Empty)
                throw new ArgumentException("Select an explicitly approved package generation.", "approvedGeneration");
            return OpenApprovedRoot(Path.Combine(installRoot, approvedGeneration.ToString("N")),
                inventory, configuredProviderSha256);
        }

        public static PinnedPackage OpenCurrentUser(PackageInventory inventory, Guid approvedGeneration)
        {
            return OpenCurrentUser(inventory, approvedGeneration, null);
        }

        public static PinnedPackage OpenAllUsers(PackageInventory inventory, Guid approvedGeneration,
            string configuredProviderSha256)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT || !Environment.Is64BitProcess)
                throw new PlatformNotSupportedException("All-users package selection requires a 64-bit Windows host.");
            if (approvedGeneration == Guid.Empty)
                throw new ArgumentException("Select an explicitly approved package generation.", "approvedGeneration");

            string installRoot = PackageTarget.KnownRoot(InstallationScope.AllUsers);
            return OpenApprovedAllUsersRoot(installRoot, inventory, approvedGeneration, configuredProviderSha256, true);
        }

        internal static PinnedPackage OpenApprovedAllUsersRoot(string installRoot, PackageInventory inventory,
            Guid approvedGeneration, string configuredProviderSha256, bool requireFreshProviderHost,
            string expectedRootIdentity = null, string expectedDirectoryIdentity = null)
        {
            string folder = approvedGeneration.ToString("N");
            return OpenVerifiedPackage(Path.Combine(installRoot, folder), inventory, configuredProviderSha256,
                requireFreshProviderHost,
                package =>
                {
                    var root = new AllUsersReadDirectory(
                        CheckpointDirectory.AllUsersPackageDirectory.OpenAppRoot(installRoot, false));
                    package.directories.Add(root);
                    if (expectedRootIdentity != null && root.Identity != expectedRootIdentity)
                        throw new UnauthorizedAccessException("The selected installation root differs from the staged root.");
                    return root.OpenDirectory(folder);
                }, expectedDirectoryIdentity);
        }

        public static PinnedPackage OpenAllUsers(PackageInventory inventory, Guid approvedGeneration)
        {
            return OpenAllUsers(inventory, approvedGeneration, null);
        }

        public static PinnedPackage OpenPublished(InstallationScope scope, PackageInventory inventory,
            InstallWitness witness, string configuredProviderSha256)
        {
            if (scope != InstallationScope.CurrentUser && scope != InstallationScope.AllUsers)
                throw new ArgumentOutOfRangeException("scope");
            if (scope == InstallationScope.AllUsers &&
                (Environment.OSVersion.Platform != PlatformID.Win32NT || !Environment.Is64BitProcess))
                throw new PlatformNotSupportedException("All-users package selection requires a 64-bit Windows host.");

            string installRoot = scope == InstallationScope.CurrentUser
                ? PackageTarget.PlanInstallation(scope)
                : PackageTarget.KnownRoot(scope);
            return OpenPublishedRoot(scope, installRoot, inventory, witness, configuredProviderSha256);
        }

        internal static PinnedPackage OpenPublishedRoot(InstallationScope scope, string installRoot,
            PackageInventory inventory, InstallWitness witness, string configuredProviderSha256)
        {
            if (string.IsNullOrEmpty(configuredProviderSha256))
                throw new ArgumentException("Select the independently approved provider digest.", "configuredProviderSha256");
            InstallStage.RequireInventory(inventory, witness, configuredProviderSha256);

            if (scope == InstallationScope.AllUsers)
                return OpenApprovedAllUsersRoot(installRoot, inventory, witness.Generation, configuredProviderSha256,
                    true, witness.RootIdentity, witness.DirectoryIdentity);
            if (scope != InstallationScope.CurrentUser)
                throw new ArgumentOutOfRangeException("scope");

            string folder = witness.Generation.ToString("N");
            return OpenVerifiedPackage(Path.Combine(installRoot, folder), inventory, configuredProviderSha256, true,
                package =>
                {
                    // Keep the witnessed root pinned while opening and verifying the generation under it.
                    var selectedRoot = new CurrentUserReadDirectory(installRoot);
                    package.directories.Add(selectedRoot);
                    if (selectedRoot.Identity != witness.RootIdentity)
                        throw new UnauthorizedAccessException("The selected installation root differs from the staged root.");
                    return selectedRoot.OpenDirectory(folder);
                }, witness.DirectoryIdentity);
        }

        internal static PinnedPackage OpenApprovedRoot(string generationRoot, PackageInventory inventory,
            string configuredProviderSha256, bool requireFreshProviderHost = true,
            string expectedDirectoryIdentity = null)
        {
            return OpenVerifiedPackage(generationRoot, inventory, configuredProviderSha256, requireFreshProviderHost,
                package => new CurrentUserReadDirectory(generationRoot), expectedDirectoryIdentity);
        }

        private static PinnedPackage OpenVerifiedPackage(string generationRoot, PackageInventory inventory,
            string configuredProviderSha256, bool requireFreshProviderHost, Func<PinnedPackage, IReadDirectory> open,
            string expectedDirectoryIdentity = null)
        {
            if (inventory == null)
                throw new ArgumentNullException("inventory");

            inventory.VerifyConfiguredProvider(configuredProviderSha256);
            if (requireFreshProviderHost && FindProviderAssemblies().Count != 0)
                throw new InvalidOperationException("Use a fresh host without a previously loaded directory provider.");

            var package = new PinnedPackage(generationRoot);
            try
            {
                package.HoldFiles(open(package), inventory, expectedDirectoryIdentity);
                return package;
            }
            catch
            {
                package.Dispose();
                throw;
            }
        }

        private void HoldFiles(IReadDirectory generation, PackageInventory inventory, string expectedDirectoryIdentity)
        {
            directories.Add(generation);
            DirectoryIdentity = generation.Identity;
            if (expectedDirectoryIdentity != null && DirectoryIdentity != expectedDirectoryIdentity)
                throw new UnauthorizedAccessException("The installed directory differs from the staged object.");

            var expected = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            expected.Add(string.Empty, new HashSet<string>(StringComparer.Ordinal));
            foreach (string path in inventory.Paths())
            {
                int separator = path.IndexOf('/');
                string folder = separator < 0 ? string.Empty : path.Substring(0, separator);
                string name = path.Substring(separator + 1);
                HashSet<string> names;
                if (!expected.TryGetValue(folder, out names))
                {
                    names = new HashSet<string>(StringComparer.Ordinal);
                    expected.Add(folder, names);
                    expected[string.Empty].Add(folder);
                }
                names.Add(name);
            }

            foreach (var entry in expected)
            {
                string path = entry.Key.Length == 0 ? root : Path.Combine(root, entry.Key);
                var directory = generation;
                if (entry.Key.Length != 0)
                {
                    directory = generation.OpenDirectory(entry.Key);
                    directories.Add(directory);
                }

                foreach (string item in Directory.EnumerateFileSystemEntries(path))
                {
                    string name = Path.GetFileName(item);
                    if (!entry.Value.Remove(name))
                        throw new InvalidDataException("The package contains a file outside the signed inventory.");

                    if (entry.Key.Length == 0 && expected.ContainsKey(name))
                        continue;

                    string relative = entry.Key.Length == 0 ? name : entry.Key + "/" + name;
                    var file = directory.OpenFile(name);
                    files.Add(file);
                    inventory.VerifyFile(relative, file);
                }

                if (entry.Value.Count != 0)
                    throw new InvalidDataException("The package is missing a file in the signed inventory.");
            }
        }

        // Validate the whole selection before recording a provider on this lease.
        public void AttestCommands(CmdletInfo root, CmdletInfo user)
        {
            RequireHeld();
            if (root == null || root.Name != "Get-ADRootDSE" || root.Module == null || root.ImplementingType == null ||
                user == null || user.Name != "Get-ADUser" || user.Module == null || user.ImplementingType == null)
                throw new InvalidOperationException("The package returned unexpected directory metadata.");

            Assembly implementation = root.ImplementingType.Assembly;
            if (!object.ReferenceEquals(implementation, user.ImplementingType.Assembly) ||
                !StringComparer.OrdinalIgnoreCase.Equals(root.Module.Path, user.Module.Path))
                throw new InvalidOperationException("The directory commands did not select one provider.");
            AttestImplementation(implementation, root.Module.Path);
        }

        public void AttestImplementation(Assembly implementation, string modulePath)
        {
            RequireHeld();
            string required = Path.Combine(root, "lib", "Microsoft.ActiveDirectory.Management.dll");
            var loaded = FindProviderAssemblies();
            if (implementation == null || loaded.Count != 1 ||
                !object.ReferenceEquals(implementation, loaded[0]) ||
                !StringComparer.OrdinalIgnoreCase.Equals(implementation.Location, required) ||
                !StringComparer.OrdinalIgnoreCase.Equals(modulePath, required) ||
                implementation.ManifestModule.ModuleVersionId == Guid.Empty)
                throw new InvalidOperationException("The selected provider did not bind to the verified package.");

            if (acceptedAssembly == null)
                acceptedAssembly = implementation;
            else if (!object.ReferenceEquals(acceptedAssembly, implementation))
                throw new InvalidOperationException("The worker selected a different provider implementation.");
        }

        private void RequireHeld()
        {
            if (disposed)
                throw new ObjectDisposedException("PinnedPackage");
        }

        private static List<Assembly> FindProviderAssemblies()
        {
            var matches = new List<Assembly>();
            foreach (Assembly assembly in AppDomain.CurrentDomain.GetAssemblies())
            {
                if (StringComparer.OrdinalIgnoreCase.Equals(assembly.GetName().Name, ProviderName))
                    matches.Add(assembly);
            }
            return matches;
        }

        public void Dispose()
        {
            if (disposed)
                return;

            disposed = true;
            for (int i = files.Count - 1; i >= 0; i--)
                files[i].Dispose();
            for (int i = directories.Count - 1; i >= 0; i--)
                directories[i].Dispose();
        }

        private interface IReadDirectory : IDisposable
        {
            string Identity { get; }
            IReadDirectory OpenDirectory(string name);
            FileStream OpenFile(string name);
        }

        private sealed class CurrentUserReadDirectory : IReadDirectory
        {
            private readonly CheckpointDirectory directory;

            internal CurrentUserReadDirectory(string path)
            {
                directory = new CheckpointProfile(path).Open();
            }

            public string Identity { get { return directory.StoreId; } }

            public IReadDirectory OpenDirectory(string name)
            {
                return new CurrentUserReadDirectory(Path.Combine(directory.Root, name));
            }

            public FileStream OpenFile(string name)
            {
                return directory.OpenChild(name, FileMode.Open, FileAccess.Read);
            }

            public void Dispose()
            {
                directory.Dispose();
            }
        }

        private sealed class AllUsersReadDirectory : IReadDirectory
        {
            private readonly CheckpointDirectory.AllUsersPackageDirectory directory;

            internal AllUsersReadDirectory(CheckpointDirectory.AllUsersPackageDirectory directory)
            {
                this.directory = directory;
            }

            public string Identity { get { return directory.Identity; } }

            public IReadDirectory OpenDirectory(string name)
            {
                return new AllUsersReadDirectory(directory.OpenDirectory(name));
            }

            public FileStream OpenFile(string name)
            {
                return directory.OpenFile(name);
            }

            public void Dispose()
            {
                directory.Dispose();
            }
        }
    }
}
