using System;
using System.IO;
using ADAnalyzer.Packaging.Windows;

namespace ADAnalyzer.Packaging
{
    public static class AllUsersInstaller
    {
        public static InstallStage Stage(PackageInventory inventory, Stream approvedArchive, Guid generation)
        {
            return Stage(inventory, approvedArchive, generation, null);
        }

        public static InstallStage Stage(PackageInventory inventory, Stream approvedArchive, Guid generation,
            string configuredProviderSha256)
        {
            string root = PackageTarget.PlanInstallation(InstallationScope.AllUsers);
            return StageInApprovedRoot(root, inventory, approvedArchive, generation, configuredProviderSha256);
        }

        public static InstalledPackage VerifyPublished(PackageInventory inventory, InstallWitness witness)
        {
            return VerifyPublished(inventory, witness, null);
        }

        public static InstalledPackage VerifyPublished(PackageInventory inventory, InstallWitness witness,
            string configuredProviderSha256)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT || !Environment.Is64BitProcess)
                throw new PlatformNotSupportedException("All-users package verification requires a 64-bit Windows host.");
            string root = PackageTarget.KnownRoot(InstallationScope.AllUsers);
            return VerifyPublishedInRoot(root, inventory, witness, configuredProviderSha256);
        }

        internal static InstallStage StageInApprovedRoot(string root, PackageInventory inventory,
            Stream approvedArchive, Guid generation, string configuredProviderSha256)
        {
            return InstallStage.Open(() => new AllUsersInstallRoot(root), inventory, approvedArchive,
                generation, configuredProviderSha256);
        }

        internal static InstalledPackage VerifyPublishedInRoot(string root, PackageInventory inventory,
            InstallWitness witness, string configuredProviderSha256)
        {
            InstallStage.RequireInventory(inventory, witness, configuredProviderSha256);
            using (PinnedPackage.OpenApprovedAllUsersRoot(root, inventory, witness.Generation,
                configuredProviderSha256, false, witness.RootIdentity, witness.DirectoryIdentity))
            {
                return new InstalledPackage(witness);
            }
        }

        private sealed class AllUsersInstallRoot : IInstallationRoot
        {
            private readonly CheckpointDirectory.AllUsersPackageDirectory root;

            internal AllUsersInstallRoot(string path)
            {
                root = CheckpointDirectory.AllUsersPackageDirectory.OpenAppRoot(path, true);
            }

            public string Identity { get { return root.Identity; } }

            public CheckpointDirectory.InstallDirectoryStage CreateStage()
            {
                return root.CreateInstallStage();
            }

            public InstalledPackage VerifyPublished(PackageInventory inventory, InstallWitness witness, string providerPin)
            {
                return VerifyPublishedInRoot(root.PathName, inventory, witness, providerPin);
            }

            public void Dispose()
            {
                root.Dispose();
            }
        }
    }
}
