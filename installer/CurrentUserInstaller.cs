using System;
using System.IO;
#if ADANALYZER_INSTALLER
using ADAnalyzer.Packaging.Windows;
#else
using ADAnalyzer.Assessment;
#endif

namespace ADAnalyzer.Packaging
{
    public sealed class InstallWitness
    {
        public Guid Generation { get; private set; }
        public string RootIdentity { get; private set; }
        public string DirectoryIdentity { get; private set; }
        public string InventorySha256 { get; private set; }

        public InstallWitness(Guid generation, string rootIdentity, string directoryIdentity, string inventorySha256)
        {
            if (generation == Guid.Empty)
                throw new ArgumentException("Select the explicitly staged generation.", "generation");
            RequireIdentity(rootIdentity, "rootIdentity");
            RequireIdentity(directoryIdentity, "directoryIdentity");
            if (inventorySha256 == null || inventorySha256.Length != 64 || !IsHex(inventorySha256))
                throw new ArgumentException("Select the explicitly authenticated inventory digest.", "inventorySha256");

            Generation = generation;
            RootIdentity = rootIdentity;
            DirectoryIdentity = directoryIdentity;
            InventorySha256 = inventorySha256;
        }

        private static void RequireIdentity(string value, string parameter)
        {
            if (value == null || value.Length != 25 || value[8] != '/' ||
                !IsHex(value.Substring(0, 8)) || !IsHex(value.Substring(9)))
                throw new ArgumentException("Select the exact Windows directory identity.", parameter);
        }

        private static bool IsHex(string value)
        {
            foreach (char c in value)
            {
                if (!(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'F'))
                    return false;
            }
            return true;
        }
    }

    public sealed class InstalledPackage
    {
        public Guid Generation { get; private set; }
        public string InventorySha256 { get; private set; }

        internal InstalledPackage(InstallWitness witness)
        {
            Generation = witness.Generation;
            InventorySha256 = witness.InventorySha256;
        }
    }

    public static class CurrentUserInstaller
    {
        public static InstallStage Stage(PackageInventory inventory, Stream approvedArchive, Guid generation)
        {
            return Stage(inventory, approvedArchive, generation, null);
        }

        public static InstallStage Stage(PackageInventory inventory, Stream approvedArchive, Guid generation,
            string configuredProviderSha256)
        {
            string root = PackageTarget.PlanInstallation(InstallationScope.CurrentUser);
            var profile = new CheckpointProfile(root);
            return InstallStage.Open(() => new CurrentUserInstallRoot(profile.ProvisionCurrentUserInstallationRoot()),
                inventory, approvedArchive,
                generation, configuredProviderSha256);
        }

        public static InstalledPackage VerifyPublished(PackageInventory inventory, InstallWitness witness,
            string configuredProviderSha256)
        {
            InstallStage.RequireInventory(inventory, witness, configuredProviderSha256);
            string root = PackageTarget.PlanInstallation(InstallationScope.CurrentUser);
            using (var directory = new CheckpointProfile(root).Open())
                return VerifyPublishedInRoot(directory, inventory, witness, configuredProviderSha256);
        }

        public static InstalledPackage VerifyPublished(PackageInventory inventory, InstallWitness witness)
        {
            return VerifyPublished(inventory, witness, null);
        }

        internal static InstallStage StageInApprovedRoot(string root, PackageInventory inventory,
            Stream approvedArchive, Guid generation, string configuredProviderSha256)
        {
            var profile = new CheckpointProfile(root);
            return InstallStage.Open(() => new CurrentUserInstallRoot(profile.OpenInstallationRoot()),
                inventory, approvedArchive,
                generation, configuredProviderSha256);
        }

        internal static InstalledPackage VerifyPublishedInRoot(CheckpointDirectory root, PackageInventory inventory,
            InstallWitness witness, string configuredProviderSha256)
        {
            InstallStage.RequireInventory(inventory, witness, configuredProviderSha256);
            root.RequireOwner();
            if (root.StoreId != witness.RootIdentity)
                throw new UnauthorizedAccessException("The selected installation root differs from the staged root.");

            string path = Path.Combine(root.Root, witness.Generation.ToString("N"));
            using (var accepted = PinnedPackage.OpenApprovedRoot(path, inventory,
                configuredProviderSha256, false, witness.DirectoryIdentity))
            {
                return new InstalledPackage(witness);
            }
        }

        private sealed class CurrentUserInstallRoot : IInstallationRoot
        {
            private readonly CheckpointDirectory root;

            internal CurrentUserInstallRoot(CheckpointDirectory root)
            {
                this.root = root;
            }

            public string Identity { get { return root.StoreId; } }

            public CheckpointDirectory.InstallDirectoryStage CreateStage()
            {
                return root.CreateInstallStage();
            }

            public InstalledPackage VerifyPublished(PackageInventory inventory, InstallWitness witness, string providerPin)
            {
                return VerifyPublishedInRoot(root, inventory, witness, providerPin);
            }

            public void Dispose()
            {
                root.Dispose();
            }
        }
    }

    internal interface IInstallationRoot : IDisposable
    {
        string Identity { get; }
        CheckpointDirectory.InstallDirectoryStage CreateStage();
        InstalledPackage VerifyPublished(PackageInventory inventory, InstallWitness witness, string providerPin);
    }

    public sealed class InstallStage : IDisposable
    {
        private readonly object gate = new object();
        private readonly IInstallationRoot root;
        private readonly CheckpointDirectory.InstallDirectoryStage stage;
        private readonly PackageInventory inventory;
        private readonly string configuredProviderSha256;
        private Exception cleanupFailure;
        private bool disposed;

        private InstallStage(IInstallationRoot root, CheckpointDirectory.InstallDirectoryStage stage,
            PackageInventory inventory, Guid generation, string configuredProviderSha256)
        {
            this.root = root;
            this.stage = stage;
            this.inventory = inventory;
            this.configuredProviderSha256 = configuredProviderSha256;
            Witness = new InstallWitness(generation, root.Identity, stage.Id, inventory.Sha256);
        }

        public InstallWitness Witness { get; private set; }

        public Exception CleanupFailure
        {
            get
            {
                lock (gate)
                    return cleanupFailure;
            }
        }

        internal static InstallStage Open(Func<IInstallationRoot> openRoot, PackageInventory inventory,
            Stream approvedArchive, Guid generation, string configuredProviderSha256)
        {
            if (inventory == null)
                throw new ArgumentNullException("inventory");
            if (generation == Guid.Empty)
                throw new ArgumentException("Select a distinct package generation.", "generation");
            inventory.VerifyConfiguredProvider(configuredProviderSha256);

            IInstallationRoot directory = null;
            CheckpointDirectory.InstallDirectoryStage stage = null;
            try
            {
                inventory.WriteToStage(approvedArchive, (path, write) =>
                {
                    if (stage == null)
                    {
                        directory = openRoot();
                        stage = directory.CreateStage();
                    }
                    stage.WriteFile(path, write);
                });
                stage.Seal();
                var result = new InstallStage(directory, stage, inventory, generation, configuredProviderSha256);
                directory = null;
                stage = null;
                return result;
            }
            catch (Exception error)
            {
                Exception cleanup = CaptureCleanup(directory, CaptureCleanup(stage, null));
                if (cleanup != null)
                    throw new IOException("The package staging operation and its cleanup failed.",
                        new AggregateException(error, cleanup));
                throw;
            }
        }

        private static Exception CaptureCleanup(IDisposable resource, Exception previous)
        {
            if (resource == null)
                return previous;
            try
            {
                resource.Dispose();
                return previous;
            }
            catch (Exception error)
            {
                return previous == null ? error : new AggregateException(previous, error);
            }
        }

        internal static void RequireInventory(PackageInventory inventory, InstallWitness witness,
            string configuredProviderSha256)
        {
            if (inventory == null)
                throw new ArgumentNullException("inventory");
            if (witness == null)
                throw new ArgumentNullException("witness");
            if (inventory.Sha256 != witness.InventorySha256)
                throw new UnauthorizedAccessException("The staged release differs from the independently approved inventory.");

            inventory.VerifyConfiguredProvider(configuredProviderSha256);
        }

        public InstalledPackage Publish()
        {
            lock (gate)
            {
                if (disposed)
                    throw new ObjectDisposedException("InstallStage");

                try
                {
                    bool committed = false;
                    Exception failure = null;
                    try
                    {
                        committed = stage.TryPublish(Witness.Generation.ToString("N"));
                    }
                    catch (IOException renameFailure)
                    {
                        failure = renameFailure;
                    }
                    finally
                    {
                        cleanupFailure = CaptureCleanup(stage, cleanupFailure);
                    }

                    if (cleanupFailure != null)
                        throw new IOException("The package stage could not confirm cleanup after publication.",
                            failure == null ? cleanupFailure : new AggregateException(failure, cleanupFailure));
                    if (!committed && failure == null)
                        throw new IOException("The selected package generation already exists.");

                    try
                    {
                        return root.VerifyPublished(inventory, Witness, configuredProviderSha256);
                    }
                    catch (Exception readback)
                    {
                        if (failure == null)
                            throw;
                        throw new IOException("The package commit remains unconfirmed.",
                            new AggregateException(failure, readback));
                    }
                }
                finally
                {
                    Dispose();
                }
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed)
                    return;

                disposed = true;
                cleanupFailure = CaptureCleanup(root, CaptureCleanup(stage, cleanupFailure));
            }
        }
    }
}
