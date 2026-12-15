using System;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;

namespace ADAnalyzer.Packaging
{
    public sealed class ProviderReceipt
    {
        public string AssemblyIdentity { get; private set; }
        public Guid ModuleVersionId { get; private set; }

        internal ProviderReceipt(Assembly assembly)
        {
            AssemblyIdentity = assembly.FullName;
            ModuleVersionId = assembly.ManifestModule.ModuleVersionId;
        }
    }

    public static class ProviderMetadata
    {
        public static ProviderReceipt Inspect(PinnedPackage package, string powerShellHome)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("Bundled provider metadata verification requires Windows.");
            if (package == null)
                throw new ArgumentNullException("package");
            if (Environment.GetEnvironmentVariable("ADPS_LoadDefaultDrive") != "0")
                throw new InvalidOperationException("Start the verification process with ADPS_LoadDefaultDrive set to 0.");

            using (var runspace = CreateInspectionRunspace(powerShellHome))
            using (var shell = PowerShell.Create())
            {
                runspace.Open();
                shell.Runspace = runspace;
                shell.AddScript(Inspection).AddArgument(package.ManifestPath);
                var values = shell.Invoke();
                if (shell.HadErrors || values.Count != 2)
                    throw new InvalidOperationException("The package did not expose its two expected directory commands.");

                string[] expected = { "Get-ADRootDSE", "Get-ADUser" };
                Assembly approved = null;
                for (int i = 0; i < expected.Length; i++)
                {
                    var command = values[i].BaseObject as CmdletInfo;
                    if (command == null || command.Name != expected[i] || command.Module == null)
                        throw new InvalidOperationException("The package returned unexpected directory metadata.");

                    Assembly implementation = command.ImplementingType.Assembly;
                    package.AttestImplementation(implementation, command.Module.Path);
                    approved = implementation;
                }
                return new ProviderReceipt(approved);
            }
        }

        internal static Runspace CreateInspectionRunspace(string powerShellHome)
        {
            if (string.IsNullOrEmpty(powerShellHome) || !Path.IsPathRooted(powerShellHome))
                throw new ArgumentException("Select the trusted PowerShell engine home.", "powerShellHome");

            var modules = new string[2];
            string[] required = { "Microsoft.PowerShell.Management", "Microsoft.PowerShell.Utility" };
            for (int i = 0; i < required.Length; i++)
            {
                modules[i] = Path.Combine(powerShellHome, "Modules", required[i], required[i] + ".psd1");
                if (!File.Exists(modules[i]))
                    throw new FileNotFoundException("A required engine-owned PowerShell module is unavailable.");
            }

            var session = InitialSessionState.CreateDefault2();
            session.ThrowOnRunspaceOpenError = true;
            session.Variables.Add(new SessionStateVariableEntry("PSModuleAutoLoadingPreference", "None",
                "Restrict managed verification to explicitly selected modules."));
            session.ImportPSModule(modules);
            return RunspaceFactory.CreateRunspace(session);
        }

        private const string Inspection = @"
param([string]$Manifest)

$ErrorActionPreference = 'Stop'
if ($env:ADPS_LoadDefaultDrive -cne '0') {
    throw 'Start the verification process with ADPS_LoadDefaultDrive set to 0.'
}

$module = Microsoft.PowerShell.Core\Import-Module -Name $Manifest -Scope Local -PassThru -DisableNameChecking
try {
    foreach ($drive in Microsoft.PowerShell.Management\Get-PSDrive) {
        if ($drive.Name -ieq 'AD') {
            throw 'The managed verification process must not have a directory drive.'
        }
    }
    foreach ($name in 'Get-ADRootDSE', 'Get-ADUser') {
        $resolved = @(& $module {
            param([string]$Name)
            Microsoft.PowerShell.Core\Get-Command -Name $Name -CommandType Cmdlet -ListImported -All
        } $name)
        if ($resolved.Count -ne 1) {
            throw 'The managed package did not select one bundled provider implementation.'
        }
        $resolved[0]
    }
}
finally {
    Microsoft.PowerShell.Core\Remove-Module -ModuleInfo $module
}
";
    }
}
