using System;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;

internal static class ScanCoordinatorDesktopClient
{
    private static readonly string[] Parameters =
    {
        "Role", "PrivateRoot", "OtherRoot", "ExpectedSid", "CoordinatorSid", "Route", "Request", "ForeignRequest"
    };

    private static int Main(string[] arguments)
    {
        if (arguments.Length != Parameters.Length * 2)
            return InvalidArguments();

        for (int index = 0; index < Parameters.Length; index++)
        {
            if (arguments[2 * index] != "-" + Parameters[index])
                return InvalidArguments();
        }

        try
        {
            var session = InitialSessionState.CreateDefault();
            session.ThrowOnRunspaceOpenError = true;
            using (var runspace = RunspaceFactory.CreateRunspace(session))
            using (var shell = PowerShell.Create())
            {
                runspace.Open();
                shell.Runspace = runspace;
                shell.AddCommand(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,
                    "PackagedScanCoordinatorClientFixture.ps1"));
                for (int index = 0; index < Parameters.Length; index++)
                    shell.AddParameter(Parameters[index], arguments[2 * index + 1]);

                foreach (var item in shell.Invoke())
                    Console.WriteLine(item);
                foreach (var error in shell.Streams.Error)
                    Console.Error.WriteLine(error);
                return shell.HadErrors ? 1 : 0;
            }
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }
    }

    private static int InvalidArguments()
    {
        Console.Error.WriteLine("Select the exact coordinator fixture arguments.");
        return 2;
    }
}
