using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

// Only the parent fixture owns this unnamed job. The bootstrap cannot spawn a shell
// until the parent has attached it, even when a client exits during startup.
public sealed class ForegroundClientJob : IDisposable
{
    private readonly SafeFileHandle job;
    private const int BasicAccounting = 1;
    private const int ExtendedLimits = 9;
    private const uint KillOnClose = 0x2000;

    [StructLayout(LayoutKind.Sequential)]
    private struct Limits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveLimit;
        public UIntPtr Affinity;
        public uint Priority, Scheduling;
        public ulong Reads, Writes, Other, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcess, PeakJob;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Accounting
    {
        public long User, Kernel, PeriodUser, PeriodKernel;
        public uint PageFaults, Total, Active, Terminated;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateJobObjectW(IntPtr security, IntPtr name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int type, ref Limits limits, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(SafeFileHandle job, int type, out Accounting data, int size, IntPtr length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(SafeFileHandle job, uint code);

    public ForegroundClientJob(IntPtr process)
    {
        job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero);
        var limits = new Limits { Flags = KillOnClose };
        if (job.IsInvalid || !SetInformationJobObject(job, ExtendedLimits, ref limits, Marshal.SizeOf(typeof(Limits))) ||
            !AssignProcessToJobObject(job, process))
        {
            var failure = new Win32Exception(Marshal.GetLastWin32Error());
            job.Dispose();
            throw failure;
        }
    }

    private Accounting Read()
    {
        Accounting data;
        if (!QueryInformationJobObject(job, BasicAccounting, out data, Marshal.SizeOf(typeof(Accounting)), IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return data;
    }

    public uint Drain(bool stop)
    {
        if (stop && Read().Active != 0 && !TerminateJobObject(job, 1223))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (!SpinWait.SpinUntil(() => Read().Active == 0, 5000))
            throw new TimeoutException("The foreground fixture still owns running processes.");
        return Read().Total;
    }

    public void Dispose() { job.Dispose(); }
}

// The alternate Windows logon starts this fixture only. Start the real -File
// process under the resulting identity, with no second logon or inherited console.
internal static class ForegroundClientHost
{
    private static int Main(string[] args)
    {
        if (args.Length < 2 || new StreamReader(Console.OpenStandardInput()).ReadLine() != "start")
            return 90;
        string engine = args[0];
        string entry = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "bin", "Invoke-ADAnalyzerForeground.ps1");
        string options = String.Join(" ", args, 2, args.Length - 2);
        string arguments = "-NoLogo -NoProfile -NonInteractive -File \"" + entry + "\" " + options;
        if (args[1] == "cmd")
        {
            arguments = "/d /s /v:off /c \"\"" + engine + "\" " + arguments + "\"";
            engine = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        }
        var start = new ProcessStartInfo(engine, arguments)
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using (var shell = Process.Start(start))
        {
            shell.StandardInput.Close();
            var output = shell.StandardOutput.BaseStream.CopyToAsync(Console.OpenStandardOutput());
            var error = shell.StandardError.BaseStream.CopyToAsync(Console.OpenStandardError());
            shell.WaitForExit();
            Task.WaitAll(output, error);
            return shell.ExitCode;
        }
    }
}
