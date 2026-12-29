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

// Only the output sink is gated. The console and the packaged client handle each interrupt.
public sealed class ForegroundDisplayGate : TextWriter
{
    private readonly TextWriter output;
    private readonly string mode;
    private bool closed;

    private ForegroundDisplayGate(string mode) { output = Console.Out; this.mode = mode; }
    public static void Attach(string mode) { Console.SetOut(new ForegroundDisplayGate(mode)); }
    public override System.Text.Encoding Encoding { get { return output.Encoding; } }
    public override void Write(char value) { output.Write(value); }
    public override void Write(string value) { output.Write(value); }
    public override void Flush() { output.Flush(); }

    public override void WriteLine(string line)
    {
        if (closed)
        {
            // The next real detail write goes to a local pipe whose only reader has closed.
            using (var pipe = new System.IO.Pipes.AnonymousPipeServerStream(System.IO.Pipes.PipeDirection.Out))
            {
                pipe.DisposeLocalCopyOfClientHandle();
                byte[] data = Encoding.GetBytes(line + NewLine);
                try { pipe.Write(data, 0, data.Length); }
                catch (IOException) { Console.Error.WriteLine("FixtureClosedConsumer"); throw; }
            }
            throw new InvalidOperationException("Closed consumer accepted data.");
        }
        if (line == null || !line.EndsWith(" InventoryPosition=1", StringComparison.Ordinal))
        {
            output.WriteLine(line);
            return;
        }
        if (mode == "closed")
        {
            output.WriteLine(line);
            output.Flush();
            closed = true;
            return;
        }

        // Subscribe after the client and before the parent can observe the barrier.
        int count = 0;
        var signals = new TaskCompletionSource<bool>[mode == "repeat" ? 2 : 1];
        for (int i = 0; i < signals.Length; i++)
            signals[i] = new TaskCompletionSource<bool>();
        ConsoleCancelEventHandler observed = (sender, args) =>
        {
            if (args.SpecialKey != ConsoleSpecialKey.ControlC)
                return;
            int index = Interlocked.Increment(ref count) - 1;
            if (index < signals.Length)
                signals[index].TrySetResult(true);
        };
        Console.CancelKeyPress += observed;
        try
        {
            output.WriteLine(line);
            output.Flush();
            foreach (var signal in signals)
            {
                if (!signal.Task.Wait(15000))
                    throw new TimeoutException("Missing foreground interrupt.");
                Console.Error.WriteLine("FixtureDisplayCtrlC");
            }
        }
        finally { Console.CancelKeyPress -= observed; }
    }
}

// The alternate Windows logon starts this fixture only. Start the real -File
// process under the resulting identity, with no second logon or inherited console.
internal static class ForegroundClientHost
{
    private static int Main(string[] args)
    {
        if (args.Length < 2)
            return 90;
        var control = new StreamReader(Console.OpenStandardInput());
        bool display = args[1] == "detail" || args[1] == "repeat" || args[1] == "closed";
        bool interrupt = args[1] == "interrupt" || (display && args[1] != "closed");
        if (interrupt)
        {
            if (!ReadSignal(control, "start")) return 90;
        }
        else
        {
            var signal = control.ReadLine();
            if (signal == "prepare")
            {
                // Complete the alternate logon before the active scan, without starting the shell.
                Console.Out.WriteLine("Host ready");
                Console.Out.Flush();
                signal = control.ReadLine();
            }
            if (signal != "start") return 90;
        }
        string engine = args[0];
        string entry = display ? Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ForegroundDisplayFixture.ps1") :
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "bin", "Invoke-ADAnalyzerForeground.ps1");
        string options = String.Join(" ", args, 2, args.Length - 2);
        if (display)
            options = "-OutputCase " + args[1] + " " + options;
        string arguments = "-NoLogo -NoProfile -NonInteractive -File \"" + entry + "\" " + options;
        if (args[1] == "cmd" || args[1] == "closed")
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
        if (interrupt)
            return RunWithInterrupt(start, control, Console.OpenStandardOutput(), Console.OpenStandardError(), args[1]);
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

    private static bool ReadSignal(StreamReader control, string expected)
    {
        var line = Task.Run(() => control.ReadLine());
        // Two cold shell startups and their protocol barriers can overlap this wait.
        return line.Wait(180000) && line.Result == expected;
    }

    private delegate bool ControlHandler(uint kind);
    private static volatile bool received;
    private static readonly ControlHandler handler = Observe;

    private static bool Observe(uint kind)
    {
        if (kind != 0)
            return false;
        received = true;
        return true;
    }

    [DllImport("kernel32.dll")]
    private static extern bool FreeConsole();

    [DllImport("kernel32.dll")]
    private static extern bool AllocConsole();

    [DllImport("kernel32.dll")]
    private static extern bool SetConsoleCtrlHandler(ControlHandler callback, bool add);

    [DllImport("kernel32.dll")]
    private static extern uint GetConsoleProcessList([Out] uint[] members, uint capacity);

    [DllImport("kernel32.dll")]
    private static extern bool GenerateConsoleCtrlEvent(uint kind, uint group);

    // Drain the shell from startup. Only the controller acknowledgement writes to stderr before exit.
    private static async Task<int> CaptureError(Stream source, byte[] kept, TaskCompletionSource<bool> first)
    {
        int total = 0;
        var block = new byte[1024];
        int count;
        while ((count = await source.ReadAsync(block, 0, block.Length)) > 0)
        {
            if (total < kept.Length)
                Buffer.BlockCopy(block, 0, kept, total, Math.Min(count, kept.Length - total));
            total = Math.Min(total + count, kept.Length + 1);
            const string ack = "FixtureDisplayCtrlC\r\n";
            if (first != null && total >= ack.Length)
                first.TrySetResult(System.Text.Encoding.ASCII.GetString(kept, 0, ack.Length) == ack);
        }
        return total;
    }

    private static int RunWithInterrupt(ProcessStartInfo start, StreamReader control, Stream output, Stream error, string mode)
    {
        // Preserve the controller's redirected streams. Never attach to another process's console.
        if (!FreeConsole() || !AllocConsole())
            return 91;
        try
        {
            uint self;
            using (var bootstrap = Process.GetCurrentProcess())
                self = (uint)bootstrap.Id;
            var members = new uint[2];
            if (GetConsoleProcessList(members, 2) != 1 || members[0] != self ||
                !SetConsoleCtrlHandler(null, false) || !SetConsoleCtrlHandler(handler, true))
                return 92;

            start.CreateNoWindow = false;
            using (var shell = Process.Start(start))
            {
                shell.StandardInput.Close();
                var stdout = shell.StandardOutput.BaseStream.CopyToAsync(output);
                var diagnostic = new byte[4096];
                var first = mode == "repeat" ? new TaskCompletionSource<bool>() : null;
                var stderr = CaptureError(shell.StandardError.BaseStream, diagnostic, first);
                if (!ReadSignal(control, "interrupt") || shell.HasExited || received)
                    return 93;

                // Ctrl+C reaches the whole console. Only this bootstrap and its direct child may share it.
                uint child = (uint)shell.Id;
                for (int i = 0; i < (first == null ? 1 : 2); i++)
                {
                    // Send a second event only after this shell observed the first.
                    if (i != 0 && (!first.Task.Wait(5000) || !first.Task.Result))
                        return 98;
                    if (shell.HasExited || GetConsoleProcessList(members, 2) != 2 ||
                        !((members[0] == self && members[1] == child) || (members[1] == self && members[0] == child)))
                        return 94;
                    received = false;
                    if (!GenerateConsoleCtrlEvent(0, 0) || !SpinWait.SpinUntil(() => received, 5000))
                        return 95;
                    byte[] marker = System.Text.Encoding.ASCII.GetBytes("FixtureCtrlC\r\n");
                    error.Write(marker, 0, marker.Length);
                    error.Flush();
                }
                if (!shell.WaitForExit(60000))
                    return 96;
                if (mode != "interrupt")
                {
                    byte[] exit = System.Text.Encoding.ASCII.GetBytes("FixtureChildExit=" + shell.ExitCode + "\r\n");
                    error.Write(exit, 0, exit.Length);
                    error.Flush();
                }
                if (!Task.WaitAll(new Task[] { stdout, stderr }, 5000))
                    return 96;
                if (stderr.Result != 0)
                {
                    error.Write(diagnostic, 0, Math.Min(stderr.Result, diagnostic.Length));
                    error.Flush();
                    if (stderr.Result > diagnostic.Length)
                        return 97;
                }
                return shell.ExitCode;
            }
        }
        finally { FreeConsole(); }
    }
}
