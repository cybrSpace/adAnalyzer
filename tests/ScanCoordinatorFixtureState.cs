using System;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

public static class ScanCoordinatorFixtureState
{
    public static readonly ConcurrentQueue<string> Trace = new ConcurrentQueue<string>();
    private static readonly ManualResetEventSlim entered = new ManualResetEventSlim();
    private static readonly ManualResetEventSlim release = new ManualResetEventSlim();
    private static readonly ManualResetEventSlim domainPageEntered = new ManualResetEventSlim();
    private static readonly ManualResetEventSlim domainPageRelease = new ManualResetEventSlim();
    private static int holdDomainPage;
    private static long scheduleClockTicks;
    public static Guid Foreground { get; set; }
    public static Assembly ExpectedAssembly { get; set; }
    public static string ExpectedModulePath { get; set; }
    public static Func<DateTimeOffset> ScheduleClock { get { return ReadScheduleClock; } }

    public static void Observe(string label, Guid runspace)
    {
        if (runspace == Guid.Empty || runspace == Foreground)
        {
            Trace.Enqueue("UnexpectedRunspace");
            throw new InvalidOperationException("Synthetic provider I/O must run in the packaged worker.");
        }

        Trace.Enqueue(label);
        if (label == "A.Identity")
        {
            entered.Set();
            if (!release.Wait(TimeSpan.FromSeconds(65)))
                throw new TimeoutException("The synthetic provider barrier expired.");
        }
        if ((label == "Domain.Page1" || label == "Inventory.Groups") &&
            Interlocked.Exchange(ref holdDomainPage, 0) != 0)
        {
            domainPageEntered.Set();
            if (!domainPageRelease.Wait(TimeSpan.FromSeconds(65)))
                throw new TimeoutException("The synthetic Domain page barrier expired.");
        }
    }

    public static bool WaitForFirstProvider()
    {
        return entered.Wait(TimeSpan.FromSeconds(20));
    }

    public static void ReleaseFirstProvider()
    {
        release.Set();
    }

    public static void HoldNextDomainPage()
    {
        domainPageEntered.Reset();
        domainPageRelease.Reset();
        Interlocked.Exchange(ref holdDomainPage, 1);
    }

    public static bool WaitForHeldDomainPage()
    {
        return domainPageEntered.Wait(TimeSpan.FromSeconds(20));
    }

    public static void ReleaseHeldDomainPage()
    {
        domainPageRelease.Set();
    }

    public static void SetScheduleClock(DateTimeOffset value)
    {
        Interlocked.Exchange(ref scheduleClockTicks, value.UtcTicks);
    }

    private static DateTimeOffset ReadScheduleClock()
    {
        return new DateTimeOffset(Interlocked.Read(ref scheduleClockTicks), TimeSpan.Zero);
    }

    public static void CreateOwnedDirectory(string path, byte[] descriptor)
    {
        var pinned = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
        try
        {
            var attributes = new SecurityAttributes
            {
                Size = Marshal.SizeOf(typeof(SecurityAttributes)),
                Descriptor = pinned.AddrOfPinnedObject()
            };
            if (!CreateDirectoryW(path, ref attributes))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not create a new protected fixture directory.");
        }
        finally
        {
            pinned.Free();
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        internal int Size;
        internal IntPtr Descriptor;
        internal int InheritHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateDirectoryW(string path, ref SecurityAttributes attributes);
}
