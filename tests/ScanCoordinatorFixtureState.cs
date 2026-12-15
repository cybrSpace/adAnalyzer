using System;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;

public static class ScanCoordinatorFixtureState
{
    public static readonly ConcurrentQueue<string> Trace = new ConcurrentQueue<string>();
    private static readonly ManualResetEventSlim entered = new ManualResetEventSlim();
    private static readonly ManualResetEventSlim release = new ManualResetEventSlim();
    public static Guid Foreground { get; set; }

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
    }

    public static bool WaitForFirstProvider()
    {
        return entered.Wait(TimeSpan.FromSeconds(20));
    }

    public static void ReleaseFirstProvider()
    {
        release.Set();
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
