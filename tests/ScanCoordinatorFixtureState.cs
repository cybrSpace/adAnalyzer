using System;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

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

    // Only the disposable journal is delayed. This thread never owns the broker gate.
    public static Task HoldJournal(object gate, ManualResetEventSlim ready, ManualResetEventSlim resume)
    {
        return Task.Factory.StartNew(() =>
        {
            if (!Monitor.TryEnter(gate, 5000))
                throw new TimeoutException("The journal did not reach the fixture barrier.");
            try
            {
                ready.Set();
                if (!resume.Wait(65000))
                    throw new TimeoutException("The journal delay exceeded its watchdog.");
            }
            finally { Monitor.Exit(gate); }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    public static bool WaitForSettlementOwner(object broker, Guid id)
    {
        const BindingFlags flags = BindingFlags.NonPublic | BindingFlags.Instance;
        var gate = broker.GetType().GetField("gate", flags).GetValue(broker);
        var field = broker.GetType().GetField("settling", flags);
        return SpinWait.SpinUntil(() =>
        {
            if (!Monitor.TryEnter(gate))
                return false;
            try
            {
                var record = field.GetValue(broker);
                if (record == null)
                    return false;
                var request = record.GetType().GetField("Request", flags).GetValue(record);
                return (Guid)request.GetType().GetField("Id", flags).GetValue(request) == id;
            }
            finally { Monitor.Exit(gate); }
        }, 12000);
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

// The synthetic reader never changes Windows groups. The pipe must authenticate
// each account and ask about its exact, independently registered route.
public sealed class CoordinatorRoster<TRequest, TGrant>
{
    public Guid Revision, RouteA, RouteB;
    public string SidA, SidB, IntentA, IntentB, ReaderSid;
    public ManualResetEventSlim Held, Release;
    public CountdownEvent Drained;
    public volatile bool TimedOut;
    public volatile string Mode = "Allow";
    public readonly ConcurrentQueue<string> Dispatches = new ConcurrentQueue<string>();
    public readonly ConcurrentQueue<string> Calls = new ConcurrentQueue<string>();
    public Func<TRequest, TGrant> Callback { get { return Read; } }
    private TGrant previous;

    private static object Field(TRequest request, string name)
    {
        return typeof(TRequest).GetProperty(name).GetValue(request, null);
    }

    public TGrant Read(TRequest request)
    {
        var mode = Mode;
        var caller = (string)Field(request, "CallerSid");
        var purpose = (string)Field(request, "Purpose");
        var primary = caller == SidA;
        var route = primary ? RouteA : RouteB;
        var intent = primary ? IntentA : IntentB;
        if ((!primary && caller != SidB) || (Guid)Field(request, "Revision") != Revision ||
            (Guid)Field(request, "RouteId") != route || (string)Field(request, "Intent") != intent ||
            (string)Field(request, "ReaderSid") != ReaderSid)
        {
            Calls.Enqueue("Unexpected");
            throw new InvalidOperationException("The authenticated request changed.");
        }
        // Worker execution and the initial pipe reply can complete in either order.
        (purpose == "Dispatch" ? Dispatches : Calls).Enqueue((primary ? "A." : "B.") + purpose);
        if (mode == "Unavailable")
            throw new InvalidOperationException("Synthetic roster read failed.");
        if (mode == "Missing")
            return default(TGrant);
        if (mode == "Replay")
            return previous;
        bool held = primary && ((mode == "HoldStatusA" && purpose == "Status") ||
            (mode == "HoldCancelA" && purpose == "Cancel"));
        if (held)
        {
            // A valid late response must not grant access or release a reader slot early.
            Held.Set();
            if (!Release.Wait(30000))
            {
                TimedOut = true;
                throw new TimeoutException();
            }
        }

        var members = new[] { SidA, SidB };
        if (mode == "RemoveA")
            members = new[] { SidB };
        if (mode == "Removed" || mode == "RemoveAt" + purpose)
            members = new string[0];
        if (mode == "Indirect")
            members = new[] { SidB, "S-1-5-32-545" }; // The first disposable client belongs to Users.
        if (mode == "Malformed")
            members = new[] { SidA, "invalid" };
        var observed = DateTimeOffset.UtcNow;
        if (mode == "Stale")
            observed = ((DateTimeOffset)Field(request, "StartedAt")).AddSeconds(-1);
        if (mode == "Future")
            observed = observed.AddDays(1);

        var grant = (TGrant)typeof(TRequest).GetMethod("Bind").Invoke(request, new object[] {
            mode == "OtherGroup" ? "S-1-5-32-545" : "S-1-5-32-544",
            mode == "OtherRoute" ? RouteB : route,
            mode == "OtherRevision" ? RouteB : Revision,
            mode == "OtherIntent" ? IntentB : intent,
            members, mode != "Partial", observed
        });
        if (mode == "Allow" && purpose == "Status")
            previous = grant;
        if (held)
            Drained.Signal();
        return grant;
    }
}
