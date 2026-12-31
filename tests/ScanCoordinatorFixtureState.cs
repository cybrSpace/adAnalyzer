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
    public static Delegate Attest { get; set; }
    public static Action<Assembly, string> AttestImplementation { get; set; }
    public static string ExpectedModulePath { get; set; }
    public static Func<DateTimeOffset> ScheduleClock { get { return ReadScheduleClock; } }

    // Redirected process streams can block synchronously for the whole contention trial.
    // Keep these reads off the worker pool that must also serve the broker.
    public static Task<string> ReadClientStream(System.IO.TextReader reader, bool line)
    {
        return Task.Factory.StartNew(() => line ? reader.ReadLine() : reader.ReadToEnd(),
            CancellationToken.None, TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach,
            TaskScheduler.Default);
    }

    // Use the packaged client against one owner-only peer before the real broker starts.
    public static void VerifyMalformedReply(Type pilot, System.Security.Principal.SecurityIdentifier owner, string registration)
    {
        var transport = pilot.Assembly.GetType("ADAnalyzer.Assessment.CoordinatorPipe", true);
        var create = transport.GetMethod("CreateServer", BindingFlags.NonPublic | BindingFlags.Static);
        var run = (Func<string, string, string, bool, string, int>)pilot.GetMethod("Run").CreateDelegate(
            typeof(Func<string, string, string, bool, string, int>));
        using (var peer = (System.IO.Pipes.NamedPipeServerStream)create.Invoke(null,
            new object[] { owner, new[] { owner.Value }, true, 1 }))
        using (var deadline = new CancellationTokenSource(5000))
        using (deadline.Token.Register(peer.Dispose))
        {
            var reply = SendMalformedReply(peer, deadline.Token);
            try
            {
                try
                {
                    run(registration, "synthetic", "0", false, null);
                    throw new InvalidOperationException("A non-ASCII foreground reply passed as printable text.");
                }
                catch (System.IO.InvalidDataException error)
                {
                    if (error.Message != "Unexpected foreground text.") throw;
                }
            }
            catch (Exception primary)
            {
                // Unblock an unconnected peer without losing the client failure.
                deadline.Cancel();
                try { reply.GetAwaiter().GetResult(); }
                catch (Exception cleanup) { primary.Data["PeerFailure"] = cleanup; }
                throw;
            }
            reply.GetAwaiter().GetResult();
        }
    }

    private static async Task SendMalformedReply(System.IO.Pipes.NamedPipeServerStream peer, CancellationToken token)
    {
        await peer.WaitForConnectionAsync(token).ConfigureAwait(false);
        var issue = new byte[72];
        for (int offset = 0; offset < issue.Length; )
        {
            int read = await peer.ReadAsync(issue, offset, issue.Length - offset, token).ConfigureAwait(false);
            if (read == 0) throw new System.IO.EndOfStreamException();
            offset += read;
        }
        if (issue[0] != 4 || issue[1] != 5)
            throw new InvalidOperationException("Expected a foreground Issue.");
        // A success frame whose final byte would become a printable '?' after lossy decoding.
        var frame = new byte[] { 0, 2, 0, 0x7e, 0xff };
        await peer.WriteAsync(frame, 0, frame.Length, token).ConfigureAwait(false);
    }

    // Use only a new, unattached session. Its stopped clock never belongs to a listener.
    public static void VerifyForegroundWait(Type coordinator)
    {
        const BindingFlags flags = BindingFlags.NonPublic | BindingFlags.Instance;
        var type = coordinator.GetNestedType("ForegroundSession", BindingFlags.NonPublic);
        var session = Activator.CreateInstance(type, true);
        var clock = (System.Diagnostics.Stopwatch)type.GetField("Clock", flags).GetValue(session);
        clock.Stop();
        var ticks = clock.GetType().GetField("_elapsed", flags) ?? clock.GetType().GetField("elapsed", flags);
        if (ticks == null || ticks.FieldType != typeof(long))
            throw new InvalidOperationException("No supported stopped-clock fixture on this engine.");
        var wait = type.GetField("WaitSeconds", flags);
        var expired = type.GetProperty("Expired", flags);
        foreach (int seconds in new[] { 0, 1, 1800 })
        {
            wait.SetValue(session, seconds);
            long limit = seconds == 0 ? 1800000L : 1000L * seconds;
            foreach (long ms in new[] { limit - 1, limit, limit + 1 })
            {
                // Stopwatch reports whole milliseconds. Check the fixture input independently.
                long raw = (long)(((decimal)ms + 0.5m) * System.Diagnostics.Stopwatch.Frequency / 1000m);
                ticks.SetValue(clock, raw);
                if (clock.ElapsedMilliseconds != ms ||
                    (bool)expired.GetValue(session, null) != (seconds > 0 && ms >= limit))
                    throw new InvalidOperationException("Incorrect foreground expiry at " + ms + " ms.");
            }
        }
    }

    // Place the disconnect inside the grant callback, before the worker decides to send.
    public static void VerifyForegroundWithdrawal(Type coordinator)
    {
        const BindingFlags fields = BindingFlags.NonPublic | BindingFlags.Instance;
        var type = coordinator.GetNestedType("ForegroundSession", BindingFlags.NonPublic);
        var session = Activator.CreateInstance(type, true);
        var withdrawal = new TaskCompletionSource<int>();
        var cancellation = new TaskCompletionSource<bool>();
        type.GetField("Withdrawal", fields).SetValue(session, withdrawal.Task);
        ((TaskCompletionSource<Task>)type.GetField("Watcher", fields).GetValue(session)).SetResult(cancellation.Task);
        using (var entered = new ManualResetEventSlim())
        {
            Func<bool> grant = () =>
            {
                withdrawal.SetResult(0);
                entered.Set();
                return true;
            };
            var check = Task.Run(() => (bool)type.GetMethod("CanDispatch", fields).Invoke(session, new object[] { grant }));
            try
            {
                if (!entered.Wait(5000) || check.Wait(100))
                    throw new InvalidOperationException("Dispatch did not join the pending withdrawal.");
            }
            finally
            {
                cancellation.SetResult(true);
            }
            if (!check.Wait(5000) || check.Result)
                throw new InvalidOperationException("A withdrawn foreground session could dispatch.");
        }
    }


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

    // Run two actual listener starts outside the PowerShell thread. Keep the winner alive
    // until the other claimant has tried to acquire the same Windows storage lease.
    public static int RaceListeners(Action first, Action second)
    {
        using (var start = new Barrier(2))
        {
            Func<Action, Task<bool>> claim = listen => Task.Factory.StartNew(() =>
            {
                if (!start.SignalAndWait(5000)) throw new TimeoutException("Recovery barrier expired.");
                try { listen(); return true; }
                catch (InvalidOperationException error)
                {
                    if (error.Message != "This machine already has a coordinator storage owner.") throw;
                    return false;
                }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            var left = claim(first);
            var right = claim(second);
            if (!Task.WaitAll(new Task[] { left, right }, 15000))
                throw new TimeoutException("Unsettled recovery claimant.");
            if (left.Result == right.Result) throw new InvalidOperationException("Expected one recovery owner.");
            return left.Result ? 0 : 1;
        }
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

// Replace only the Started write on one disposable broker. Its normal IOException path
// disconnects the real client, which must resolve the already accepted ID itself.
public sealed class InterruptedStartReply
{
    public int Calls;
    public volatile string Request;
    public Func<System.IO.Pipes.PipeStream, int, string, CancellationToken, Task> Callback { get { return Send; } }

    private Task Send(System.IO.Pipes.PipeStream pipe, int kind, string text, CancellationToken stopping)
    {
        if (kind == 10 && pipe.IsConnected && !stopping.IsCancellationRequested)
            Request = text;
        Interlocked.Increment(ref Calls);
        throw new System.IO.IOException("Interrupted synthetic start reply.");
    }
}

// One dedicated stdout reader for the cold indexed CLI only. Observe the first raw
// byte even without a newline. Bound each ASCII frame and the entire selection
// before retaining it (header, two families, 40 checks, 40 decisions, waiver, trailer).
public sealed class IndexedReportProbe
{
    private const int Rows = 85;
    private const int Frame = 4093;
    private readonly TaskCompletionSource<bool> started = new TaskCompletionSource<bool>();
    private readonly TaskCompletionSource<int> first = new TaskCompletionSource<int>();
    private readonly TaskCompletionSource<string>[] lines = new TaskCompletionSource<string>[Rows + 1];

    public Task Started { get { return started.Task; } }
    public Task<int> FirstByte { get { return first.Task; } }
    public Task<string> Line(int index) { return lines[index].Task; }
    public Task Completion { get; private set; }
    public long HeaderAt { get; private set; }
    public long FirstDecisionAt { get; private set; }
    public int RowsThroughDecision { get; private set; }
    public int BytesThroughDecision { get; private set; }
    public int BytesRead { get; private set; }

    public IndexedReportProbe(System.IO.Stream output)
    {
        for (int i = 0; i < lines.Length; i++)
            lines[i] = new TaskCompletionSource<string>();
        Completion = Task.Factory.StartNew(() => Read(output), CancellationToken.None,
            TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach, TaskScheduler.Default);
    }

    private void Read(System.IO.Stream output)
    {
        int row = 0;
        try
        {
            var line = new System.Text.StringBuilder(Frame);
            started.SetResult(true);
            int value = output.ReadByte();
            first.SetResult(value);
            while (value != -1)
            {
                if (row == Rows)
                    throw new System.IO.InvalidDataException("Unexpected output after indexed selection.");
                BytesRead++;
                if (value == '\r')
                {
                    value = output.ReadByte();
                    if (value != '\n')
                        throw new System.IO.InvalidDataException("Invalid indexed line ending.");
                    BytesRead++;
                }
                if (value == '\n')
                {
                    string text = line.ToString();
                    if (row == 0) HeaderAt = System.Diagnostics.Stopwatch.GetTimestamp();
                    if (RowsThroughDecision == 0 && text.StartsWith("Decision ", StringComparison.Ordinal))
                    {
                        FirstDecisionAt = System.Diagnostics.Stopwatch.GetTimestamp();
                        RowsThroughDecision = row + 1;
                        BytesThroughDecision = BytesRead;
                    }
                    lines[row++].SetResult(text);
                    line.Clear();
                }
                else
                {
                    if (value < 32 || value > 126 || line.Length == Frame)
                        throw new System.IO.InvalidDataException("Unbounded or invalid indexed output.");
                    line.Append((char)value);
                }
                value = output.ReadByte();
            }
            if (line.Length != 0)
                throw new System.IO.InvalidDataException("Incomplete indexed line.");
            lines[row].SetResult(null);
        }
        catch (Exception error)
        {
            started.TrySetException(error);
            first.TrySetException(error);
            lines[row].TrySetException(error);
            throw;
        }
    }
}

// Report time is private to one broker and independent of the scheduler and approval timestamps.
public sealed class SyntheticReportClock
{
    private long ticks;
    public int Reads, HoldAt, HoldSeconds;
    public bool HeldOnPool;
    public ManualResetEventSlim Held, Release;
    public volatile bool TimedOut;
    public Func<DateTimeOffset> Callback { get { return Read; } }

    public void Set(DateTimeOffset value)
    {
        Interlocked.Exchange(ref ticks, value.UtcTicks);
    }

    private DateTimeOffset Read()
    {
        // Freeze this validation sample. A later disclosure must sample again under the file pin.
        long sampled = Interlocked.Read(ref ticks);
        if (Interlocked.Increment(ref Reads) == HoldAt)
        {
            HeldOnPool = Thread.CurrentThread.IsThreadPoolThread;
            Held.Set();
            if (!Release.Wait(TimeSpan.FromSeconds(HoldSeconds)))
            {
                TimedOut = true;
                throw new InvalidOperationException("The validation barrier was not released.");
            }
        }
        return new DateTimeOffset(sampled, TimeSpan.Zero);
    }
}

// This witness survives broker restarts and never consults the broker's directory.
public sealed class SyntheticProfileAuthority<T> where T : class
{
    public T[] Approved;
    public int Index, Reads, Advances;
    public ManualResetEventSlim Release;
    public int Held, Returned;
    public volatile bool TimedOut;
    public volatile string Mode;
    public T Substitute;
    public Func<T> Reader { get { return Read; } }
    public Func<T, T, bool> Publisher { get { return Advance; } }

    public T Read()
    {
        // Hold independent calls outside the selection lock. Timed-out callers leave real work behind.
        if (Mode == "Hold")
        {
            Interlocked.Increment(ref Held);
            if (!Release.Wait(30000))
            {
                TimedOut = true;
                throw new TimeoutException();
            }
            Interlocked.Increment(ref Returned);
        }
        lock (Approved)
        {
            Reads++;
            if (Mode == "Error") throw new InvalidOperationException("Private host failure.");
            if (Mode == "Missing") return null;
            return Mode == "Substitute" ? Substitute : Approved[Index];
        }
    }

    public bool Advance(T expected, T next)
    {
        lock (Approved)
        {
            Advances++;
            if (Mode == "Refused") return false;
            var match = typeof(T).GetMethod("MatchesSelection");
            if (Index + 1 >= Approved.Length ||
                !(bool)match.Invoke(Approved[Index], new object[] { expected }) ||
                !(bool)match.Invoke(Approved[Index + 1], new object[] { next }))
                return false;
            Index++;
            if (Mode == "LostReply") throw new InvalidOperationException("Host reply lost.");
            if (Mode == "MissingReadback") Mode = "Missing";
            return true;
        }
    }
}

// The synthetic reader never changes Windows groups. The pipe must authenticate
// each account and ask about its exact, independently registered route.
public sealed class CoordinatorRoster<TRequest, TGrant, TApproval> where TApproval : class
{
    public TApproval Approval, ReceiptApproval;
    public string[] DirectMembers;
    public TApproval[] EditApprovals;
    public TApproval[] Mismatches;
    public int Refusals, ReplayedDisclosures;
    public Guid Revision, RouteA, RouteB;
    public string SidA, SidB, IntentA, IntentB, ReaderSid;
    public ManualResetEventSlim Held, Release;
    public CountdownEvent Drained;
    public int ChangedOffers, RestoredOffers;
    public long OfferDelayMs;
    public Guid RestoredRevision;
    public string RestoredIntent;
    public int DisclosureLimit, Disclosures;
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
        if (purpose == "EditCurrent" || purpose == "EditNext")
        {
            if ((!primary && caller != SidB) || (Guid)Field(request, "RouteId") != route ||
                (string)Field(request, "ReaderSid") != ReaderSid || EditApprovals == null)
                throw new InvalidOperationException("Unexpected profile editor or route.");
            Calls.Enqueue((primary ? "A." : "B.") + purpose);
            if (mode == "RemoveAt" + purpose || mode == "Removed")
                return default(TGrant);
            foreach (var approval in EditApprovals)
            {
                var permission = typeof(TApproval).GetMethod("Bind").Invoke(approval, new object[] {
                    request, "S-1-5-32-544", new[] { SidA, SidB }, true, DateTimeOffset.UtcNow
                });
                if (permission != null)
                    return (TGrant)permission;
            }
            return default(TGrant);
        }
        bool receipt = purpose == "ReceiptStatus" || purpose == "ReceiptDisclose" ||
            purpose == "ReceiptReportRead" || purpose == "ReceiptReportDisclose";
        if ((!primary && caller != SidB) || (Guid)Field(request, "RouteId") != route ||
            (!receipt && ((Guid)Field(request, "Revision") != Revision || (string)Field(request, "Intent") != intent)) ||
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
        // Count only this client's launch grants. The second follows the valid detach echo.
        if (primary && mode == "RevokeDetachA" && purpose == "Background" &&
            Interlocked.Increment(ref Disclosures) == 2)
            return default(TGrant);
        if (primary && mode == "ExpireOfferA" && purpose == "Offer")
        {
            // Model a valid approval that consumes the entire one-second client budget.
            var timer = System.Diagnostics.Stopwatch.StartNew();
            long remaining;
            while ((remaining = 1000 - timer.ElapsedMilliseconds) > 0)
                Thread.Sleep((int)remaining);
            Interlocked.Exchange(ref OfferDelayMs, timer.ElapsedMilliseconds);
        }
        bool held = (primary && mode == "HoldDetachA" && purpose == "Disclose" &&
            Interlocked.Increment(ref Disclosures) == 2) ||
            (!primary && mode == "HoldLookupB" && purpose == "ReportLookup") ||
            (!primary && mode == "HoldCaptureB" && purpose == "Capture") ||
            primary && ((mode == "HoldStatusA" && purpose == "Status") ||
            (mode == "HoldCancelA" && purpose == "Cancel") ||
            (mode == "HoldConfirmA" && purpose == "Confirm"));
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

        if (mode == "InterruptReport" && !primary && purpose == "ReportDisclose" &&
            Interlocked.Increment(ref Disclosures) > DisclosureLimit)
            mode = Mode = "Removed";

        if (mode == "InterruptDetail" && !primary)
        {
            // A status refresh starts its own disclosure sequence. Count the last
            // progress (or start), report admission, then one grant per delivered line.
            if (purpose == "Status")
                Interlocked.Exchange(ref Disclosures, 0);
            if (purpose == "Disclose" && Interlocked.Increment(ref Disclosures) > DisclosureLimit)
                mode = Mode = "Removed";
        }
        var members = DirectMembers ?? new[] { SidA, SidB };
        if (mode == "RemoveA")
            members = new[] { SidB };
        if (mode == "Removed" || mode == "RemoveAt" + purpose ||
            (mode == "Unconfirmed" && (purpose == "Dispatch" || purpose == "Disclose")))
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

        // Simulate a new approval revision only for the waiting client's next offer.
        bool changed = mode == "ChangedWaitingProfile" && !primary && purpose == "Offer";
        if (changed)
            Interlocked.Increment(ref ChangedOffers);
        // Switch the new-start approval at the first free slot. Existing control
        // and disclosure requests still refer to the holder's frozen scan.
        bool restored = mode == "RestoreAtOffer" && !primary && purpose == "DiscloseOffer";
        if (restored)
            Interlocked.Increment(ref RestoredOffers);
        var group = mode == "OtherGroup" ? "S-1-5-32-545" : "S-1-5-32-544";
        TGrant grant;
        if (receipt && ReceiptApproval == null)
            return default(TGrant);
        if (receipt || (Approval != null && !changed && !restored))
        {
            var bind = typeof(TApproval).GetMethod("Bind");
            var args = new object[] { request, group, members, mode != "Partial", observed };
            grant = (TGrant)bind.Invoke(receipt ? ReceiptApproval : Approval, args);
            if (!primary && purpose == "ReceiptDisclose")
            {
                // Hold a real, already bound original grant. Never stall lookup or either status check.
                if (mode == "LateReceipt" && (object)grant != null)
                {
                    previous = grant;
                    Held.Set();
                    if (!Release.Wait(30000))
                    {
                        TimedOut = true;
                        throw new TimeoutException();
                    }
                    Drained.Signal();
                }
                else if (mode == "RestoredReceipt" && (object)grant != null)
                {
                    // The same direct roster and request must not bind against restored r9 content.
                    grant = (TGrant)bind.Invoke(Approval, args);
                    if ((object)grant == null)
                        Interlocked.Increment(ref Refusals);
                }
                else if (mode == "ReplayReceipt" && (object)grant != null && (object)previous != null)
                {
                    Interlocked.Increment(ref ReplayedDisclosures);
                    return previous;
                }
            }
            if (mode == "Independent")
            {
                // Use one authenticated offer and exactly the same fresh roster for each comparison.
                if ((object)grant == null || purpose != "Offer")
                    throw new InvalidOperationException("Expected the approved control to bind.");
                foreach (var candidate in Mismatches)
                {
                    grant = (TGrant)bind.Invoke(candidate, args);
                    if ((object)grant != null)
                        throw new InvalidOperationException("A different approval granted the request.");
                    Interlocked.Increment(ref Refusals);
                }
            }
        }
        else
            grant = (TGrant)typeof(TRequest).GetMethod("Bind").Invoke(request, new object[] {
                group, mode == "OtherRoute" ? RouteB : route,
                restored ? RestoredRevision : (mode == "OtherRevision" || changed ? RouteB : Revision),
                restored ? RestoredIntent : (mode == "OtherIntent" ? IntentB : intent),
                members, mode != "Partial", observed
            });
        if (mode == "Allow" && purpose == "Status")
            previous = grant;
        if (held)
            Drained.Signal();
        return grant;
    }
}
