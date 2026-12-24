using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ADAnalyzer.Assessment
{
    public sealed partial class ScanCoordinator
    {
        private Route pilotRoute;
        private byte[] pilotBinding;
        private int attachedClients;
        private int foregroundWaiter;

        // The fixture host provisions one read-only binding beside its trusted client.
        // Rotating the registration also invalidates a restored copy of an old profile.
        public byte[] EnableForegroundPilot(Guid routeId)
        {
            return EnableForeground(routeId, false);
        }

        public byte[] EnableSharedForeground(Guid routeId)
        {
            return EnableForeground(routeId, true);
        }

        private byte[] EnableForeground(Guid routeId, bool shared)
        {
            lock (gate)
            {
                Route route;
                if (closing || server != null || pilotRoute != null || operatorReader == null ||
                    !routes.TryGetValue(routeId, out route) || route.PilotPlan == null || route.Shared != shared)
                    throw new InvalidOperationException("Select one restricted catalog before listening.");

                byte[] binding;
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    var plan = route.PilotPlan;
                    string registration = String.Join("\n", shared ? ForegroundPilot.SharedKind : ForegroundPilot.PilotKind,
                        identity.User.Value, routeId.ToString("D"), operatorRevision.ToString("D"),
                        Guid.NewGuid().ToString("D"), plan.ProfileId, plan.ScopeId, Convert.ToBase64String(route.Intent));
                    if (shared)
                        registration += "\n" + route.ReaderSid;
                    binding = Encoding.UTF8.GetBytes(registration);
                }
                using (var hash = SHA256.Create())
                    pilotBinding = hash.ComputeHash(binding);
                pilotRoute = route;
                return binding;
            }
        }

        private sealed class ForegroundSession
        {
            internal readonly Stopwatch Clock = Stopwatch.StartNew();
            internal int WaitSeconds;
            internal Guid RequestId;
            internal bool Shared;
            internal bool Save;
            internal CatalogPublication Publication;
            internal string SaveOutcome = "Unresolved";
            internal volatile bool Revoked;
            internal bool WithdrawalClaimed;
            internal readonly byte[] Signal = new byte[1];
            internal readonly TaskCompletionSource<Task> Watcher = new TaskCompletionSource<Task>();

            // Confirmation and permission checks can both overlap a disconnect.
            // Join the cancellation decision before the worker can enter cleanup.
            internal bool CanDispatch(Func<bool> approve)
            {
                var watcher = Watcher.Task.GetAwaiter().GetResult();
                if (!Detached)
                {
                    bool allowed = approve();
                    if (!Detached)
                        return allowed;
                }
                watcher.GetAwaiter().GetResult();
                return false;
            }

            internal Task<int> Withdrawal;
            internal ScanOperation Operation { get; private set; }

            internal void Attach(ScanOperation operation)
            {
                Operation = operation;
                // Shared cancellation requires a current grant outside the admission lock.
                if (Shared)
                    return;
                // A blocked status reply or approval callback must not delay a disconnect.
                Withdrawal.ContinueWith(_ => operation.RequestCancellation(), CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }

            // Zero means one immediate offer, still subject to the normal confirmation timeout.
            internal bool Expired { get { return WaitSeconds > 0 && Clock.ElapsedMilliseconds >= 1000L * WaitSeconds; } }
            internal bool Detached { get { return Withdrawal.IsCompleted; } }
        }

        private async Task ServeForeground(NamedPipeServerStream pipe, byte[] frame, string caller)
        {
            var session = new ForegroundSession();
            var token = stopping.Token;
            var route = pilotRoute;
            var options = await CoordinatorPipe.ReadFrame(pipe, ForegroundPilot.OptionsLength, token).ConfigureAwait(false);
            session.WaitSeconds = BitConverter.ToInt32(options, 32);
            bool detail = (options[36] & ForegroundPilot.DetailOption) != 0;
            session.Shared = (options[36] & ForegroundPilot.SharedOption) != 0;
            session.Save = (options[36] & ForegroundPilot.SaveOption) != 0;
            string threshold = PilotReport.Threshold(options[37]);
            if (route == null || route.Id != ParseGuid(frame, 2) || route.Shared != session.Shared ||
                !route.Admits(caller) || (route.Shared && CoordinatorPipe.GetClientSid(pipe).Value != caller) ||
                session.WaitSeconds < 0 || (options[36] & ~ForegroundPilot.KnownOptions) != 0 ||
                (session.Save && !session.Shared) || (options[37] != 0 && threshold == null))
            {
                await ForegroundPilot.Send(pipe, 1, "Foreground request refused.", token).ConfigureAwait(false);
                return;
            }
            if (operatorRevision != ParseGuid(frame, 18) || !pilotBinding.SequenceEqual(options.Take(32)) ||
                !Approved(route, caller, "Offer"))
            {
                await ForegroundPilot.Send(pipe, 1, "Check the current profile and approval before running again.", token).ConfigureAwait(false);
                return;
            }
            if (session.Save && !CanSaveReport(route.Id, caller))
            {
                await ForegroundPilot.Send(pipe, 1, "Report saving is unavailable for this shared profile.", token)
                    .ConfigureAwait(false);
                return;
            }

            // One scan and one waiting attachment. Keep the ordinary control listeners available.
            int count = Interlocked.Increment(ref attachedClients);
            try
            {
                if (count > 2 || Interlocked.CompareExchange(ref foregroundWaiter, 1, 0) != 0)
                {
                    await ForegroundPilot.Send(pipe, 4, "Busy", token).ConfigureAwait(false);
                    return;
                }
                using (var watch = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    try
                    {
                        try
                        {
                            if (!await AdmitForeground(pipe, session, route, caller, watch.Token).ConfigureAwait(false))
                                return;
                        }
                        finally
                        {
                            Interlocked.Exchange(ref foregroundWaiter, 0);
                        }
                        if (route.Shared)
                        {
                            if (!MayObserve(session, route, caller, "Disclose"))
                            {
                                await ForegroundPilot.Send(pipe, ForegroundPilot.Unresolved, "Start unconfirmed.", token)
                                    .ConfigureAwait(false);
                                return;
                            }
                            await ForegroundPilot.Send(pipe, ForegroundPilot.Started, session.RequestId.ToString("D"), token)
                                .ConfigureAwait(false);
                        }
                        await ObserveForeground(pipe, session, route, caller, detail, threshold).ConfigureAwait(false);
                    }
                    catch (IOException)
                    {
                        if (route.Shared && session.Operation != null)
                            WithdrawShared(session, route, caller);
                        throw;
                    }
                    catch (OperationCanceledException)
                    {
                        if (!token.IsCancellationRequested && route.Shared && session.Operation != null)
                            WithdrawShared(session, route, caller);
                        throw;
                    }
                    finally
                    {
                        // Only this session's operation may be cancelled. WorkerEnded still owns settlement.
                        if (!route.Shared && session.Operation != null)
                            session.Operation.RequestCancellation();
                        watch.Cancel();
                        if (session.Withdrawal != null)
                            DrainWithdrawal(session.Watcher.Task.Status == TaskStatus.RanToCompletion ?
                                session.Watcher.Task.Result : session.Withdrawal);
                    }
                }
            }
            finally
            {
                Interlocked.Decrement(ref attachedClients);
            }
        }

        private bool MayObserve(ForegroundSession session, Route route, string caller, string purpose)
        {
            if (!session.Revoked && Approved(route, caller, purpose) && !session.Revoked)
                return true;
            // Refusing further output ends this attachment, not another operator's control of the scan.
            session.Revoked = true;
            return false;
        }

        private async Task WatchSharedWithdrawal(NamedPipeServerStream pipe, ForegroundSession session,
            Route route, string caller)
        {
            try
            {
                int count = await session.Withdrawal.ConfigureAwait(false);
                if (count != 0 && (session.Signal[0] != 0 || CoordinatorPipe.GetClientSid(pipe).Value != caller))
                {
                    session.Revoked = true;
                    return;
                }
            }
            catch (IOException)
            {
                // A broken pipe may report a read error instead of EOF.
            }
            catch (UnauthorizedAccessException)
            {
                session.Revoked = true;
                return;
            }
            WithdrawShared(session, route, caller);
        }

        private void WithdrawShared(ForegroundSession session, Route route, string caller)
        {
            // A failed write and the pipe reader can observe the same terminal loss.
            lock (session)
            {
                if (session.WithdrawalClaimed || session.Operation.Completion.IsCompleted)
                    return;
                session.WithdrawalClaimed = true;
                if (MayObserve(session, route, caller, "Cancel"))
                    session.Operation.RequestCancellation();
            }
        }

        private static void DrainWithdrawal(Task read)
        {
            // Do not disconnect and reuse this pipe while its old read is still pending.
            try { read.GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }

        private async Task<bool> AdmitForeground(NamedPipeServerStream pipe, ForegroundSession session,
            Route selected, string caller, CancellationToken token)
        {
            bool refused = false;
            while (!session.Expired)
            {
                if (!Approved(selected, caller, "Offer"))
                {
                    refused = true;
                    break;
                }
                if (Interlocked.CompareExchange(ref issuing, 1, 0) == 0)
                {
                    try
                    {
                        Guid generation, id;
                        Route route;
                        var phase = PrepareOffer(selected.Id, caller, out route, out generation, out id, true);
                        if (phase == CoordinatorPhase.Unknown && id != Guid.Empty && route == selected)
                        {
                            if (!Approved(route, caller, "DiscloseOffer"))
                            {
                                refused = true;
                                break;
                            }
                            if (session.Expired)
                                break;
                            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
                            {
                                deadline.CancelAfter(CoordinatorPipe.TimeoutMilliseconds);
                                await ForegroundPilot.Send(pipe, ForegroundPilot.Offer, id.ToString("D"), deadline.Token)
                                    .ConfigureAwait(false);
                                var answer = await CoordinatorPipe.ReadFrame(pipe, 16, deadline.Token).ConfigureAwait(false);
                                if (ParseGuid(answer, 0) != id || CoordinatorPipe.GetClientSid(pipe).Value != caller)
                                    break;

                                if (!route.Shared)
                                    session.Withdrawal = CoordinatorPipe.WatchForeground(pipe, session.Signal, token);
                                if (!Approved(route, caller, "Confirm") || !Approved(route, caller, "Admit"))
                                {
                                    refused = true;
                                    break;
                                }
                                if (route.Shared)
                                {
                                    // An earlier echo cannot prove the client survived the approval callbacks.
                                    // Require a fresh response on this pipe under the original offer deadline.
                                    if (session.Expired)
                                        break;
                                    Guid challenge = Guid.NewGuid();
                                    await ForegroundPilot.Send(pipe, ForegroundPilot.Ready,
                                        id.ToString("D") + " " + challenge.ToString("D"), deadline.Token).ConfigureAwait(false);
                                    var echo = await CoordinatorPipe.ReadFrame(pipe, 16, deadline.Token).ConfigureAwait(false);
                                    if (ParseGuid(echo, 0) != challenge || CoordinatorPipe.GetClientSid(pipe).Value != caller)
                                    {
                                        refused = true;
                                        break;
                                    }
                                    session.Withdrawal = CoordinatorPipe.WatchForeground(pipe, session.Signal, token);
                                }
                                if (session.Expired || session.Detached)
                                    break;
                                session.RequestId = id;
                                CoordinatorProgress status;
                                try { status = ConfirmOffer(route, id, caller, generation, deadline.Token, session); }
                                finally
                                {
                                    if (route.Shared && session.Operation != null)
                                        session.Watcher.SetResult(WatchSharedWithdrawal(pipe, session, route, caller));
                                }
                                if (session.Operation != null)
                                    return true;
                                if (status.State == CoordinatorPhase.Busy)
                                {
                                    await ForegroundPilot.Send(pipe, 4, "Busy", token).ConfigureAwait(false);
                                    return false;
                                }
                                if (route.Shared && status.State != CoordinatorPhase.Unresolved)
                                {
                                    await ForegroundPilot.Send(pipe, 1, "Admission refused. Check the selected profile.", token)
                                        .ConfigureAwait(false);
                                    return false;
                                }
                                await ForegroundPilot.Send(pipe, route.Shared ? ForegroundPilot.Unresolved : (byte)1,
                                    "Admission uncertain. Check the original request ID.", token)
                                    .ConfigureAwait(false);
                                return false;
                            }
                        }
                        if (phase != CoordinatorPhase.Busy)
                            break;
                    }
                    finally
                    {
                        Interlocked.Exchange(ref issuing, 0);
                    }
                }
                if (session.WaitSeconds == 0 || session.Expired)
                {
                    await ForegroundPilot.Send(pipe, 4, "Busy", token).ConfigureAwait(false);
                    return false;
                }
                await ForegroundPilot.Send(pipe, ForegroundPilot.Wait, "Waiting", token).ConfigureAwait(false);
                var response = await CoordinatorPipe.ReadFrame(pipe, 1, token).ConfigureAwait(false);
                if (response[0] != 1 || CoordinatorPipe.GetClientSid(pipe).Value != caller)
                    return false;
            }
            bool expired = session.Expired && !(session.Shared && refused);
            await ForegroundPilot.Send(pipe, expired ? 4 : 1,
                expired ? "Busy" : "Profile or approval unavailable. Check the selection and run again.", token)
                .ConfigureAwait(false);
            return false;
        }

        private async Task ObserveForeground(NamedPipeServerStream pipe, ForegroundSession session,
            Route route, string caller, bool detail, string threshold)
        {
            var token = stopping.Token;
            var operation = session.Operation;
            while (true)
            {
                bool released;
                lock (controls)
                    released = activeWork == null || activeWork.Operation != operation;
                if (released || faulted)
                    break;
                if (!MayObserve(session, route, caller, "Status") || !MayObserve(session, route, caller, "Disclose"))
                {
                    await ForegroundPilot.Send(pipe, 1, "Approval unavailable. Check the original request ID.", token)
                        .ConfigureAwait(false);
                    return;
                }
                var view = operation.Snapshot();
                string phase = view.Settled ? "Settling" : view.Phase;
                await ForegroundPilot.Send(pipe, ForegroundPilot.Progress, phase, token).ConfigureAwait(false);
                await Task.Delay(150, token).ConfigureAwait(false);
            }

            if (!MayObserve(session, route, caller, "Disclose"))
            {
                await ForegroundPilot.Send(pipe, 1, "Result access refused.", token).ConfigureAwait(false);
                return;
            }

            // Hold the exact admitted operation across turnover. The latest-result slot can already differ.
            var issued = operation.GetAvailableCatalogResult();
            var state = operation.Snapshot();
            // A display interruption or journal failure cannot undo a committed report.
            if (session.Save && state.Settled)
            {
                if (!MayObserve(session, route, caller, "Disclose"))
                    throw new UnauthorizedAccessException("Report access is no longer approved.");
                await ForegroundPilot.Send(pipe, ForegroundPilot.Line,
                    ForegroundPilot.SaveReceipt(session.SaveOutcome, session.RequestId), token).ConfigureAwait(false);
            }
            bool unassessed = route.Shared && state.Settled && !faulted && state.Phase == "Cancelled" && issued == null;
            if (issued != null || (unassessed && detail))
            {
                var lines = unassessed ? PilotReport.Unassessed(route.PilotPlan) :
                    PilotReport.Lines(issued, detail, route.Shared ? (Guid?)operatorRevision : null);
                foreach (var line in lines)
                {
                    if (!MayObserve(session, route, caller, "Disclose"))
                    {
                        await ForegroundPilot.Send(pipe, 1, "Report interrupted. Access is no longer approved.", token)
                            .ConfigureAwait(false);
                        return;
                    }
                    await ForegroundPilot.Send(pipe, ForegroundPilot.Line, line, token).ConfigureAwait(false);
                }
            }
            if (route.Shared && (!state.Settled || faulted || state.Phase != "Completed" || issued == null) &&
                !MayObserve(session, route, caller, "Disclose"))
                throw new UnauthorizedAccessException("Result access is no longer approved.");
            if (!state.Settled || faulted)
                await ForegroundPilot.Send(pipe, 1, "Settlement unresolved. Check the original request ID.", token).ConfigureAwait(false);
            else if (state.Phase == "Cancelled")
                await ForegroundPilot.Send(pipe, 5, unassessed ?
                    "Cancelled. No decisions issued. All selected families remain unassessed." :
                    "Cancelled. Remaining scope unassessed.", token).ConfigureAwait(false);
            else if (state.Phase != "Completed" || issued == null)
                await ForegroundPilot.Send(pipe, 1, "Assessment failed.", token).ConfigureAwait(false);
            else
            {
                int exit = PilotReport.ExitCode(issued, threshold);
                if (!MayObserve(session, route, caller, "Disclose"))
                    throw new UnauthorizedAccessException("Report access is no longer approved.");
                if (session.Save && session.SaveOutcome != "Published")
                {
                    await ForegroundPilot.Send(pipe, 1,
                        "Assessment settled. Report save was not confirmed. Check the original request ID.", token)
                        .ConfigureAwait(false);
                    return;
                }
                await ForegroundPilot.Send(pipe, exit, exit == 1 ? "Cannot rank an issued severity." : "Settled", token)
                    .ConfigureAwait(false);
            }
        }
    }

    public static class ForegroundPilot
    {
        internal const string PilotKind = "ADAnalyzer.SyntheticForeground.1";
        internal const string SharedKind = "ADAnalyzer.SharedForeground.2";
        internal const byte Version = 4;
        internal const int OptionsLength = 38;
        internal const byte DetailOption = 1, SharedOption = 2, SaveOption = 4;
        internal const byte KnownOptions = DetailOption | SharedOption | SaveOption;
        internal const byte Wait = 6, Offer = 7, Progress = 8, Line = 9, Started = 10, Unresolved = 11, Ready = 12;

        private static readonly string[] SaveOutcomes = { "Published", "Conflict", "Failed", "Unresolved", "Withheld" };

        internal static string SaveReceipt(string outcome, Guid request)
        {
            if (!SaveOutcomes.Contains(outcome, StringComparer.Ordinal))
                outcome = "Unresolved";
            return "Save=" + outcome + " Request=" + request.ToString("D");
        }

        internal static Task Send(PipeStream pipe, int kind, string text, CancellationToken stopping)
        {
            if (text.Length > 4093 || text.Any(c => c < ' ' || c > '~'))
                throw new IOException("Invalid foreground output.");
            var frame = new byte[3 + text.Length];
            frame[0] = (byte)kind;
            frame[1] = (byte)text.Length;
            frame[2] = (byte)(text.Length >> 8);
            Encoding.ASCII.GetBytes(text, 0, text.Length, frame, 3);
            return CoordinatorPipe.WriteFrame(pipe, frame, stopping);
        }

        public static int Run(string registration, string profile, string seconds, bool detail, string failOn)
        {
            return RunClient(registration, profile, seconds, detail, failOn, false, false);
        }

        public static int RunShared(string registration, string profile, string seconds, bool detail, string failOn)
        {
            return RunShared(registration, profile, seconds, detail, failOn, false);
        }

        public static int RunShared(string registration, string profile, string seconds, bool detail, string failOn,
            bool save)
        {
            return RunClient(registration, profile, seconds, detail, failOn, true, save);
        }

        private static int RunClient(string registration, string profile, string seconds, bool detail, string failOn,
            bool shared, bool save)
        {
            if (failOn == String.Empty)
                failOn = null;
            int limit;
            if (!Int32.TryParse(seconds, NumberStyles.None, CultureInfo.InvariantCulture, out limit) ||
                String.IsNullOrEmpty(profile) || !PilotReport.ValidThreshold(failOn))
                throw new ArgumentException("Select a profile, nonnegative wait and supported severity.");

            byte[] binding;
            using (var file = File.OpenRead(registration))
            {
                if (file.Length <= 0 || file.Length > 4096)
                    throw new InvalidDataException("Invalid registration.");
                binding = new byte[file.Length];
                using (var reader = new BinaryReader(file))
                {
                    if (reader.Read(binding, 0, binding.Length) != binding.Length)
                        throw new InvalidDataException("Incomplete registration.");
                }
            }
            var fields = new UTF8Encoding(false, true).GetString(binding).Split('\n');
            if (fields.Length != (shared ? 9 : 8) || fields[0] != (shared ? SharedKind : PilotKind) || fields[5] != profile)
                throw new InvalidDataException(shared ? "The shared profile is not registered." :
                    "The synthetic profile is not registered.");
            if (shared && new SecurityIdentifier(fields[8]).Value != fields[8])
                throw new InvalidDataException("Invalid shared reader binding.");

            var frame = new byte[ScanCoordinator.RequestLength + OptionsLength];
            frame[0] = Version;
            frame[1] = (byte)ScanCoordinator.Command.Issue;
            Guid.ParseExact(fields[2], "D").ToByteArray().CopyTo(frame, 2);
            Guid.ParseExact(fields[3], "D").ToByteArray().CopyTo(frame, 18);
            using (var hash = SHA256.Create())
                hash.ComputeHash(binding).CopyTo(frame, ScanCoordinator.RequestLength);
            BitConverter.GetBytes(limit).CopyTo(frame, ScanCoordinator.RequestLength + 32);
            frame[frame.Length - 2] = detail ? DetailOption : (byte)0;
            if (shared)
                frame[frame.Length - 2] |= SharedOption;
            if (save)
                frame[frame.Length - 2] |= SaveOption;
            frame[frame.Length - 1] = PilotReport.ThresholdCode(failOn);

            var owner = new SecurityIdentifier(fields[1]);
            var cancelled = new ManualResetEventSlim();
            int interrupts = 0;
            ConsoleCancelEventHandler interrupt = (sender, args) =>
            {
                args.Cancel = true;
                Interlocked.Increment(ref interrupts);
                cancelled.Set();
            };
            bool listening = false;
            try
            {
                Console.CancelKeyPress += interrupt;
                listening = true;
            }
            catch (IOException)
            {
                // A redirected child may have no console. Its pipe still tracks process loss.
                if (!Console.IsInputRedirected)
                    throw;
            }
            Guid offered = Guid.Empty;
            bool acknowledged = false;
            bool confirmed = false;
            string saveOutcome = null;
            try
            {
                using (var client = CoordinatorPipe.Connect(owner))
                {
                    Write(client, frame);
                    bool withdrawing = false;
                    int? displayStart = null;
                    string previous = null;
                    while (true)
                    {
                        byte[] header = Read(client, 3);
                        int size = header[1] + 256 * header[2];
                        if (size < 1 || size > 4093 || header[0] > (shared ? Ready : Line))
                            throw new InvalidDataException("Malformed foreground frame.");
                        string line = Encoding.ASCII.GetString(Read(client, size));
                        if (line.Any(c => c < ' ' || c > '~'))
                            throw new InvalidDataException("Unexpected foreground text.");
                        if (shared && header[0] == Unresolved)
                            throw new IOException("Start not confirmed.");
                        if (header[0] <= 5)
                        {
                            if (shared && ((!confirmed && header[0] != 1 && header[0] != 4) ||
                                (confirmed && header[0] == 4)))
                                throw new InvalidDataException("Unexpected foreground completion.");
                            if (save && confirmed && header[0] != 1 &&
                                (saveOutcome == null || (header[0] != 5 && saveOutcome != "Published")))
                                throw new InvalidDataException("Missing or inconsistent save outcome.");
                            if (header[0] == 1)
                                Console.Error.WriteLine(line);
                            else
                                Console.WriteLine(line);
                            return header[0];
                        }
                        if (header[0] == Wait && offered == Guid.Empty)
                        {
                            if (previous != line)
                            {
                                Console.WriteLine(line);
                                Console.Out.Flush();
                            }
                            previous = line;
                            if (cancelled.Wait(125))
                                return Withdraw();
                            Write(client, new byte[] { 1 });
                        }
                        else if (header[0] == Offer && offered == Guid.Empty)
                        {
                            Guid id = Guid.ParseExact(line, "D");
                            if (id == Guid.Empty)
                                throw new InvalidDataException("Empty request ID.");
                            if (cancelled.IsSet)
                                return Withdraw();
                            // Retain the ID before responding to the offer.
                            Console.WriteLine((shared ? "RecoveryId=" : "Request=") + line);
                            Console.Out.Flush();
                            if (cancelled.IsSet)
                                return Withdraw();
                            offered = id;
                            Write(client, id.ToByteArray());
                        }
                        else if (shared && header[0] == Ready && offered != Guid.Empty && !acknowledged)
                        {
                            Guid challenge;
                            if (line.Length != 73 || !line.StartsWith(offered.ToString("D") + " ", StringComparison.Ordinal) ||
                                !Guid.TryParseExact(line.Substring(37), "D", out challenge) ||
                                challenge == Guid.Empty || challenge == offered)
                                throw new InvalidDataException("Unexpected foreground confirmation.");
                            if (cancelled.IsSet)
                                return Withdraw();
                            Write(client, challenge.ToByteArray());
                            acknowledged = true;
                        }
                        else if (shared && header[0] == Started && !confirmed && acknowledged)
                        {
                            if (line != offered.ToString("D"))
                                throw new InvalidDataException("The start did not match the original offer.");
                            confirmed = true;
                            Console.WriteLine("ScanId=" + line);
                            Console.Out.Flush();
                            if (cancelled.IsSet)
                            {
                                Write(client, new byte[] { 0 });
                                withdrawing = true;
                            }
                        }
                        else if (offered != Guid.Empty && (!shared || confirmed) &&
                            (header[0] == Progress || header[0] == Line))
                        {
                            if (header[0] == Line && line.StartsWith("Save=", StringComparison.Ordinal))
                            {
                                if (!save || saveOutcome != null)
                                    throw new InvalidDataException("Unexpected save receipt.");
                                saveOutcome = SaveOutcomes.FirstOrDefault(value => SaveReceipt(value, offered) == line);
                                if (saveOutcome == null)
                                    throw new InvalidDataException("Invalid save receipt for the confirmed scan.");
                            }
                            if (header[0] == Progress && cancelled.IsSet && !withdrawing)
                            {
                                Write(client, new byte[] { 0 });
                                withdrawing = true;
                            }
                            if (header[0] == Line && detail)
                            {
                                // Earlier cancellation must still display its unassessed scope.
                                int observed = Volatile.Read(ref interrupts);
                                if (!displayStart.HasValue)
                                    displayStart = observed;
                                else if (displayStart.Value != observed)
                                    return DisplayInterrupted();

                                try { Console.WriteLine(line); }
                                catch (IOException) { return DisplayInterrupted(); }
                                catch (ObjectDisposedException) { return DisplayInterrupted(); }
                                // A signal delivered during output must not wait for another pipe read.
                                if (displayStart.Value != Volatile.Read(ref interrupts))
                                    return DisplayInterrupted();
                            }
                            else if (header[0] == Line || line != previous)
                                Console.WriteLine(header[0] == Line ? line : "Status=" + line);
                            previous = line;
                        }
                        else
                            throw new InvalidDataException("Unexpected foreground response.");
                    }
                }
            }
            catch (Exception)
            {
                if (offered == Guid.Empty)
                    throw;
                // Lost confirmation may mean the scan started. Query only that exact request.
                string phase = "Unavailable";
                try { phase = new ScanCoordinatorClient(fields[1]).StatusWithCleanup(offered).Phase; }
                catch (Exception) { }
                if (save && saveOutcome == null)
                    Console.Error.WriteLine("Save unconfirmed. Reconcile the original request ID.");
                Console.Error.WriteLine((shared && !confirmed ? "Start unresolved. Original recovery status: " :
                    "Foreground interrupted. Original request status: ") + phase + ". Do not resubmit.");
                return 1;
            }
            finally
            {
                if (listening)
                    Console.CancelKeyPress -= interrupt;
            }
        }

        private static int DisplayInterrupted()
        {
            Console.Error.WriteLine("Report display interrupted. Check the original request ID. Do not resubmit.");
            return 1;
        }

        private static int Withdraw()
        {
            Console.WriteLine("Cancelled before confirmation.");
            return 5;
        }

        private static void Write(PipeStream pipe, byte[] bytes)
        {
            CoordinatorPipe.WriteFrame(pipe, bytes, CancellationToken.None).GetAwaiter().GetResult();
        }

        private static byte[] Read(PipeStream pipe, int length)
        {
            return CoordinatorPipe.ReadFrame(pipe, length, CancellationToken.None).GetAwaiter().GetResult();
        }
    }

    internal static class PilotReport
    {
        private static readonly string[] Ranks = { "Review", "Low", "Medium", "High", "Critical" };

        private static int Rank(string label)
        {
            for (int i = 0; i < Ranks.Length; i++)
                if (String.Equals(Ranks[i], label, StringComparison.OrdinalIgnoreCase))
                    return i;
            return -1;
        }

        internal static byte ThresholdCode(string label)
        {
            return (byte)(Rank(label) + 1);
        }

        internal static string Threshold(byte code)
        {
            return code > 0 && code <= Ranks.Length ? Ranks[code - 1] : null;
        }

        internal static bool ValidThreshold(string failOn)
        {
            return failOn == null || Rank(failOn) >= 0;
        }

        internal static int ExitCode(CatalogResult issued, string failOn)
        {
            if (issued == null)
                return 1;
            if (issued.PopulationCoverage != "Complete" || issued.Status != "Complete")
                return 2;
            if (failOn == null)
                return 0;
            int floor = Rank(failOn);
            if (floor < 0)
                return 1;
            bool breach = false;
            foreach (var decision in issued.Decisions)
            {
                if (decision.Outcome != "Finding")
                    continue;
                int rank = Rank(decision.Severity);
                if (rank < 0)
                    return 1;
                breach |= rank >= floor;
            }
            return breach ? 3 : 0;
        }

        private static string Number(long? value)
        {
            return value.HasValue ? value.Value.ToString(CultureInfo.InvariantCulture) : "~missing";
        }

        // Escape each unsafe UTF-16 code unit, including the escape prefix itself.
        private static string Token(string value)
        {
            if (value == null)
                return "~missing";
            StringBuilder escaped = null;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
                {
                    if (escaped != null)
                        escaped.Append(c);
                    continue;
                }
                if (escaped == null)
                    escaped = new StringBuilder().Append(value, 0, i);
                escaped.Append('~').Append(((int)c).ToString("X4", CultureInfo.InvariantCulture));
            }
            return escaped == null ? value : escaped.ToString();
        }

        private static string Identity(string family, string subject)
        {
            return "Family=" + Token(family) + " Subject=" + Token(subject);
        }

        internal static IEnumerable<string> Unassessed(CatalogPlan plan)
        {
            // Until issuance, even a returned page can be invalidated by later evidence.
            foreach (var family in plan.Families)
                yield return "Unassessed=" + Token(family) + " ActiveChecks=" + Number(plan.Rules[family].Count);
        }

        internal static IEnumerable<string> Lines(CatalogResult issued, bool detail, Guid? sharedRevision = null)
        {
            if (issued == null)
                throw new ArgumentNullException("issued");
            yield return "Coverage=" + Token(issued.PopulationCoverage) + " Evaluation=" + Token(issued.Status);

            // Retain only counts and a short sample, even for a full-domain report.
            var counts = new SortedDictionary<string, int>(StringComparer.Ordinal);
            var sample = new List<string>(10);
            int findings = 0, unknown = 0, diagnostics = 0;
            foreach (var decision in issued.Decisions)
            {
                if (decision.Outcome == "Unknown") unknown++;
                if (decision.Outcome == "Diagnostic") diagnostics++;
                if (decision.Outcome != "Finding")
                    continue;
                findings++;
                int count;
                counts.TryGetValue(decision.Severity, out count);
                counts[decision.Severity] = count + 1;
                if (sample.Count < 10)
                {
                    string identity = Identity(decision.Family, decision.SubjectId);
                    if (!sample.Contains(identity))
                        sample.Add(identity);
                }
            }
            yield return "Findings=" + Number(findings);
            yield return "Decisions=" + Number(issued.Decisions.Count) + " Unknown=" + Number(unknown) +
                " Diagnostics=" + Number(diagnostics) + " Exceptions=" + Number(issued.ActiveExceptions.Count) +
                " BlockedChecks=" + Number(issued.BlockedChecks.Count) + " DimensionGaps=" + Number(issued.DimensionGaps.Count);
            foreach (var pair in counts)
                yield return "Severity=" + Token(pair.Key) + " Count=" + Number(pair.Value);
            foreach (var identity in sample)
                yield return identity;
            foreach (var family in issued.Plan.Families)
            {
                CatalogCoverage coverage;
                if (!issued.Evidence.Population.TryGetValue(family, out coverage))
                    yield return "Population=" + Token(family) + " Reason=PopulationCoverageUnverified";
                else if (detail || coverage.Reason != "Complete")
                    yield return "Population=" + Token(family) + " Reason=" + Token(coverage.Reason) +
                        " Observed=" + Number(coverage.Observed) + " Missing=" + Number(coverage.Missing) +
                        " Unexpected=" + Number(coverage.Unexpected);
            }
            if (!detail)
                yield break;

            if (sharedRevision.HasValue)
            {
                yield return "Profile=" + Token(issued.Plan.ProfileId) + " Scope=" + Token(issued.Plan.ScopeId) +
                    " Revision=" + sharedRevision.Value.ToString("D") +
                    " Collection=" + issued.Evidence.CollectionId.ToString("D");
                bool inventory = false;
                foreach (var family in issued.Plan.Families)
                {
                    int checks = issued.Plan.Rules[family].Count;
                    inventory |= checks == 0;
                    CatalogCoverage coverage;
                    if (issued.Evidence.Population.TryGetValue(family, out coverage))
                        yield return "PopulationProof=" + Token(family) + " ActiveChecks=" + Number(checks) +
                            " Expected=" + Number(coverage.Expected) + " Matched=" + Number(coverage.Matched) +
                            " AdmittedRows=" + Number(coverage.AdmittedRows) + " RepeatedRows=" + Number(coverage.RepeatedRows) +
                            " IdentityConflicts=" + Number(coverage.IdentityConflicts) +
                            " UnqualifiedPositions=" + Number(coverage.UnqualifiedPositions);
                }
                if (inventory)
                {
                    foreach (var row in issued.Inventory())
                    {
                        if (row.Reason != null)
                            yield return "InventoryRow Family=" + Token(row.Family) + " Subject=~missing Reason=" + row.Reason;
                        else
                            yield return "InventoryRow " + Identity(row.Family, row.Subject) +
                                " Evidence=" + Token(row.EvidenceId) + " Scope=PositionOnly ObjectVerdict=None" +
                                (row.Position.HasValue ? " InventoryPosition=" + Number(row.Position.Value) : "");
                    }
                }
            }
            foreach (var item in issued.BlockedChecks.OrderBy(x => x.Key, StringComparer.Ordinal))
                yield return "BlockedCheck=" + Token(item.Key) + " Reason=" + Token(item.Value);
            foreach (var item in issued.PositionCoverage.OrderBy(x => x.Key, StringComparer.Ordinal))
            {
                var proof = item.Value;
                if (proof.Reason != "Complete")
                    yield return "PositionGap=" + Token(item.Key) + " Reason=" + Token(proof.Reason) +
                        " Missing=" + Number(proof.Missing) + " Unexpected=" + Number(proof.Unexpected);
                if (sharedRevision.HasValue)
                    yield return "PositionProof=" + Token(item.Key) + " Reason=" + Token(proof.Reason) +
                        " Expected=" + Number(proof.Expected) + " Observed=" + Number(proof.Observed) +
                        " Matched=" + Number(proof.Matched) + " Replayed=" + Number(proof.Replayed);
            }
            foreach (var gap in issued.DimensionGaps)
            {
                yield return "Gap " + Identity(gap.Family, gap.SubjectId) + " Check=" + Token(gap.CheckId) +
                    " Missing=" + Number(gap.MissingPositions) + (sharedRevision.HasValue ?
                        " Expected=" + Number(gap.ExpectedPositions) + " Observed=" + Number(gap.ObservedPositions) : "");
                foreach (var axis in gap.Context.OrderBy(x => x.Key, StringComparer.Ordinal))
                    yield return "Context=" + Token(axis.Key) + " Value=" + Token(axis.Value);
            }

            // Active exceptions refer to the final decisions in issuance order.
            int annotation = 0;
            foreach (var decision in issued.Decisions)
            {
                yield return "Decision " + Identity(decision.Family, decision.SubjectId) +
                    " Check=" + Token(decision.CheckId) + " Rule=" + Token(decision.RuleId);
                yield return "Outcome=" + Token(decision.Outcome) + " Reason=" + Token(decision.Reason) +
                    " Severity=" + Token(decision.Severity) + " Evidence=" + Token(decision.EvidenceId);
                if (annotation < issued.ActiveExceptions.Count &&
                    Object.ReferenceEquals(issued.ActiveExceptions[annotation].Finding, decision))
                    yield return "Exception=" + Token(issued.ActiveExceptions[annotation++].ApprovalId);
                if (decision.Dimensions.Count != 0)
                {
                    foreach (var axis in decision.Dimensions.OrderBy(x => x.Key, StringComparer.Ordinal))
                        yield return "Dimension=" + Token(axis.Key) + " Value=" + Token(axis.Value);
                }
            }
        }
    }
}
