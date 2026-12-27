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
using System.Xml;

namespace ADAnalyzer.Assessment
{
    public sealed partial class ScanCoordinator
    {
        private Route pilotRoute;
        private byte[] pilotBinding;
        private int attachedClients;
        private int foregroundWaiter;
        private Func<PipeStream, int, string, CancellationToken, Task> sendStarted = ForegroundPilot.Send;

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

        private async Task ServeSavedReport(NamedPipeServerStream pipe, byte[] frame, string caller)
        {
            var token = stopping.Token;
            var binding = await CoordinatorPipe.ReadFrame(pipe, 32, token).ConfigureAwait(false);
            Guid route = ParseGuid(frame, 2), request = ParseGuid(frame, 18);
            bool complete = false;
            try
            {
                if (CoordinatorPipe.GetClientSid(pipe).Value != caller || request == Guid.Empty ||
                    sharedRoute == null || pilotRoute != sharedRoute || route != sharedRoute.Id ||
                    !sharedRoute.Admits(caller) || !pilotBinding.SequenceEqual(binding))
                    throw new UnauthorizedAccessException();

                string family = null, subject = null;
                if (frame[0] == ForegroundPilot.ObjectReportVersion)
                {
                    family = await ForegroundPilot.ReadObjectSelector(pipe, 128, token).ConfigureAwait(false);
                    subject = await ForegroundPilot.ReadObjectSelector(pipe, 256, token).ConfigureAwait(false);
                    if (CoordinatorPipe.GetClientSid(pipe).Value != caller)
                        throw new UnauthorizedAccessException();
                }

                // Version 6 readers expect the first row immediately and cannot acknowledge progress.
                using (var saved = frame[0] == ForegroundPilot.ReportVersion ? OpenSavedCatalog(route, request, caller) :
                    await ValidateReport(pipe, route, request, caller, family, subject).ConfigureAwait(false))
                {
                    Action disclose = saved.RequireDisclosure;
                    foreach (string row in PilotReport.SelectedRows(saved.Reader, family, subject))
                    {
                        // The escaped row contains only printable ASCII, so every byte boundary is valid UTF-8.
                        for (int start = 0; start < row.Length; start += ForegroundPilot.ReportLimit)
                        {
                            int length = Math.Min(row.Length - start, ForegroundPilot.ReportLimit);
                            byte kind = start + length == row.Length ? ForegroundPilot.ReportRow : ForegroundPilot.ReportPart;
                            await ForegroundPilot.SendReport(pipe, kind, row.Substring(start, length), disclose, token)
                                .ConfigureAwait(false);
                            var ack = await CoordinatorPipe.ReadFrame(pipe, 1, token).ConfigureAwait(false);
                            if (ack[0] != 1 || CoordinatorPipe.GetClientSid(pipe).Value != caller)
                                throw new UnauthorizedAccessException();
                        }
                    }
                    await ForegroundPilot.SendReport(pipe, ForegroundPilot.ReportDone,
                        ForegroundPilot.Trailer(request), disclose, token).ConfigureAwait(false);
                    complete = true;
                }
            }
            catch (Exception error)
            {
                if (!IsJournalFailure(error) && !(error is ArgumentException) && !(error is FormatException) &&
                    !(error is InvalidOperationException) && !(error is XmlException) && !(error is OverflowException) &&
                    !(error is System.Security.SecurityException))
                    throw;
            }
            // Neither membership nor a report's existence is a separate public answer.
            if (!complete)
                await ForegroundPilot.Send(pipe, ForegroundPilot.ReportDenied, ForegroundPilot.Unavailable, token)
                    .ConfigureAwait(false);
        }

        // A full-file integrity check can outlast a frame. Keep the reader slot charged
        // until the open settles, even if the peer disconnects before the first row.
        private async Task<SavedCatalog> ValidateReport(NamedPipeServerStream pipe, Guid route,
            Guid request, string caller, string family, string subject)
        {
            var token = stopping.Token;
            var opening = Task.Run(() => OpenReportSelection(route, request, caller, family, subject));
            System.Runtime.ExceptionServices.ExceptionDispatchInfo interrupted = null;
            try
            {
                for (int i = 0; !opening.IsCompleted; i++)
                {
                    if (await Task.WhenAny(opening, Task.Delay(2000, token)).ConfigureAwait(false) == opening)
                        break;
                    token.ThrowIfCancellationRequested();
                    if (i >= ForegroundPilot.ValidationFrames)
                        throw new IOException("Report verification exceeded its deadline.");
                    await ForegroundPilot.Send(pipe, ForegroundPilot.ReportValidating, "Validating", token).ConfigureAwait(false);
                    var ack = await CoordinatorPipe.ReadFrame(pipe, 1, token).ConfigureAwait(false);
                    if (ack[0] != 1 || CoordinatorPipe.GetClientSid(pipe).Value != caller)
                        throw new UnauthorizedAccessException();
                }
            }
            catch (Exception error)
            {
                interrupted = System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(error);
            }
            var saved = await opening.ConfigureAwait(false);
            if (interrupted == null)
                return saved;
            saved.Dispose();
            interrupted.Throw();
            throw new InvalidOperationException();
        }

        // The worker owns the durable Save choice. The authenticated listener owns launch acceptance.
        private sealed class BackgroundLaunch
        {
            internal Task<byte[]> Answer;
            internal readonly TaskCompletionSource<bool> Selected = new TaskCompletionSource<bool>();
            internal readonly TaskCompletionSource<bool> Accepted = new TaskCompletionSource<bool>();
        }

        private sealed class ForegroundSession
        {
            internal readonly Stopwatch Clock = Stopwatch.StartNew();
            internal int WaitSeconds;
            internal Guid RequestId;
            internal bool Shared;
            internal bool Save;
            internal BackgroundLaunch Background;
            internal CatalogPublication Publication;
            internal string SaveOutcome = "Unresolved";
            internal volatile bool Revoked;
            internal bool WithdrawalClaimed;
            internal readonly byte[] Signal = new byte[1];
            internal readonly TaskCompletionSource<Task> Watcher = new TaskCompletionSource<Task>();

            internal bool PrepareReport(Func<bool> select)
            {
                if (Background == null)
                    return CanDispatch(select);
                if (Detached || !select())
                    return false;
                Background.Selected.SetResult(true);
                // Gate even a catalog that would issue without making any provider calls.
                return Background.Accepted.Task.GetAwaiter().GetResult();
            }

            // Confirmation and permission checks can both overlap a disconnect.
            // Join the cancellation decision before the worker can enter cleanup.
            internal bool CanDispatch(Func<bool> approve)
            {
                if (Background != null)
                    return Background.Accepted.Task.GetAwaiter().GetResult() && approve();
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
            internal bool Detached { get { return Background == null ? Withdrawal.IsCompleted : Background.Answer.IsCompleted; } }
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
            if ((options[36] & ForegroundPilot.BackgroundOption) != 0)
                session.Background = new BackgroundLaunch();
            string threshold = PilotReport.Threshold(options[37]);
            if (route == null || route.Id != ParseGuid(frame, 2) || route.Shared != session.Shared ||
                !route.Admits(caller) || (route.Shared && CoordinatorPipe.GetClientSid(pipe).Value != caller) ||
                session.WaitSeconds < 0 || (options[36] & ~ForegroundPilot.KnownOptions) != 0 ||
                (session.Background != null && (!session.Shared || !session.Save || detail || options[37] != 0)) ||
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
                            bool confirmed = session.Background == null ? MayObserve(session, route, caller, "Disclose") :
                                await ConfirmBackground(pipe, session, route, caller, watch.Token).ConfigureAwait(false);
                            if (!confirmed)
                            {
                                await ForegroundPilot.Send(pipe, ForegroundPilot.Unresolved, "Start unconfirmed.", token)
                                    .ConfigureAwait(false);
                                return;
                            }
                            await sendStarted(pipe, ForegroundPilot.Started, session.RequestId.ToString("D"), token)
                                .ConfigureAwait(false);
                            if (session.Background != null)
                                return;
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
                        if (session.Background != null)
                            session.Background.Accepted.TrySetResult(false);
                        watch.Cancel();
                        if (session.Background != null && session.Background.Answer != null)
                            DrainWithdrawal(session.Background.Answer);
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

        private async Task<bool> ConfirmBackground(NamedPipeServerStream pipe, ForegroundSession session,
            Route route, string caller, CancellationToken token)
        {
            var launch = session.Background;
            // The bounded answer read started before reservation. Failure or silence releases no work.
            var first = await Task.WhenAny(launch.Selected.Task, launch.Answer, session.Operation.Completion)
                .ConfigureAwait(false);
            if (first != launch.Selected.Task || session.Operation.CancellationRequested ||
                !MayObserve(session, route, caller, "Disclose") || launch.Answer.IsCompleted)
                return false;
            Guid nonce = Guid.NewGuid();
            await ForegroundPilot.Send(pipe, ForegroundPilot.Detach,
                session.RequestId.ToString("D") + " " + nonce.ToString("D"), token).ConfigureAwait(false);
            var answer = await launch.Answer.ConfigureAwait(false);
            if (new Guid(answer) != nonce || CoordinatorPipe.GetClientSid(pipe).Value != caller ||
                !Approved(route, caller, "Background") || !MayObserve(session, route, caller, "Disclose") ||
                closing || faulted || !CurrentEdition || session.Operation.CancellationRequested)
                return false;
            // After this point a lost Started reply can only be reconciled by the original ID.
            launch.Accepted.SetResult(true);
            return true;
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
            // A background launch either fails the preparation gate or belongs to the broker.
            if (session.Background != null)
                return;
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
                if (!Approved(selected, caller, "Offer") ||
                    (session.Background != null && !Approved(selected, caller, "Background")))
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
                                    if (session.Background != null)
                                        session.Background.Answer = CoordinatorPipe.ReadFrame(pipe, 16, token);
                                    else
                                        session.Withdrawal = CoordinatorPipe.WatchForeground(pipe, session.Signal, token);
                                }
                                if (session.Expired || session.Detached)
                                    break;
                                session.RequestId = id;
                                CoordinatorProgress status;
                                try { status = ConfirmOffer(route, id, caller, generation, deadline.Token, session); }
                                finally
                                {
                                    if (route.Shared && session.Background == null && session.Operation != null)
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

    internal static partial class PilotReport
    {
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

        // Read the already validated recording in order, preserving every original index link.
        internal static IEnumerable<string> RecordedRows(XmlReader reader)
        {
            return SelectedRows(reader, null, null);
        }

        internal static IEnumerable<string> SelectedRows(XmlReader reader, string family, string subject)
        {
            bool include = true;
            while (reader.Read())
            {
                if (reader.NodeType == XmlNodeType.EndElement)
                    continue;
                if (reader.NodeType != XmlNodeType.Element)
                    throw new InvalidDataException("Invalid report row.");
                if (family != null && (reader.Name == "Inventory" || reader.Name == "Gap" || reader.Name == "Decision"))
                    include = reader["Family"] == family && reader["Subject"] == subject;
                if (!include) continue;
                var row = new StringBuilder(reader.Name);
                while (reader.MoveToNextAttribute())
                    row.Append(' ').Append(reader.Name).Append('=').Append(Token(reader.Value));
                reader.MoveToElement();
                yield return row.ToString();
            }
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
