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
            lock (gate)
            {
                Route route;
                if (closing || server != null || pilotRoute != null || operatorReader == null ||
                    !routes.TryGetValue(routeId, out route) || route.Shared || route.PilotPlan == null)
                    throw new InvalidOperationException("Select one restricted catalog before listening.");

                byte[] binding;
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    var plan = route.PilotPlan;
                    binding = Encoding.UTF8.GetBytes(String.Join("\n", "ADAnalyzer.SyntheticForeground.1",
                        identity.User.Value, routeId.ToString("D"), operatorRevision.ToString("D"),
                        Guid.NewGuid().ToString("D"), plan.ProfileId, plan.ScopeId, Convert.ToBase64String(route.Intent)));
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
            internal Task<int> Withdrawal;
            internal ScanOperation Operation { get; private set; }

            internal void Attach(ScanOperation operation)
            {
                Operation = operation;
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
            bool detail = options[36] == 1;
            string threshold = PilotReport.Threshold(options[37]);
            if (route == null || route.Id != ParseGuid(frame, 2) || caller != route.OperatorSid ||
                session.WaitSeconds < 0 || options[36] > 1 || (options[37] != 0 && threshold == null))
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
                        await ObserveForeground(pipe, session, route, caller, detail, threshold).ConfigureAwait(false);
                    }
                    finally
                    {
                        // Only this session's operation may be cancelled. WorkerEnded still owns settlement.
                        if (session.Operation != null)
                            session.Operation.RequestCancellation();
                        watch.Cancel();
                        if (session.Withdrawal != null)
                            DrainWithdrawal(session.Withdrawal);
                    }
                }
            }
            finally
            {
                Interlocked.Decrement(ref attachedClients);
            }
        }

        private static void DrainWithdrawal(Task<int> read)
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
            while (!session.Expired)
            {
                if (!Approved(selected, caller, "Offer"))
                    break;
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
                                break;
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

                                // EOF or a cancellation byte ends this attachment even during slow admission.
                                session.Withdrawal = CoordinatorPipe.WatchForeground(pipe, token);
                                if (!Approved(route, caller, "Confirm") || !Approved(route, caller, "Admit"))
                                    break;
                                if (session.Expired || session.Detached)
                                    break;
                                var status = ConfirmOffer(route, id, caller, generation, deadline.Token, session);
                                if (session.Operation != null)
                                    return true;
                                if (status.State == CoordinatorPhase.Busy)
                                {
                                    await ForegroundPilot.Send(pipe, 4, "Busy", token).ConfigureAwait(false);
                                    return false;
                                }
                                await ForegroundPilot.Send(pipe, 1, "Admission uncertain. Check the original request ID.", token)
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
            bool expired = session.Expired;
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
                if (!Approved(route, caller, "Status") || !Approved(route, caller, "Disclose"))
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

            if (!Approved(route, caller, "Disclose"))
            {
                await ForegroundPilot.Send(pipe, 1, "Result access refused.", token).ConfigureAwait(false);
                return;
            }

            // Hold the exact admitted operation across turnover. The latest-result slot can already differ.
            var issued = operation.GetAvailableCatalogResult();
            var state = operation.Snapshot();
            if (issued != null)
            {
                foreach (var line in PilotReport.Lines(issued, detail))
                {
                    if (!Approved(route, caller, "Disclose"))
                    {
                        await ForegroundPilot.Send(pipe, 1, "Report interrupted. Access is no longer approved.", token)
                            .ConfigureAwait(false);
                        return;
                    }
                    await ForegroundPilot.Send(pipe, ForegroundPilot.Line, line, token).ConfigureAwait(false);
                }
            }
            if (!state.Settled || faulted)
                await ForegroundPilot.Send(pipe, 1, "Settlement unresolved. Check the original request ID.", token).ConfigureAwait(false);
            else if (state.Phase == "Cancelled")
                await ForegroundPilot.Send(pipe, 5, "Cancelled. Remaining scope unassessed.", token).ConfigureAwait(false);
            else if (state.Phase != "Completed" || issued == null)
                await ForegroundPilot.Send(pipe, 1, "Assessment failed.", token).ConfigureAwait(false);
            else
            {
                int exit = PilotReport.ExitCode(issued, threshold);
                if (!Approved(route, caller, "Disclose"))
                    throw new UnauthorizedAccessException("Report access is no longer approved.");
                await ForegroundPilot.Send(pipe, exit, exit == 1 ? "Cannot rank an issued severity." : "Settled", token)
                    .ConfigureAwait(false);
            }
        }
    }

    public static class ForegroundPilot
    {
        internal const byte Version = 4;
        internal const int OptionsLength = 38;
        internal const byte Wait = 6, Offer = 7, Progress = 8, Line = 9;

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
            if (fields.Length != 8 || fields[0] != "ADAnalyzer.SyntheticForeground.1" || fields[5] != profile)
                throw new InvalidDataException("The synthetic profile is not registered.");

            var frame = new byte[ScanCoordinator.RequestLength + OptionsLength];
            frame[0] = Version;
            frame[1] = (byte)ScanCoordinator.Command.Issue;
            Guid.ParseExact(fields[2], "D").ToByteArray().CopyTo(frame, 2);
            Guid.ParseExact(fields[3], "D").ToByteArray().CopyTo(frame, 18);
            using (var hash = SHA256.Create())
                hash.ComputeHash(binding).CopyTo(frame, ScanCoordinator.RequestLength);
            BitConverter.GetBytes(limit).CopyTo(frame, ScanCoordinator.RequestLength + 32);
            frame[frame.Length - 2] = detail ? (byte)1 : (byte)0;
            frame[frame.Length - 1] = PilotReport.ThresholdCode(failOn);

            var owner = new SecurityIdentifier(fields[1]);
            var cancelled = new ManualResetEventSlim();
            ConsoleCancelEventHandler interrupt = (sender, args) =>
            {
                args.Cancel = true;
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
            try
            {
                using (var client = CoordinatorPipe.Connect(owner))
                {
                    Write(client, frame);
                    bool withdrawing = false;
                    string previous = null;
                    while (true)
                    {
                        byte[] header = Read(client, 3);
                        int size = header[1] + 256 * header[2];
                        if (size < 1 || size > 4093 || header[0] > Line)
                            throw new InvalidDataException("Malformed foreground frame.");
                        string line = Encoding.ASCII.GetString(Read(client, size));
                        if (line.Any(c => c < ' ' || c > '~'))
                            throw new InvalidDataException("Unexpected foreground text.");
                        if (header[0] <= 5)
                        {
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
                            // Retain the ID before sending the only confirmation on this connection.
                            Console.WriteLine("Request=" + line);
                            Console.Out.Flush();
                            if (cancelled.IsSet)
                                return Withdraw();
                            offered = id;
                            Write(client, id.ToByteArray());
                        }
                        else if (offered != Guid.Empty && (header[0] == Progress || header[0] == Line))
                        {
                            if (header[0] == Progress && cancelled.IsSet && !withdrawing)
                            {
                                Write(client, new byte[] { 0 });
                                withdrawing = true;
                            }
                            if (header[0] == Line || line != previous)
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
                Console.Error.WriteLine("Foreground interrupted. Original request status: " + phase + ". Do not resubmit.");
                return 1;
            }
            finally
            {
                if (listening)
                    Console.CancelKeyPress -= interrupt;
            }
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

        internal static IEnumerable<string> Lines(CatalogResult issued, bool detail)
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

            foreach (var item in issued.BlockedChecks.OrderBy(x => x.Key, StringComparer.Ordinal))
                yield return "BlockedCheck=" + Token(item.Key) + " Reason=" + Token(item.Value);
            foreach (var item in issued.PositionCoverage.OrderBy(x => x.Key, StringComparer.Ordinal))
            {
                var proof = item.Value;
                if (proof.Reason != "Complete")
                    yield return "PositionGap=" + Token(item.Key) + " Reason=" + Token(proof.Reason) +
                        " Missing=" + Number(proof.Missing) + " Unexpected=" + Number(proof.Unexpected);
            }
            foreach (var gap in issued.DimensionGaps)
            {
                yield return "Gap " + Identity(gap.Family, gap.SubjectId) + " Check=" + Token(gap.CheckId) +
                    " Missing=" + Number(gap.MissingPositions);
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
