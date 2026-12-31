using Microsoft.Win32.SafeHandles;
using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Management.Automation;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;

namespace ADAnalyzer.Assessment
{
    using Command = CoordinatorPipe.Command;

    // Keep listener-only code out of the single-use foreground client compilation.
    internal static partial class CoordinatorPipe
    {
        private const uint Duplex = 0x00000003;
        private const uint FirstInstance = 0x00080000;
        private const uint Overlapped = 0x40000000;
        private const uint RejectRemote = 0x00000008;

        // One history reader, one slow peer and concurrent Status and Cancel connections.
        internal const int Instances = 4;

        internal static NamedPipeServerStream CreateServer(SecurityIdentifier owner, IEnumerable<string> operatorSids,
            bool first, int instances = Instances)
        {
            RequireWindows();
            if (owner == null)
                throw new ArgumentNullException("owner");
            if (operatorSids == null)
                throw new ArgumentNullException("operatorSids");
            RequireProcessIdentity();
            using (var current = WindowsIdentity.GetCurrent())
            {
                if (!owner.Equals(current.User))
                    throw new UnauthorizedAccessException("The listener requires the approved coordinator identity.");
            }

            var dacl = new RawAcl(2, 1);
            dacl.InsertAce(0, Allow(owner, (int)PipeAccessRights.FullControl));
            var operators = new HashSet<SecurityIdentifier>();
            foreach (var value in operatorSids)
            {
                if (string.IsNullOrEmpty(value))
                    throw new ArgumentException("A canonical operator account SID is required.", "operatorSids");
                var sid = new SecurityIdentifier(value);
                if (!sid.IsAccountSid() || sid.Value != value || !operators.Add(sid))
                    throw new ArgumentException("Select distinct canonical operator account SIDs.", "operatorSids");
                if (!sid.Equals(owner))
                    dacl.InsertAce(dacl.Count, Allow(sid, (int)ClientRights));
            }
            if (operators.Count == 0)
                throw new ArgumentException("At least one approved operator SID is required.", "operatorSids");

            var descriptor = new RawSecurityDescriptor(
                ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected, owner, null, null, dacl);
            var binary = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(binary, 0);
            var pinned = GCHandle.Alloc(binary, GCHandleType.Pinned);
            try
            {
                var attributes = new SecurityAttributes
                {
                    Length = Marshal.SizeOf(typeof(SecurityAttributes)),
                    Descriptor = pinned.AddrOfPinnedObject()
                };
                var handle = CreateNamedPipeW(@"\\.\pipe\" + Name, Duplex | Overlapped |
                    (first ? FirstInstance : 0u), RejectRemote, (uint)instances, FrameLimit, FrameLimit, TimeoutMilliseconds, ref attributes);
                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    handle.Dispose();
                    throw new IOException("The local coordinator listener could not be created.", new Win32Exception(error));
                }

                try
                {
                    RequireOwner(handle, owner);
                    return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
                }
                catch
                {
                    handle.Dispose();
                    throw;
                }
            }
            finally
            {
                pinned.Free();
            }
        }

        // Call after reading the request. Windows exposes the token of the last message read by this endpoint.
        internal static SecurityIdentifier GetClientSid(NamedPipeServerStream pipe)
        {
            RequireWindows();
            if (pipe == null)
                throw new ArgumentNullException("pipe");
            RequireProcessIdentity();
            if (!ImpersonateNamedPipeClient(pipe.SafePipeHandle))
            {
                int error = Marshal.GetLastWin32Error();
                throw new UnauthorizedAccessException("The coordinator could not identify the local caller.",
                    new Win32Exception(error));
            }

            try
            {
                using (var identity = WindowsIdentity.GetCurrent(true))
                {
                    if (identity == null || identity.ImpersonationLevel != TokenImpersonationLevel.Identification ||
                        identity.User == null || identity.User.IsWellKnown(WellKnownSidType.AnonymousSid))
                        throw new UnauthorizedAccessException("The coordinator requires the caller's Windows account SID.");
                    return identity.User;
                }
            }
            finally
            {
                if (!RevertToSelf())
                {
                    // Processing must never continue under an unexpected client token.
                    int error = Marshal.GetLastWin32Error();
                    Environment.FailFast("The coordinator could not restore its process identity.", new Win32Exception(error));
                }
            }
        }

        // Only the explicitly attached foreground exchange treats EOF as withdrawal.
        internal static Task<int> WatchForeground(PipeStream pipe, byte[] signal, CancellationToken stopping)
        {
            return Read(pipe, pipe.SafePipeHandle, signal, 0, stopping);
        }

        internal static async Task WaitForPeerClose(PipeStream pipe, CancellationToken stopping)
        {
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping))
            {
                deadline.CancelAfter(TimeoutMilliseconds);
                if (await Read(pipe, pipe.SafePipeHandle, new byte[1], 0, deadline.Token).ConfigureAwait(false) != 0)
                    throw new IOException("The coordinator received unexpected data after the request.");
            }
        }

        private static CommonAce Allow(SecurityIdentifier sid, int rights)
        {
            return new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, rights, sid, false, null);
        }

        private static void RequireProcessIdentity()
        {
            using (var impersonating = WindowsIdentity.GetCurrent(true))
            {
                if (impersonating != null)
                    throw new UnauthorizedAccessException("The coordinator requires its Windows process identity.");
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int Length;
            public IntPtr Descriptor;
            public int InheritHandle;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafePipeHandle CreateNamedPipeW(string name, uint openMode, uint pipeMode,
            uint instances, uint outBuffer, uint inBuffer, uint timeout, ref SecurityAttributes attributes);


        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ImpersonateNamedPipeClient(SafePipeHandle pipe);

        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool RevertToSelf();
    }

    public static partial class ForegroundPilot
    {
        private static byte[] Encode(int kind, string text)
        {
            if (text.Length > ReportLimit || text.Any(c => c < ' ' || c > '~'))
                throw new IOException("Invalid foreground output.");
            var frame = new byte[3 + text.Length];
            frame[0] = (byte)kind;
            frame[1] = (byte)text.Length;
            frame[2] = (byte)(text.Length >> 8);
            Encoding.ASCII.GetBytes(text, 0, text.Length, frame, 3);
            return frame;
        }

        internal static Task Send(PipeStream pipe, int kind, string text, CancellationToken stopping)
        {
            return CoordinatorPipe.WriteFrame(pipe, Encode(kind, text), stopping);
        }

        internal static async Task SendReport(PipeStream pipe, int kind, string text, Action disclose,
            CancellationToken stopping)
        {
            var frame = Encode(kind, text);
            try
            {
                disclose();
                await CoordinatorPipe.WriteFrame(pipe, frame, stopping).ConfigureAwait(false);
            }
            finally { Array.Clear(frame, 0, frame.Length); }
        }
    }

    public sealed class OperatorGrant
    {
        internal readonly OperatorRequest Request;

        internal OperatorGrant(OperatorRequest request)
        {
            Request = request;
        }
    }

    public sealed class OperatorRequest
    {
        internal readonly string BrokerSid;
        public string CallerSid { get; private set; }
        public string ReaderSid { get; private set; }
        public Guid RouteId { get; private set; }
        public Guid Revision { get; private set; }
        public string Intent { get; private set; }
        public string Purpose { get; private set; }
        public DateTimeOffset StartedAt { get; private set; }

        internal OperatorRequest(string caller, Guid route, Guid revision, string intent, string purpose)
        {
            CallerSid = caller;
            RouteId = route;
            Revision = revision;
            Intent = intent;
            Purpose = purpose;
            StartedAt = DateTimeOffset.UtcNow;
        }

        internal OperatorRequest(string caller, Guid route, Guid revision, string intent, string purpose,
            string readerSid, string brokerSid)
            : this(caller, route, revision, intent, purpose)
        {
            ReaderSid = readerSid;
            BrokerSid = brokerSid;
        }

        // The trusted host supplies a fresh complete direct roster and independent profile approval.
        // A token group, a matching display name or a grant for an earlier request is insufficient.
        public OperatorGrant Bind(string groupSid, Guid approvedRoute, Guid approvedRevision, string approvedIntent,
            string[] directMembers, bool complete, DateTimeOffset observedAt)
        {
            if (!complete || directMembers == null || groupSid != "S-1-5-32-544" ||
                approvedRoute != RouteId || approvedRevision != Revision || approvedIntent != Intent ||
                observedAt < StartedAt || observedAt > DateTimeOffset.UtcNow)
                return null;

            bool listed = false;
            foreach (var member in directMembers)
            {
                if (string.IsNullOrEmpty(member) || new SecurityIdentifier(member).Value != member)
                    return null;
                if (member == CallerSid)
                    listed = true;
            }
            return listed ? new OperatorGrant(this) : null;
        }
    }

    // Construct from the host's approved inputs, independently of the listening registration.
    public sealed class CatalogApproval
    {
        private readonly string brokerSid, readerSid, intent;
        private readonly Guid route, revision;
        internal string ProfileId { get; private set; }
        internal Guid Revision { get { return revision; } }
        internal Guid Route { get { return route; } }
        internal string Broker { get { return brokerSid; } }
        internal string Reader { get { return readerSid; } }
        internal string Intent { get { return intent; } }

        public bool MatchesSelection(CatalogApproval other)
        {
            return other != null && ProfileId != null && ProfileId == other.ProfileId &&
                brokerSid == other.brokerSid && route == other.route && readerSid == other.readerSid &&
                revision == other.revision && intent == other.intent;
        }

        public CatalogApproval(string brokerSid, Guid route, Guid revision, string readerSid,
            object definition, object bindings)
        {
            if (String.IsNullOrWhiteSpace(brokerSid) || String.IsNullOrWhiteSpace(readerSid) ||
                route == Guid.Empty || revision == Guid.Empty)
                throw new ArgumentException("Supply the approved broker, route, revision and reader.");
            this.brokerSid = brokerSid;
            this.readerSid = readerSid;
            this.route = route;
            this.revision = revision;
            intent = ScanCoordinator.SharedIntent(revision, readerSid, definition, bindings);
        }

        // Only validated, independently supplied editions may enter the edit history.
        public static CatalogApproval Prepare(string brokerSid, Guid route, Guid revision, string readerSid,
            object definition, Func<CatalogPageRequest, CatalogPage> pages,
            Func<CatalogPopulationRequest, CatalogPopulation> populations, object bindings)
        {
            bool inventory;
            var inputs = ScanCoordinator.CopyCatalogInputs(definition, bindings, out inventory);
            var profile = inventory ? DomainProfile.WithInventory(inputs[0], inputs[2]) : inputs[0];
            var plan = CatalogAnalyzer.CreateManagedWorker(profile, pages, populations, inputs[1]).Assessment.Plan();
            return new CatalogApproval(brokerSid, route, revision, readerSid, profile, inputs[1])
            {
                ProfileId = plan.ProfileId
            };
        }

        public OperatorGrant Bind(OperatorRequest request, string groupSid, string[] directMembers,
            bool complete, DateTimeOffset observedAt)
        {
            if (request == null || request.BrokerSid != brokerSid || request.ReaderSid != readerSid)
                return null;
            return request.Bind(groupSid, route, revision, intent, directMembers, complete, observedAt);
        }
    }

    // The host binds both callbacks to one independent, durable selection.
    public sealed class ProfileAuthority
    {
        private readonly Func<CatalogApproval> read;
        private readonly Func<CatalogApproval, CatalogApproval, bool> advance;

        public ProfileAuthority(Func<CatalogApproval> read,
            Func<CatalogApproval, CatalogApproval, bool> advance)
        {
            if (!Managed(read) || !Managed(advance) || !Object.ReferenceEquals(read.Target, advance.Target))
                throw new ArgumentException("Use one trusted managed host for profile selection.");
            this.read = read;
            this.advance = advance;
        }

        private static bool Managed(Delegate callback)
        {
            if (callback == null || callback.Target == null || callback.GetInvocationList().Length != 1)
                return false;
            var type = callback.Target.GetType();
            return type.IsClass && type.IsVisible && type.IsSealed && !type.Assembly.IsDynamic &&
                callback.Method.DeclaringType == type && callback.Method.IsPublic && !callback.Method.IsStatic;
        }

        internal bool Confirm(CatalogApproval expected, CatalogApproval next)
        {
            // An identical readback alone cannot confirm that this caller won the edit.
            if (next != null && !advance(expected, next))
                return false;
            return (next ?? expected).MatchesSelection(read());
        }
    }

    public sealed class ScheduledScanApproval
    {
        internal static readonly TimeSpan WaitLimit = TimeSpan.FromHours(4);
        internal static readonly long LatestDueTicks = DateTimeOffset.MaxValue.UtcTicks - WaitLimit.Ticks;

        public Guid RouteId { get; private set; }
        public Guid OccurrenceId { get; private set; }
        public DateTimeOffset DueUtc { get; private set; }
        public DateTimeOffset DeadlineUtc { get { return DueUtc.Add(WaitLimit); } }

        public ScheduledScanApproval(Guid routeId, Guid occurrenceId, DateTimeOffset dueUtc)
        {
            if (routeId == Guid.Empty || occurrenceId == Guid.Empty)
                throw new ArgumentException("Select an approved route and a stable nonempty occurrence ID.");
            if (dueUtc.Offset != TimeSpan.Zero || dueUtc.UtcTicks <= 0 || dueUtc.UtcTicks > LatestDueTicks)
                throw new ArgumentOutOfRangeException("dueUtc", "Select a UTC occurrence with room for its fixed wait.");
            RouteId = routeId;
            OccurrenceId = occurrenceId;
            DueUtc = dueUtc;
        }

        internal bool IsExpired(DateTimeOffset now)
        {
            return now >= DeadlineUtc;
        }

        internal static bool CanAdmitAt(DateTimeOffset dueUtc, DateTimeOffset queuedUtc, DateTimeOffset admittedUtc)
        {
            return admittedUtc.Offset == TimeSpan.Zero && admittedUtc >= queuedUtc &&
                admittedUtc < dueUtc.Add(WaitLimit);
        }
    }

    public sealed class ScheduledScanStatus
    {
        public Guid OccurrenceId { get; private set; }
        public DateTimeOffset DueUtc { get; private set; }
        public DateTimeOffset DeadlineUtc { get; private set; }
        public string Phase { get; private set; }
        public CoordinatorProgress Operation { get; private set; }
        public DateTimeOffset? AdmittedUtc { get; private set; }

        internal ScheduledScanStatus(ScheduledScanApproval approval, string phase, CoordinatorProgress operation = null,
            DateTimeOffset? admittedUtc = null)
        {
            OccurrenceId = approval.OccurrenceId;
            DueUtc = approval.DueUtc;
            DeadlineUtc = approval.DeadlineUtc;
            Phase = phase;
            Operation = operation;
            AdmittedUtc = admittedUtc;
        }
    }

    public sealed partial class CoordinatorProgress
    {
        internal static CoordinatorProgress Observe(ScanProgress progress, bool terminal, bool faulted = false)
        {
            CoordinatorPhase phase;
            if (faulted || !Enum.TryParse(progress.Phase, out phase) || (progress.Settled && !terminal))
                phase = CoordinatorPhase.Unresolved;
            var view = new CoordinatorProgress(phase, progress.DirectoryReadAttempts,
                progress.CancellationRequested, progress.ResultAvailable);
            if (!terminal && Enum.TryParse(progress.CleanupState, out view.cleanup))
            {
                view.ReadOutstanding = progress.ReadOutstanding;
                view.catalogRead = (phase == CoordinatorPhase.Collecting || progress.ReadOutstanding) &&
                    (progress.CatalogPopulationAttempts > 0 || progress.CatalogPageAttempts > 0);
            }
            return view;
        }
    }

    // Aggregate only. A terminal receipt, an issued result and a saved report have distinct lifetimes.
    public sealed class CatalogSummary
    {
        internal const int FrameLength = 64;
        internal const byte Version = 3;
        public Guid RouteId { get; private set; }
        public Guid RequestId { get; private set; }
        public string EvaluationStatus { get; private set; }
        public string PopulationCoverage { get; private set; }
        public int Decisions { get; private set; }
        public int Findings { get; private set; }
        public int Unknown { get; private set; }
        public int Diagnostics { get; private set; }
        public int ActiveExceptions { get; private set; }
        public int BlockedChecks { get; private set; }
        public int DimensionGaps { get; private set; }

        private CatalogSummary() { }

        internal static CatalogSummary Capture(Guid route, Guid request, CatalogResult issued)
        {
            var answer = new CatalogSummary {
                RouteId = route, RequestId = request, EvaluationStatus = issued.Status,
                PopulationCoverage = issued.PopulationCoverage, Decisions = issued.Decisions.Count,
                ActiveExceptions = issued.ActiveExceptions.Count, BlockedChecks = issued.BlockedChecks.Count,
                DimensionGaps = issued.DimensionGaps.Count
            };
            // Only the final issued positions qualify. Conflicts may have replaced earlier findings.
            foreach (var decision in issued.Decisions)
            {
                if (decision.Outcome == "Finding") answer.Findings++;
                else if (decision.Outcome == "Unknown") answer.Unknown++;
                else if (decision.Outcome == "Diagnostic") answer.Diagnostics++;
            }
            return answer;
        }

        internal static byte[] Encode(CatalogSummary answer)
        {
            var frame = new byte[FrameLength];
            frame[0] = Version;
            if (answer == null)
                return frame;
            frame[1] = 1;
            Buffer.BlockCopy(answer.RouteId.ToByteArray(), 0, frame, 2, 16);
            Buffer.BlockCopy(answer.RequestId.ToByteArray(), 0, frame, 18, 16);
            frame[34] = (byte)(answer.EvaluationStatus == "Complete" ? 1 : answer.EvaluationStatus == "InventoryOnly" ? 2 : 0);
            frame[35] = (byte)(answer.PopulationCoverage == "Complete" ? 1 : 0);
            var counts = new[] { answer.Decisions, answer.Findings, answer.Unknown, answer.Diagnostics,
                answer.ActiveExceptions, answer.BlockedChecks, answer.DimensionGaps };
            Buffer.BlockCopy(counts, 0, frame, 36, counts.Length * sizeof(int));
            return frame;
        }

        internal static CatalogSummary Decode(byte[] frame, Guid route, Guid request)
        {
            const string bad = "The coordinator catalog summary is invalid.";
            if (frame == null || frame.Length != FrameLength || frame[0] != Version)
                throw new InvalidDataException(bad);
            if (frame[1] == 0 && frame.Skip(2).All(value => value == 0))
                return null;
            var counts = new int[7];
            Buffer.BlockCopy(frame, 36, counts, 0, counts.Length * sizeof(int));
            if (frame[1] != 1 || route == Guid.Empty || request == Guid.Empty ||
                ScanCoordinator.ParseGuid(frame, 2) != route || ScanCoordinator.ParseGuid(frame, 18) != request ||
                frame[34] > 2 || frame[35] > 1 || counts.Any(count => count < 0) ||
                (frame[34] == 2 && counts[0] != 0) ||
                (frame[34] != 0 && (counts[2] != 0 || counts[3] != 0 || counts[5] != 0 || counts[6] != 0)) ||
                (long)counts[1] + counts[2] + counts[3] > counts[0] || counts[4] > counts[1])
                throw new InvalidDataException(bad);
            return new CatalogSummary {
                RouteId = route, RequestId = request,
                EvaluationStatus = frame[34] == 1 ? "Complete" : frame[34] == 2 ? "InventoryOnly" : "Limited",
                PopulationCoverage = frame[35] == 1 ? "Complete" : "Limited",
                Decisions = counts[0], Findings = counts[1], Unknown = counts[2], Diagnostics = counts[3],
                ActiveExceptions = counts[4], BlockedChecks = counts[5], DimensionGaps = counts[6]
            };
        }
    }

    // In-process only. Advance under the control lock after authenticated journal turnover.
    internal sealed class CatalogSummaries
    {
        private Dictionary<Guid, CatalogSummary> previous;
        private Dictionary<Guid, CatalogSummary> current = new Dictionary<Guid, CatalogSummary>();

        internal void Advance()
        {
            previous = current;
            current = new Dictionary<Guid, CatalogSummary>();
        }

        internal void Add(CatalogSummary answer)
        {
            current.Add(answer.RequestId, answer);
        }

        internal CatalogSummary Find(Guid request)
        {
            CatalogSummary answer;
            if (!current.TryGetValue(request, out answer) && previous != null)
                previous.TryGetValue(request, out answer);
            return answer;
        }
    }

    // Caller-supplied IPC contains selectors only. Plans, credentials and worker entry points
    // stay in the separately operated Windows coordinator process.
    public sealed partial class ScanCoordinator : IDisposable
    {
        internal const int RequestLength = CoordinatorPipe.RequestLength;
        internal const int OfferLength = 18;
        private int issuing;
        private int readingReport;
        private int answeringReportBusy;
        private Task turnover;
        private bool Retiring { get { return turnover != null && turnover.Status != TaskStatus.RanToCompletion; } }
        private enum ScheduleAction { Queue, Advance, Observe, Cancel }

        private const int MaximumRoutes = 64;
        // Journal transitions take gate. Publish or retire the active view under both locks,
        // always in that order. No storage access or admission while holding controls.
        private readonly object gate = new object();
        private readonly object controls = new object();
        private readonly Dictionary<Guid, Route> routes = new Dictionary<Guid, Route>();
        private readonly CancellationTokenSource stopping = new CancellationTokenSource();
        private readonly Func<DateTimeOffset> scheduleClock;
        private DateTimeOffset? lastScheduleClock;
        private CoordinatorJournal journal;
        private readonly List<NamedPipeServerStream> listeners = new List<NamedPipeServerStream>();
        private Task server;
        private Work activeWork;
        private CoordinatorRecord settling;
        private Guid lastResultId;
        private ScanResult lastScan;
        private CatalogResult lastCatalog;
        private ScanProgress lastCatalogProgress;
        private readonly CatalogSummaries summaries = new CatalogSummaries();
        private CatalogSummary pendingSummary;
        private CheckpointScanProgress lastCheckpoint;
        private volatile bool faulted;
        private volatile bool closing;
        private Task shutdown;

        // The journal can clear Outstanding before its writer returns to the coordinator.
        private CoordinatorRecord Reservation { get { return settling ?? journal.Outstanding; } }

        public ScanCoordinator() : this(() => DateTimeOffset.UtcNow)
        {
        }

        internal ScanCoordinator(Func<DateTimeOffset> scheduleClock)
        {
            if (scheduleClock == null)
                throw new ArgumentNullException("scheduleClock");
            this.scheduleClock = scheduleClock;
        }

        private static readonly AsyncLocal<bool> resolvingOperator = new AsyncLocal<bool>();
        private readonly Guid operatorRevision;
        private Route sharedRoute;
        private SharedApprovals approvals;
        private readonly Func<OperatorRequest, OperatorGrant> operatorReader;
        private string brokerSid;

        private ScanCoordinator(Guid revision, Func<OperatorRequest, OperatorGrant> reader) : this()
        {
            operatorRevision = revision;
            operatorReader = reader;
        }

        public static ScanCoordinator CreateRestricted(Guid revision, Func<OperatorRequest, OperatorGrant> read)
        {
            if (revision == Guid.Empty || read == null || read.Target == null || read.GetInvocationList().Length != 1)
                throw new ArgumentException("Select an independent profile revision and a trusted operator reader.");
            var target = read.Target.GetType();
            var method = read.Method;
            var parameters = method.GetParameters();
            if (!target.IsClass || !target.IsVisible || !target.IsSealed || target.Assembly.IsDynamic ||
                method.DeclaringType != target || !method.IsPublic || method.IsStatic ||
                method.ReturnType != typeof(OperatorGrant) || parameters.Length != 1 ||
                parameters[0].ParameterType != typeof(OperatorRequest))
                throw new ArgumentException("Use a synchronous managed operator reader.", "read");
            return new ScanCoordinator(revision, read);
        }

        private ProfileHistory profileHistory;
        private ProfileAuthority profileAuthority;
        private bool profileSetupFailed;

        public static void InitializeProfileEdits(CheckpointProfile store, CatalogApproval original)
        {
            ProfileHistory.Initialize(store, original);
        }

        // Diagnostic only. A valid prefix cannot prove that the last edit survived.
        public static Guid ReadSelectedProfileRevision(CheckpointProfile store, CatalogApproval[] editions)
        {
            return new ProfileHistory(store, editions).Selected;
        }

        // The host supplies the approved sequence. Clients can select the next edition only.
        public void EnableProfileEdits(CheckpointProfile store, CatalogApproval[] editions)
        {
            EnableProfileEdits(store, editions, null);
        }

        public void EnableProfileEdits(CheckpointProfile store, CatalogApproval[] editions,
            ProfileAuthority authority)
        {
            lock (gate)
            {
                if (server != null || closing || profileHistory != null)
                    throw new InvalidOperationException("Configure the shared profile before listening.");
                // A caught setup error must not turn this into an unpinned registration.
                profileSetupFailed = true;
                if (sharedRoute == null)
                    throw new InvalidOperationException("Configure the shared profile before listening.");
                if (authority == null)
                    throw new ArgumentNullException("authority", "Supply an independent profile authority.");
                var history = new ProfileHistory(store, editions);
                history.RequireRegistration(sharedRoute, operatorRevision);
                profileAuthority = authority;
                profileHistory = history;
                profileSetupFailed = false;
            }
        }

        public Guid SelectedProfileRevision
        {
            get { return profileHistory == null ? operatorRevision : profileHistory.Selected; }
        }

        private bool CurrentEdition
        {
            get { return !profileSetupFailed && (profileHistory == null || profileHistory.Selected == operatorRevision); }
        }

        private bool ConfirmProfile(CatalogApproval expected, CatalogApproval next = null)
        {
            if (expected == null || resolvingOperator.Value)
                return false;
            try
            {
                resolvingOperator.Value = true;
                return profileAuthority.Confirm(expected, next);
            }
            catch (Exception) { return false; }
            finally { resolvingOperator.Value = false; }
        }

        private bool ApproveEdit(string caller, CatalogApproval selected, string purpose)
        {
            var request = new OperatorRequest(caller, selected.Route, selected.Revision,
                selected.Intent, purpose, selected.Reader, brokerSid);
            return approvals.Check(() => ReadApproval(request));
        }

        private byte SelectRevision(string caller, Guid route, Guid expected, Guid proposed)
        {
            var history = profileHistory;
            if (history == null || route != sharedRoute.Id || !sharedRoute.Admits(caller) ||
                !Monitor.TryEnter(history))
                return 0;
            try
            {
                CatalogApproval current, next;
                if (!history.TrySelect(expected, proposed, out current, out next) ||
                    !approvals.Check(() => ConfirmProfile(current), profile: true) ||
                    !ApproveEdit(caller, current, "EditCurrent") || !ApproveEdit(caller, next, "EditNext"))
                    return 0;

                // Order retirement against reservation. Storage never runs under a scan lock
                // or in a membership callback that could outlive the permission deadline.
                if (!Monitor.TryEnter(gate, TimeSpan.FromMilliseconds(250)))
                    return 0;
                try
                {
                    if (closing || faulted)
                        return 0;
                    history.Suspend();
                }
                finally { Monitor.Exit(gate); }
                try
                {
                    history.Commit(current, next, caller);
                    // A lost reply may leave the host ahead. Only a fresh reconciliation can resume.
                    if (!approvals.Check(() => ConfirmProfile(current, next), profile: true))
                        return 2;
                    history.Activate(next);
                    return 1;
                }
                catch (Exception error)
                {
                    if (!IsJournalFailure(error) && !(error is InvalidOperationException) &&
                        !(error is ArgumentException))
                        throw;
                    // Leave admission suspended until both records can be reconciled.
                    return 2;
                }
            }
            finally { Monitor.Exit(history); }
        }

        private sealed class ProfileHistory
        {
            private const string Anchor = "profile.origin";
            private readonly CheckpointProfile store;
            private readonly CatalogApproval[] editions;
            private readonly Dictionary<string, CatalogApproval> prior =
                new Dictionary<string, CatalogApproval>(StringComparer.Ordinal);
            private readonly string storeId;
            private volatile int index;

            internal CatalogApproval Current
            {
                get
                {
                    int current = index;
                    return current < 0 ? null : editions[current];
                }
            }

            internal Guid Selected
            {
                get { var entry = Current; return entry == null ? Guid.Empty : entry.Revision; }
            }

            internal static void Initialize(CheckpointProfile store, CatalogApproval original)
            {
                if (store == null || original == null || original.ProfileId == null)
                    throw new ArgumentException("Supply a validated initial profile and private directory.");
                using (var directory = store.Open())
                {
                    if (directory.OwnerSid != original.Broker || Directory.EnumerateFileSystemEntries(directory.Root).Any())
                        throw new InvalidOperationException("Use a fresh broker-owned profile directory.");
                    CheckpointStore.EnsureProtected(directory, Anchor, Binding(directory, original), 1024);
                }
            }

            internal ProfileHistory(CheckpointProfile store, CatalogApproval[] approvals)
            {
                if (store == null || approvals == null || approvals.Length == 0)
                    throw new ArgumentException("Supply the approved profile history.");
                this.store = store;
                editions = (CatalogApproval[])approvals.Clone();
                using (var directory = store.Open())
                {
                    storeId = directory.StoreId;
                    var first = editions[0];
                    var seen = new HashSet<Guid>();
                    foreach (var entry in editions)
                        if (entry == null || entry.ProfileId == null || entry.ProfileId != first.ProfileId ||
                            entry.Broker != directory.OwnerSid || entry.Route != first.Route ||
                            entry.Reader != first.Reader || !seen.Add(entry.Revision))
                            throw new InvalidDataException("The approved profile history does not match this route.");
                    index = ReadSelection(directory);
                    // Only authenticated predecessors of this registration can explain old receipts.
                    for (int i = 0; i < index; i++)
                        prior.Add(editions[i].Intent, editions[i]);
                }
            }

            internal bool TryPrior(byte[] intent, out CatalogApproval approval)
            {
                return prior.TryGetValue(Convert.ToBase64String(intent), out approval);
            }

            private int ReadSelection(CheckpointDirectory directory)
            {
                var anchor = CheckpointStore.ReadProtected(directory, Anchor, 1024);
                if (anchor == null || !anchor.SequenceEqual(Binding(directory, editions[0])))
                    throw new InvalidDataException("The original profile approval is unavailable.");

                // Stale approvals may omit a surviving transition. Open only names derived from approvals.
                const string inconsistent = "The profile change history is incomplete or inconsistent.";
                var unverified = new HashSet<string>(StringComparer.Ordinal);
                foreach (string path in Directory.EnumerateFileSystemEntries(directory.Root, "profile-*.next"))
                {
                    unverified.Add(Path.GetFileName(path));
                    if (unverified.Count >= editions.Length)
                        throw new InvalidDataException(inconsistent);
                }

                int selected = 0;
                for (int i = 0; i < editions.Length; i++)
                {
                    string name = Name(editions[i]);
                    byte[] bytes = CheckpointStore.ReadProtected(directory, name, 1024);
                    if (bytes == null)
                        continue;
                    if (i != selected || i + 1 >= editions.Length ||
                        !Matches(bytes, directory, editions[i], editions[i + 1]))
                        throw new InvalidDataException(inconsistent);
                    unverified.Remove(name);
                    selected = i + 1;
                }
                if (unverified.Count != 0)
                    throw new InvalidDataException(inconsistent);
                return selected;
            }

            internal void RequireRegistration(Route route, Guid revision)
            {
                var entry = editions[index];
                if (entry.Revision != revision || entry.Route != route.Id || entry.Reader != route.ReaderSid ||
                    entry.ProfileId != route.PilotPlan.ProfileId || entry.Intent != Convert.ToBase64String(route.Intent))
                    throw new InvalidDataException("Register the exact selected profile and revision.");
            }

            internal void VerifyRegistration(Route route, Guid revision)
            {
                // A different listener could have published an edit after this host was configured.
                var latest = new ProfileHistory(store, editions);
                latest.RequireRegistration(route, revision);
                if (latest.storeId != storeId)
                    throw new InvalidDataException("The profile directory changed before startup.");
            }

            internal bool TrySelect(Guid expected, Guid proposed, out CatalogApproval current, out CatalogApproval next)
            {
                int i = index;
                current = next = null;
                if (i < 0 || i + 1 >= editions.Length || editions[i].Revision != expected ||
                    editions[i + 1].Revision != proposed)
                    return false;
                current = editions[i];
                next = editions[i + 1];
                return true;
            }

            internal void Suspend() { index = -1; }
            internal void Activate(CatalogApproval next) { index = Array.IndexOf(editions, next); }

            internal void Commit(CatalogApproval current, CatalogApproval next, string caller)
            {
                using (var directory = store.Open())
                {
                    if (directory.StoreId != storeId || directory.OwnerSid != current.Broker ||
                        editions[ReadSelection(directory)] != current)
                        throw new InvalidDataException("The profile directory or selected revision changed.");
                    var change = Change(directory, current, next, caller, DateTimeOffset.UtcNow.UtcTicks);
                    CheckpointStore.EnsureProtected(directory, Name(current), change, 1024);
                }
            }

            private static string Name(CatalogApproval entry)
            {
                return "profile-" + entry.Revision.ToString("N") + ".next";
            }

            private static byte[] Binding(CheckpointDirectory directory, CatalogApproval entry)
            {
                return CheckpointStore.HashCustody(directory).Concat(entry.Route.ToByteArray())
                    .Concat(entry.Revision.ToByteArray()).Concat(Convert.FromBase64String(entry.Intent)).ToArray();
            }

            private static byte[] Change(CheckpointDirectory directory, CatalogApproval previous,
                CatalogApproval current, string editor, long ticks)
            {
                return Binding(directory, previous).Concat(Binding(directory, current))
                    .Concat(BitConverter.GetBytes(ticks)).Concat(Encoding.ASCII.GetBytes(editor)).ToArray();
            }

            private static bool Matches(byte[] bytes, CheckpointDirectory directory,
                CatalogApproval previous, CatalogApproval current)
            {
                var binding = Binding(directory, previous).Concat(Binding(directory, current)).ToArray();
                if (bytes.Length <= binding.Length + 8 || !bytes.Take(binding.Length).SequenceEqual(binding))
                    return false;
                long ticks = BitConverter.ToInt64(bytes, binding.Length);
                var editor = Encoding.ASCII.GetString(bytes, binding.Length + 8, bytes.Length - binding.Length - 8);
                return ticks > 0 && ticks <= DateTimeOffset.MaxValue.UtcTicks &&
                    new SecurityIdentifier(editor).Value == editor;
            }
        }

        public string GetApprovedIntent(Guid routeId)
        {
            lock (gate)
            {
                Route route;
                if (operatorReader == null || server != null || closing || !routes.TryGetValue(routeId, out route))
                    throw new InvalidOperationException("Select a registered restricted route before listening.");
                return Convert.ToBase64String(route.Intent);
            }
        }

        // Only the server calls this reader. Never run it while holding the journal or active-control lock.
        private bool Approved(Route route, string caller, string purpose, CatalogApproval prior = null,
            CancellationToken busyDeadline = default(CancellationToken), bool cancellationControl = false)
        {
            if (!route.Admits(caller))
                return false;
            if (operatorReader == null)
                return !route.Shared;
            if (resolvingOperator.Value)
                return false;
            var request = new OperatorRequest(caller, route.Id, operatorRevision,
                Convert.ToBase64String(route.Intent), purpose, route.ReaderSid, brokerSid);
            bool admission = purpose == "Offer" || purpose == "DiscloseOffer" ||
                purpose == "Confirm" || purpose == "Admit" || purpose == "Background" || purpose == "Dispatch";
            if (admission && !CurrentEdition)
                return false;
            if (prior != null)
            {
                // Both grants share the ordinary permission deadline and reader slot.
                return route.Shared && CurrentEdition && approvals.Check(() => ReadApproval(request),
                    () => ReadApproval(new OperatorRequest(caller, prior.Route, prior.Revision, prior.Intent,
                        "Receipt" + purpose, prior.Reader, brokerSid)));
            }
            Func<bool> confirm = null;
            if (admission && profileHistory != null)
                confirm = () => ConfirmProfile(profileHistory.Current);
            bool allowed = route.Shared || cancellationControl
                ? approvals.Check(() => ReadApproval(request), confirm, busyDeadline, profile: confirm != null)
                : ReadApproval(request);
            return allowed && (!admission || CurrentEdition);
        }

        private bool ReadApproval(OperatorRequest request)
        {
            var elapsed = Stopwatch.StartNew();
            try
            {
                resolvingOperator.Value = true;
                var grant = operatorReader(request);
                return grant != null && Object.ReferenceEquals(grant.Request, request) &&
                    elapsed.ElapsedMilliseconds < CoordinatorPipe.TimeoutMilliseconds &&
                    DateTimeOffset.UtcNow >= request.StartedAt;
            }
            catch (Exception)
            {
                // A failed authority supplies no permission. Never relay its exception to a client.
                return false;
            }
            finally
            {
                resolvingOperator.Value = false;
            }
        }

        // A timed-out reader still owns its slot. Use dedicated workers so a stalled
        // membership source cannot exhaust the pool serving the pipe or the scan.
        private sealed class SharedApprovals
        {
            private const int Capacity = CoordinatorPipe.Instances + 1;
            // A stuck profile authority must leave room for Status and Cancel on an admitted scan.
            private const int ProfileCapacity = Capacity - 2;
            private readonly int budget;
            private readonly BlockingCollection<Action> work = new BlockingCollection<Action>(Capacity);
            private readonly List<Task> readers = new List<Task>();
            private int outstanding;
            private int profileOutstanding;
            private bool checkingBusy;

            internal SharedApprovals(bool shared)
            {
                // Private Cancel keeps its five-second approval cutoff including scheduling.
                budget = shared ? CoordinatorPipe.TimeoutMilliseconds / 5 : CoordinatorPipe.TimeoutMilliseconds;
            }

            internal bool Check(Func<bool> read, Func<bool> second = null,
                CancellationToken busyDeadline = default(CancellationToken), bool profile = false)
            {
                var elapsed = Stopwatch.StartNew();
                var answer = new TaskCompletionSource<bool>();
                lock (readers)
                {
                    if (work.IsAddingCompleted || outstanding == Capacity ||
                        (profile && profileOutstanding == ProfileCapacity) ||
                        (busyDeadline.CanBeCanceled && (checkingBusy || busyDeadline.IsCancellationRequested)))
                        return false;
                    if (readers.Count == outstanding)
                        readers.Add(Task.Factory.StartNew(Consume, CancellationToken.None,
                            TaskCreationOptions.LongRunning, TaskScheduler.Default));
                    // A stalled competing lookup keeps its charge after the peer times out.
                    if (busyDeadline.CanBeCanceled)
                        checkingBusy = true;
                    if (profile)
                        profileOutstanding++;
                    outstanding++;
                    work.Add(() =>
                    {
                        bool allowed = false;
                        try
                        {
                            allowed = elapsed.ElapsedMilliseconds < budget && !busyDeadline.IsCancellationRequested && read() &&
                                (second == null || (elapsed.ElapsedMilliseconds < budget && second()));
                        }
                        finally
                        {
                            lock (readers)
                            {
                                if (busyDeadline.CanBeCanceled)
                                    checkingBusy = false;
                                if (profile)
                                    profileOutstanding--;
                                outstanding--;
                            }
                            answer.TrySetResult(allowed);
                        }
                    });
                }
                var remaining = budget - (int)Math.Min(budget, elapsed.ElapsedMilliseconds);
                return remaining > 0 && answer.Task.Wait(remaining, busyDeadline) &&
                    elapsed.ElapsedMilliseconds < budget && answer.Task.Result;
            }

            private void Consume()
            {
                foreach (var read in work.GetConsumingEnumerable())
                    read();
            }

            internal async Task Drain()
            {
                Task done;
                lock (readers)
                {
                    work.CompleteAdding();
                    done = Task.WhenAll(readers);
                }
                await done.ConfigureAwait(false);
                work.Dispose();
            }
        }

        public static string StoragePath
        {
            get
            {
                if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                    throw new PlatformNotSupportedException("The host scan coordinator requires Windows.");
                string common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData,
                    Environment.SpecialFolderOption.DoNotVerify);
                if (string.IsNullOrEmpty(common) || !Path.IsPathRooted(common))
                    throw new IOException("The machine's common data directory could not be determined.");
                return Path.Combine(common, "ADAnalyzer.ScanCoordinator");
            }
        }

        public static void InitializeStorage()
        {
            CoordinatorJournal.Initialize(new CheckpointProfile(StoragePath));
        }

        public static void InitializeIssuedStorage()
        {
            CoordinatorJournal.InitializeIssued(new CheckpointProfile(StoragePath));
        }

        public static void InitializeRestrictedStorage()
        {
            CoordinatorJournal.InitializeIssued(new CheckpointProfile(StoragePath), true);
        }

        public static void EnableScheduledStorage()
        {
            CoordinatorJournal.EnableScheduling(new CheckpointProfile(StoragePath));
        }

        public void RegisterScan(Guid route, string operatorSid, Operations assessment, Plan plan, PSCredential credential)
        {
            if (assessment == null)
                throw new ArgumentNullException("assessment");
            assessment.RequireWorkerCredential(plan, credential, "RegisterScan");
            if (plan.Domain != null && (plan.Domain.ExplicitFamilies != null || plan.Domain.UsesAutomaticPaging()))
            {
                var approved = new Plan(plan.Profile, plan.Owner, plan.SubjectGuid, plan.OriginalSubjectGuid,
                    plan.AuthorizedRead);
                if (!plan.MatchesDomainIntent(approved))
                    throw new InvalidOperationException("The registered Domain requests do not match the approved intent.");
                plan = approved;
            }
            Register(new Route(route, operatorSid, assessment, plan, null, Guid.Empty, null, false, credential));
        }

        // Freeze and fingerprint the same passive graph the broker will actually run.
        // Never consult either page adapter to admit a route or resolve a prior receipt.
        public CatalogPlan RegisterCatalog(Guid route, string operatorSid, object definition,
            Func<CatalogPageRequest, CatalogPage> pages, Func<CatalogPopulationRequest, CatalogPopulation> populations,
            object bindings)
        {
            byte[] intent;
            var catalog = CreateCatalog(definition, pages, populations, bindings, null, out intent);
            Register(new Route(route, operatorSid, catalog, intent));
            return catalog.Plan();
        }

        // Transport eligibility never supplies authority. The host must still prove
        // current direct membership and approval for the exact registered intent.
        public CatalogPlan RegisterSharedCatalog(Guid route, string[] operatorSids, string readerSid, object definition,
            Func<CatalogPageRequest, CatalogPage> pages, Func<CatalogPopulationRequest, CatalogPopulation> populations,
            object bindings)
        {
            byte[] intent;
            var catalog = CreateCatalog(definition, pages, populations, bindings, readerSid, out intent);
            Register(new Route(route, operatorSids, readerSid, catalog, intent));
            return catalog.Plan();
        }

        private CatalogProfile CreateCatalog(object definition, Func<CatalogPageRequest, CatalogPage> pages,
            Func<CatalogPopulationRequest, CatalogPopulation> populations, object bindings, string readerSid,
            out byte[] intent)
        {
            if (operatorReader == null)
                throw new InvalidOperationException("Catalog scans require a restricted coordinator.");

            bool inventory;
            var inputs = CopyCatalogInputs(definition, bindings, out inventory);
            intent = CatalogIntent(inputs, inventory, readerSid);
            var profile = inventory ? DomainProfile.WithInventory(inputs[0], inputs[2]) : inputs[0];
            return CatalogAnalyzer.CreateManagedWorker(profile, pages, populations, inputs[1]).Assessment;
        }

        internal static object[] CopyCatalogInputs(object definition, object bindings, out bool inventory)
        {
            var wrapper = definition as PSObject;
            var supplied = (wrapper == null ? definition : wrapper.ImmediateBaseObject) as DomainProfile.Inputs;
            inventory = supplied != null;
            return DomainProfile.CopyInputs(new object[] {
                supplied == null ? definition : supplied.Definition, bindings,
                supplied == null ? null : supplied.Inventory
            });
        }

        internal static string SharedIntent(Guid revision, string readerSid, object definition, object bindings)
        {
            bool inventory;
            var inputs = CopyCatalogInputs(definition, bindings, out inventory);
            return Convert.ToBase64String(WithRevision(revision, CatalogIntent(inputs, inventory, readerSid)));
        }

        private static byte[] WithRevision(Guid revision, byte[] intent)
        {
            using (var hash = SHA256.Create())
                return hash.ComputeHash(revision.ToByteArray().Concat(intent).ToArray());
        }

        private static byte[] CatalogIntent(object[] inputs, bool inventory, string readerSid)
        {
            using (var hash = SHA256.Create())
            using (var stream = new CryptoStream(Stream.Null, hash, CryptoStreamMode.Write))
            using (var writer = new BinaryWriter(stream, new UTF8Encoding(false, true)))
            {
                if (readerSid == null)
                    writer.Write("ADAnalyzer.CatalogRegistration.v1");
                else
                {
                    writer.Write("ADAnalyzer.SharedCatalog.v1");
                    writer.Write(readerSid);
                }
                writer.Write(inventory);
                WriteCatalogInput(writer, inputs);
                stream.FlushFinalBlock();
                return hash.Hash;
            }
        }

        // Map insertion order is incidental. Family, rule and parameter array order is not.
        private static void WriteCatalogInput(BinaryWriter writer, object value)
        {
            var map = value as System.Collections.Hashtable;
            var array = value as object[];
            if (map != null)
            {
                writer.Write((byte)1);
                writer.Write(map.Count);
                foreach (string key in map.Keys.Cast<string>().OrderBy(name => name, StringComparer.Ordinal))
                {
                    writer.Write(key);
                    WriteCatalogInput(writer, map[key]);
                }
            }
            else if (array != null)
            {
                writer.Write((byte)2);
                writer.Write(array.Length);
                foreach (var item in array)
                    WriteCatalogInput(writer, item);
            }
            else if (value == null)
                writer.Write((byte)0);
            else if (value is string)
            {
                writer.Write((byte)3);
                writer.Write((string)value);
            }
            else if (value is bool)
            {
                writer.Write((byte)4);
                writer.Write((bool)value);
            }
            else if (value is Int32)
            {
                writer.Write((byte)5);
                writer.Write((int)value);
            }
            else if (value is Int64)
            {
                writer.Write((byte)6);
                writer.Write((long)value);
            }
            else if (value is decimal)
            {
                writer.Write((byte)7);
                writer.Write((decimal)value);
            }
            else if (value is DateTimeOffset)
            {
                writer.Write((byte)8);
                writer.Write(((DateTimeOffset)value).Ticks);
                writer.Write(((DateTimeOffset)value).Offset.Ticks);
            }
            else
                throw CatalogInput.Invalid();
        }

        public void RegisterCheckpoint(Guid route, string operatorSid, Operations assessment,
            CheckpointScanPlan plan, Guid checkpointRequestId, CheckpointProfile storage,
            bool resume, PSCredential credential)
        {
            if (assessment == null)
                throw new ArgumentNullException("assessment");
            if (operatorReader != null)
                throw new InvalidOperationException("Private checkpoints require an owner-only coordinator.");
            assessment.ValidateCheckpoint(plan, checkpointRequestId, storage);
            assessment.RequireWorkerCredential(plan.Subject(0), credential, "RegisterCheckpoint");
            Register(new Route(route, operatorSid, assessment, null, plan, checkpointRequestId, storage, resume, credential));
        }

        private void Register(Route route)
        {
            lock (gate)
            {
                try
                {
                    if (closing || server != null || routes.Count >= MaximumRoutes || routes.ContainsKey(route.Id))
                        throw new InvalidOperationException("Configure a distinct approved route before starting the coordinator.");
                    // The control frame contains a request ID only. Bind the shared profile
                    // before any receipt lookup, even for a nonexistent or busy request.
                    if (sharedRoute != null || (route.Shared && routes.Count != 0))
                        throw new InvalidOperationException("Use one shared catalog on a separate restricted coordinator.");
                    if (operatorReader != null)
                    {
                        route.BindRevision(operatorRevision);
                        // One pool per restricted listener, even with multiple private routes.
                        // Register forbids mixing shared and private registrations.
                        if (approvals == null)
                            approvals = new SharedApprovals(route.Shared);
                    }
                    routes.Add(route.Id, route);
                    if (route.Shared)
                        sharedRoute = route;
                }
                catch
                {
                    route.Dispose();
                    throw;
                }
            }
        }

        public void StartListening()
        {
            ProfileHistory history;
            lock (gate)
            {
                if (profileSetupFailed || closing || server != null)
                    throw new InvalidOperationException("The coordinator requires approved routes and a fresh listener.");
                history = profileHistory;
            }
            if (history != null && !approvals.Check(() => ConfirmProfile(history.Current), profile: true))
                throw new InvalidOperationException("Cannot confirm the current approved profile. Reconcile the selection before starting.");
            lock (gate)
            {
                if (profileSetupFailed || history != profileHistory || closing || server != null || routes.Count == 0)
                    throw new InvalidOperationException("The coordinator requires approved routes and a fresh listener.");
                var storage = new CheckpointProfile(StoragePath);
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    if (identity.User == null || routes.Values.Any(route => route.Admits(identity.User.Value)))
                        throw new UnauthorizedAccessException("The coordinator must be run by a separate Windows account.");
                    brokerSid = identity.User.Value;
                    journal = new CoordinatorJournal(storage, operatorReader != null);
                    try
                    {
                        var operators = sharedRoute == null ?
                            routes.Values.Select(route => route.OperatorSid).Distinct(StringComparer.Ordinal).ToArray() :
                            sharedRoute.Operators;
                        int count = CoordinatorPipe.Instances + (pilotRoute == null ? 0 : 2);
                        for (int i = 0; i < count; i++)
                            listeners.Add(CoordinatorPipe.CreateServer(identity.User, operators, i == 0, count));

                        if (profileHistory != null)
                            profileHistory.VerifyRegistration(sharedRoute, operatorRevision);
                        var tasks = listeners.Select(listener => Task.Run(() => ServeAsync(listener)));
                        if (reportStore != null)
                            tasks = tasks.Concat(new[] { Task.Run(new Func<Task>(MaintainReports)) });
                        server = Task.WhenAll(tasks);
                    }
                    catch
                    {
                        CloseListeners();
                        journal.Dispose();
                        journal = null;
                        throw;
                    }
                }
            }
            SweepExpiredReports();
        }

        // Only the trusted broker supplies approved occurrences. The existing pipe cannot submit a due time.
        public ScheduledScanStatus QueueScheduledScan(ScheduledScanApproval approval)
        {
            return SelectScheduledScan(approval, ScheduleAction.Queue);
        }

        public ScheduledScanStatus AdvanceScheduledScan(ScheduledScanApproval approval)
        {
            return SelectScheduledScan(approval, ScheduleAction.Advance);
        }

        public ScheduledScanStatus GetScheduledScanStatus(ScheduledScanApproval approval)
        {
            return SelectScheduledScan(approval, ScheduleAction.Observe);
        }

        public ScheduledScanStatus CancelScheduledScan(ScheduledScanApproval approval)
        {
            return SelectScheduledScan(approval, ScheduleAction.Cancel);
        }

        private CoordinatorRequest ScheduleRequest(ScheduledScanApproval approval, out Route route)
        {
            if (!routes.TryGetValue(approval.RouteId, out route) || route.IsCheckpoint)
                throw new ArgumentException("Select a registered ordinary read-only scan route.", "approval");
            return new CoordinatorRequest(approval.OccurrenceId, route.Id, route.OperatorSid, route.Intent,
                approval.DueUtc);
        }

        private ScheduledScanStatus ObserveOccurrence(ScheduledScanApproval approval, ScheduleAction action,
            CoordinatorRecord active, CoordinatorRequest request)
        {
            return active.Request.Matches(request) ? ScheduleProgress(approval,
                ObserveActive(action == ScheduleAction.Cancel), active.AdmittedUtc) :
                new ScheduledScanStatus(approval, "Conflict");
        }

        private ScheduledScanStatus SelectScheduledScan(ScheduledScanApproval approval, ScheduleAction action)
        {
            if (approval == null)
                throw new ArgumentNullException("approval");

            if (action == ScheduleAction.Observe || action == ScheduleAction.Cancel)
            {
                lock (controls)
                {
                    if (activeWork != null && journal.SchedulingEnabled &&
                        Reservation.Request.Id == approval.OccurrenceId)
                    {
                        Route registered;
                        return ObserveOccurrence(approval, action, Reservation, ScheduleRequest(approval, out registered));
                    }
                }
            }

            lock (gate)
            {
                if (closing || journal == null)
                    throw new InvalidOperationException("Start the approved coordinator before selecting an occurrence.");
                if (!journal.SchedulingEnabled)
                    throw new InvalidOperationException("Enable scheduling on the approved coordinator storage first.");

                Route route;
                var request = ScheduleRequest(approval, out route);
                bool updatesJournal = action == ScheduleAction.Queue || action == ScheduleAction.Advance;
                try
                {
                    var active = Reservation;
                    if (active != null && active.Request.Id == request.Id)
                        return ObserveOccurrence(approval, action, active, request);

                    CoordinatorRecord terminal;
                    if (!TryFindCompleted(request.Id, out terminal))
                        return new ScheduledScanStatus(approval, "Unresolved");
                    if (terminal != null)
                    {
                        if (!terminal.Request.Matches(request))
                            return new ScheduledScanStatus(approval, "Conflict");
                        return terminal.Skipped ? new ScheduledScanStatus(approval, "Skipped") :
                            ScheduleProgress(approval, CompletedProgress(terminal), terminal.AdmittedUtc);
                    }
                    if (faulted)
                        return new ScheduledScanStatus(approval, "Unavailable");

                    return SelectPendingSchedule(approval, route, request, action);
                }
                catch (Exception error)
                {
                    if (!IsJournalFailure(error))
                        throw;
                    if (updatesJournal)
                        faulted = true;
                    return new ScheduledScanStatus(approval, "Unresolved");
                }
            }
        }

        private ScheduledScanStatus SelectPendingSchedule(ScheduledScanApproval approval, Route route,
            CoordinatorRequest request, ScheduleAction action)
        {
            var pending = journal.ScheduledPending;
            bool readOnly = action == ScheduleAction.Observe || action == ScheduleAction.Cancel;
            if (pending != null && !pending.Request.Matches(request))
                return new ScheduledScanStatus(approval, pending.Request.Id == request.Id ? "Conflict" :
                    readOnly ? "Unknown" : "Busy");
            if (readOnly)
                return new ScheduledScanStatus(approval, pending == null ? "Unknown" : "Pending");
            if (pending == null && action != ScheduleAction.Queue)
                return new ScheduledScanStatus(approval, "Unknown");
            DateTimeOffset? now = ObserveScheduleClock(pending);
            if (!now.HasValue)
                return new ScheduledScanStatus(approval, "ClockUnverified");

            if (pending == null)
            {
                if (now.Value < approval.DueUtc)
                    return new ScheduledScanStatus(approval, "NotDue");
                if (!journal.CanQueueScheduled)
                    return new ScheduledScanStatus(approval, "Unavailable");
                journal.QueueScheduled(request, now.Value);
                pending = journal.ScheduledPending;
            }
            if (!journal.HasScheduledReceiptCapacity)
                return new ScheduledScanStatus(approval, "Unavailable");
            if (approval.IsExpired(now.Value))
            {
                journal.SkipExpiredSchedule(now.Value);
                return new ScheduledScanStatus(approval, "Skipped");
            }
            if (action != ScheduleAction.Advance || journal.Outstanding != null)
                return new ScheduledScanStatus(approval, "Pending");

            bool observedSlot = false;
            DateTimeOffset? slotAcquiredUtc = null;
            var progress = BeginRoute(route, request, () =>
            {
                observedSlot = true;
                slotAcquiredUtc = ObserveScheduleClock(pending);
                if (!slotAcquiredUtc.HasValue || approval.IsExpired(slotAcquiredUtc.Value))
                    throw new InvalidOperationException("The approved wait was unavailable before worker admission.");
                return slotAcquiredUtc;
            });
            if (observedSlot && !slotAcquiredUtc.HasValue)
                return new ScheduledScanStatus(approval, "ClockUnverified");
            if (slotAcquiredUtc.HasValue && approval.IsExpired(slotAcquiredUtc.Value))
            {
                journal.SkipExpiredSchedule(slotAcquiredUtc.Value);
                return new ScheduledScanStatus(approval, "Skipped");
            }
            var reservation = journal.Outstanding;
            return ScheduleProgress(approval, progress, reservation == null ? null : reservation.AdmittedUtc);
        }

        private DateTimeOffset? ObserveScheduleClock(CoordinatorRecord pending)
        {
            var now = scheduleClock();
            if (now.Offset != TimeSpan.Zero || now.UtcTicks <= 0 ||
                (lastScheduleClock.HasValue && now < lastScheduleClock.Value) ||
                (pending != null && now < pending.QueuedUtc.Value))
                return null;
            lastScheduleClock = now;
            return now;
        }

        private static ScheduledScanStatus ScheduleProgress(ScheduledScanApproval approval, CoordinatorProgress progress,
            DateTimeOffset? admittedUtc)
        {
            return new ScheduledScanStatus(approval, progress.Phase, progress, admittedUtc);
        }

        private void CloseListeners()
        {
            foreach (var listener in listeners)
                listener.Dispose();
            listeners.Clear();
        }

        private CatalogSummary LookupSummary(Guid request)
        {
            lock (controls)
            {
                if (closing || Retiring)
                    return null;
                if (pendingSummary != null && pendingSummary.RequestId == request)
                    return pendingSummary;
                return faulted ? null : summaries.Find(request);
            }
        }

        private CatalogSummary ReadSummary(Guid routeId, Guid request, string caller)
        {
            // The issuing broker owns immutable registrations until all listeners drain.
            Route route;
            if (operatorReader == null || request == Guid.Empty || !routes.TryGetValue(routeId, out route) ||
                !Approved(route, caller, "Summary"))
                return null;
            var issued = LookupSummary(request);
            if (issued == null || issued.RouteId != route.Id || !Approved(route, caller, "Disclose"))
                return null;
            // Authority can be delayed across retirement. Never fall through to a different answer.
            return Object.ReferenceEquals(issued, LookupSummary(request)) ? issued : null;
        }

        private async Task ServeAsync(NamedPipeServerStream listener)
        {
            while (!stopping.IsCancellationRequested)
            {
                bool accepted = false;
                bool report = false;
                try
                {
                    await listener.WaitForConnectionAsync(stopping.Token).ConfigureAwait(false);
                    accepted = true;
                    byte[] frame = await CoordinatorPipe.ReadFrame(listener, RequestLength, stopping.Token).ConfigureAwait(false);
                    string caller = CoordinatorPipe.GetClientSid(listener).Value;
                    if ((frame[0] == ForegroundPilot.ReportVersion || frame[0] == ForegroundPilot.ObjectReportVersion ||
                        frame[0] == ForegroundPilot.WholeReportVersion) &&
                        frame[1] == (byte)Command.Report)
                    {
                        // Charge one listener through the binding read, storage, output and peer close.
                        report = Interlocked.CompareExchange(ref readingReport, 1, 0) == 0;
                        if (!report)
                        {
                            if (frame[0] == ForegroundPilot.ReportVersion ||
                                Interlocked.CompareExchange(ref answeringReportBusy, 1, 0) != 0)
                                continue;
                            try
                            {
                                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping.Token))
                                {
                                    deadline.CancelAfter(3000);
                                    await ServeSavedReport(listener, frame, caller, false, deadline.Token).ConfigureAwait(false);
                                    await CoordinatorPipe.WaitForPeerClose(listener, deadline.Token).ConfigureAwait(false);
                                }
                            }
                            finally { Interlocked.Exchange(ref answeringReportBusy, 0); }
                            continue;
                        }
                        await ServeSavedReport(listener, frame, caller, true, stopping.Token).ConfigureAwait(false);
                    }
                    else if (frame[0] == 5 && frame[1] == (byte)Command.Edit)
                    {
                        var next = await CoordinatorPipe.ReadFrame(listener, 16, stopping.Token).ConfigureAwait(false);
                        byte reply = CoordinatorPipe.GetClientSid(listener).Value == caller
                            ? SelectRevision(caller, ParseGuid(frame, 2), ParseGuid(frame, 18), new Guid(next))
                            : (byte)0;
                        await CoordinatorPipe.WriteFrame(listener, new[] { reply }, stopping.Token).ConfigureAwait(false);
                    }
                    else if (pilotRoute != null && frame[0] == ForegroundPilot.Version && frame[1] == (byte)Command.Issue)
                    {
                        await ServeForeground(listener, frame, caller).ConfigureAwait(false);
                    }
                    else if (frame[0] == 2 && frame[1] == (byte)Command.Issue)
                    {
                        await IssueAsync(listener, frame, caller).ConfigureAwait(false);
                    }
                    else if (frame[0] == CatalogSummary.Version && frame[1] == (byte)Command.Summary)
                    {
                        var summary = ReadSummary(ParseGuid(frame, 2), ParseGuid(frame, 18), caller);
                        await CoordinatorPipe.WriteFrame(listener, CatalogSummary.Encode(summary), stopping.Token).ConfigureAwait(false);
                    }
                    else
                    {
                        var response = Dispatch(frame, caller);
                        var reply = response.ToFrame(frame[1] == (byte)Command.StatusWithCleanup);
                        await CoordinatorPipe.WriteFrame(listener, reply, stopping.Token).ConfigureAwait(false);
                    }

                    // Disconnect discards unread data. The client closes after consuming the response.
                    await CoordinatorPipe.WaitForPeerClose(listener, stopping.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // A stalled or detached client does not own the active scan.
                }
                catch (IOException)
                {
                    // A connection may end at any boundary, including after accepted dispatch.
                }
                catch (UnauthorizedAccessException)
                {
                    // No request is admitted without an authenticated account.
                }
                catch (ObjectDisposedException)
                {
                    if (stopping.IsCancellationRequested)
                        return;
                    throw;
                }
                finally
                {
                    if (report)
                        Interlocked.Exchange(ref readingReport, 0);
                    if (!stopping.IsCancellationRequested && accepted)
                    {
                        try { listener.Disconnect(); }
                        catch (ObjectDisposedException)
                        {
                            if (!stopping.IsCancellationRequested)
                                throw;
                        }
                    }
                }
            }
        }

        // Only this connection can confirm its offer. Neither lookup nor replay of an ID
        // can admit work, even after the batch containing that ID has been retired.
        private async Task IssueAsync(NamedPipeServerStream listener, byte[] frame, string caller)
        {
            // Routes are fixed from listener startup through the last connection's drain.
            Route selected = null;
            bool authorized = ParseGuid(frame, 18) == Guid.Empty &&
                routes.TryGetValue(ParseGuid(frame, 2), out selected) && Approved(selected, caller, "Offer");
            bool acquired = authorized && Interlocked.CompareExchange(ref issuing, 1, 0) == 0;
            try
            {
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping.Token))
                {
                    deadline.CancelAfter(CoordinatorPipe.TimeoutMilliseconds);
                    var reply = new byte[OfferLength];
                    reply[0] = 2;
                    Route route = null;
                    Guid generation = Guid.Empty;
                    Guid request = Guid.Empty;
                    var phase = authorized ? CoordinatorPhase.Busy : CoordinatorPhase.Denied;
                    if (acquired)
                        phase = PrepareOffer(ParseGuid(frame, 2), caller, out route, out generation, out request);
                    if (authorized && !Approved(selected, caller, "DiscloseOffer"))
                    {
                        phase = CoordinatorPhase.Denied;
                        request = Guid.Empty;
                    }
                    reply[1] = (byte)phase;
                    Buffer.BlockCopy(request.ToByteArray(), 0, reply, 2, 16);
                    await CoordinatorPipe.WriteFrame(listener, reply, deadline.Token).ConfigureAwait(false);
                    if (request == Guid.Empty)
                        return;

                    var answer = await CoordinatorPipe.ReadFrame(listener, RequestLength, deadline.Token).ConfigureAwait(false);
                    bool matches = answer[0] == 2 && answer[1] == (byte)Command.Confirm &&
                        ParseGuid(answer, 2) == route.Id && ParseGuid(answer, 18) == request &&
                        CoordinatorPipe.GetClientSid(listener).Value == caller &&
                        Approved(route, caller, "Confirm") && Approved(route, caller, "Admit");
                    deadline.Token.ThrowIfCancellationRequested();
                    var status = matches ? ConfirmOffer(route, request, caller, generation, deadline.Token) :
                        new CoordinatorProgress(CoordinatorPhase.Denied);
                    if (matches && !Approved(route, caller, "Disclose"))
                        status = new CoordinatorProgress(CoordinatorPhase.Denied);
                    await CoordinatorPipe.WriteFrame(listener, status.ToFrame(), stopping.Token).ConfigureAwait(false);
                }
            }
            finally
            {
                if (acquired)
                    Interlocked.Exchange(ref issuing, 0);
            }
        }

        private CoordinatorPhase PrepareOffer(Guid id, string caller, out Route route, out Guid generation,
            out Guid request, bool attached = false)
        {
            route = null;
            generation = Guid.Empty;
            request = Guid.Empty;
            if (!Monitor.TryEnter(gate))
                return attached ? CoordinatorPhase.Busy : CoordinatorPhase.Unavailable;
            try
            {
                if (closing || faulted)
                    return CoordinatorPhase.Unavailable;
                if (!CurrentEdition || !journal.IssuedRequests || !routes.TryGetValue(id, out route) || !route.Admits(caller))
                    return CoordinatorPhase.Denied;
                if (Reservation != null)
                    return CoordinatorPhase.Busy;
                if (Retiring)
                    return turnover.IsFaulted || turnover.IsCanceled ? CoordinatorPhase.Unavailable : CoordinatorPhase.Busy;
                if (!journal.HasReceiptCapacity)
                {
                    // Only this task owns the journal while it authenticates and retires a batch.
                    // No ID is offered. The operator must make a new request after capacity returns.
                    lock (controls)
                        turnover = Task.Run(new Action(() =>
                        {
                            MaintainReportStore(true);
                            journal.PrepareIssue();
                            lock (controls)
                                summaries.Advance();
                        }));
                    return CoordinatorPhase.Busy;
                }
                generation = journal.PrepareIssue();
                var fresh = Guid.NewGuid();
                if (generation == Guid.Empty || fresh == Guid.Empty || journal.FindCompleted(fresh) != null)
                    return CoordinatorPhase.Unavailable;
                request = fresh;
                return CoordinatorPhase.Unknown;
            }
            catch (Exception error)
            {
                if (!IsJournalFailure(error) && !(error is InvalidOperationException))
                    throw;
                faulted = true;
                return CoordinatorPhase.Unavailable;
            }
            finally
            {
                Monitor.Exit(gate);
            }
        }

        private CoordinatorProgress ConfirmOffer(Route route, Guid request, string caller, Guid generation,
            CancellationToken deadline, ForegroundSession session = null)
        {
            if (!Monitor.TryEnter(gate))
                return new CoordinatorProgress(CoordinatorPhase.Unavailable);
            try
            {
                Route current;
                if (closing || faulted || Retiring || !journal.IssuedRequests)
                    return new CoordinatorProgress(CoordinatorPhase.Unavailable);
                if (!routes.TryGetValue(route.Id, out current) || current != route || !route.Admits(caller) ||
                    !CurrentEdition)
                    return new CoordinatorProgress(CoordinatorPhase.Denied);
                if (Reservation != null)
                    return new CoordinatorProgress(CoordinatorPhase.Busy);
                return BeginRoute(route, new CoordinatorRequest(request, route.Id, caller, route.Intent), null, generation, deadline, session);
            }
            finally
            {
                Monitor.Exit(gate);
            }
        }

        private CoordinatorProgress Dispatch(byte[] frame, string caller)
        {
            var command = (Command)frame[1];
            var route = ParseGuid(frame, 2);
            var request = ParseGuid(frame, 18);
            if (frame[0] != 1 || request == Guid.Empty || command < Command.Start || command > Command.StatusWithCleanup ||
                ((command == Command.Start) != (route != Guid.Empty)))
                return new CoordinatorProgress(CoordinatorPhase.Denied);

            if (operatorReader != null)
                return command == Command.Start ? new CoordinatorProgress(CoordinatorPhase.Denied) :
                    RestrictedControl(request, caller, command == Command.Cancel);

            // Never queue another dispatch behind an unbounded receipt read. Only the
            // current, authenticated operation can answer from memory during contention.
            if (!Monitor.TryEnter(gate))
            {
                lock (controls)
                {
                    if (activeWork == null)
                        return new CoordinatorProgress(CoordinatorPhase.Unavailable);
                    return command == Command.Start ? Start(route, request, caller, false) :
                        Observe(request, caller, command == Command.Cancel, false);
                }
            }

            try
            {
                if (closing || Retiring)
                    return new CoordinatorProgress(CoordinatorPhase.Unavailable);
                return command == Command.Start ? Start(route, request, caller, true) :
                    Observe(request, caller, command == Command.Cancel, true);
            }
            catch (Exception error)
            {
                if (!IsJournalFailure(error))
                    throw;
                faulted = true;
                return new CoordinatorProgress(CoordinatorPhase.Unavailable);
            }
            finally
            {
                Monitor.Exit(gate);
            }
        }

        private CoordinatorProgress RestrictedControl(Guid id, string caller, bool cancel)
        {
            var unavailable = new CoordinatorProgress(CoordinatorPhase.Unavailable);
            var denied = new CoordinatorProgress(CoordinatorPhase.Denied);
            if (sharedRoute != null && !Approved(sharedRoute, caller, "Lookup"))
                return denied;
            CoordinatorRecord record;
            CoordinatorProgress response = null;
            bool completed = false;
            Task batch = null;
            lock (controls)
            {
                record = activeWork != null ? Reservation : null;
            }
            if (record == null || record.Request.Id != id)
            {
                if (!Monitor.TryEnter(gate))
                    return unavailable;
                try
                {
                    if (closing || Retiring)
                        return unavailable;
                    record = Reservation;
                    if (record != null && record.Request.Id == id)
                    {
                        if (activeWork == null)
                            response = new CoordinatorProgress(CoordinatorPhase.Unresolved, null);
                    }
                    else
                    {
                        if (!TryFindCompleted(id, out record))
                            return unavailable;
                        if (record == null)
                            return denied;
                        completed = true;
                        batch = turnover;
                        response = CompletedProgress(record);
                    }
                }
                catch (Exception error)
                {
                    if (!IsJournalFailure(error))
                        throw;
                    faulted = true;
                    return unavailable;
                }
                finally
                {
                    Monitor.Exit(gate);
                }
            }

            Route route;
            var request = record.Request;
            if (!routes.TryGetValue(request.Route, out route) || route.IsCheckpoint)
                return denied;
            CatalogApproval prior = null;
            if (!request.Matches(new CoordinatorRequest(id, route.Id,
                route.Shared ? request.OperatorSid : caller, route.Intent)))
            {
                // Never consult history for a reservation, cancellation or scheduled request.
                if (cancel || !completed || route != sharedRoute || request.Id != id || request.DueUtc.HasValue ||
                    profileHistory == null || !profileHistory.TryPrior(request.Intent, out prior))
                    return denied;
            }
            if (!Approved(route, caller, cancel ? "Cancel" : "Status", prior, cancellationControl: cancel))
                return denied;

            if (response == null)
            {
                // A delayed permission check must never act on the next occupant of the slot.
                lock (controls)
                {
                    if (activeWork == null || Reservation != record)
                        return unavailable;
                    response = ObserveActive(cancel);
                }
            }
            if (!Approved(route, caller, "Disclose", prior, cancellationControl: cancel))
                return denied;
            if (prior == null)
                return response;

            // A delayed grant cannot revive a retired batch or expose a live result.
            if (!Monitor.TryEnter(gate))
                return unavailable;
            try
            {
                if (closing || faulted || Retiring || turnover != batch || !CurrentEdition)
                    return unavailable;
                return new CoordinatorProgress(response.State, response.DirectoryReadAttempts, response.CancellationRequested);
            }
            finally
            {
                Monitor.Exit(gate);
            }
        }

        // A sharing violation on another receipt leaves its disposition unknown. Refuse
        // that lookup without disabling cancellation or settlement of the local worker.
        private bool TryFindCompleted(Guid requestId, out CoordinatorRecord receipt)
        {
            if (settling != null)
            {
                receipt = null;
                return false;
            }

            try
            {
                receipt = journal.FindCompleted(requestId);
                return true;
            }
            catch (IOException error)
            {
                const int ErrorSharingViolation = 32;
                var native = error.InnerException as Win32Exception;
                if (native == null || native.NativeErrorCode != ErrorSharingViolation ||
                    faulted || activeWork == null || journal.Outstanding == null ||
                    journal.Outstanding.Request.Id == requestId ||
                    (journal.ScheduledPending != null && journal.ScheduledPending.Request.Id == requestId))
                    throw;

                receipt = null;
                return false;
            }
        }

        private CoordinatorProgress Start(Guid routeId, Guid requestId, string caller, bool allowJournal)
        {
            Route route;
            if (!routes.TryGetValue(routeId, out route) || route.OperatorSid != caller)
                return new CoordinatorProgress(CoordinatorPhase.Denied);
            var request = new CoordinatorRequest(requestId, routeId, caller, route.Intent);
            var current = Reservation;
            if (current != null && current.Request.Id == requestId)
            {
                if (current.Request.OperatorSid != caller)
                    return new CoordinatorProgress(CoordinatorPhase.Busy);
                return current.Request.Matches(request) ? ObserveActive() : new CoordinatorProgress(CoordinatorPhase.Conflict);
            }

            if (!allowJournal || settling != null)
                return new CoordinatorProgress(CoordinatorPhase.Busy);

            CoordinatorRecord completed;
            if (!TryFindCompleted(requestId, out completed))
                return new CoordinatorProgress(CoordinatorPhase.Unavailable);
            if (completed != null)
            {
                if (completed.Request.OperatorSid != caller)
                    return new CoordinatorProgress(CoordinatorPhase.Denied);
                return completed.Request.Matches(request) ? CompletedProgress(completed) :
                    new CoordinatorProgress(CoordinatorPhase.Conflict);
            }
            if (current != null)
                return new CoordinatorProgress(CoordinatorPhase.Busy);
            if (faulted)
                return new CoordinatorProgress(CoordinatorPhase.Unavailable);
            if (journal.IssuedRequests)
                return new CoordinatorProgress(CoordinatorPhase.Unknown);
            if (journal.ScheduledPending != null)
            {
                var pending = journal.ScheduledPending;
                if (pending.Request.Id == requestId)
                    return new CoordinatorProgress(CoordinatorPhase.Conflict);
                if (!journal.HasScheduledReceiptCapacity)
                    return new CoordinatorProgress(CoordinatorPhase.Unavailable);
                var now = ObserveScheduleClock(pending);
                if (!now.HasValue || now.Value < pending.Request.DueUtc.Value.Add(ScheduledScanApproval.WaitLimit))
                    return new CoordinatorProgress(CoordinatorPhase.Busy);
                journal.SkipExpiredSchedule(now.Value);
            }
            if (!journal.HasReceiptCapacity)
                return new CoordinatorProgress(CoordinatorPhase.Unavailable);

            return BeginRoute(route, request);
        }

        private CoordinatorProgress BeginRoute(Route route, CoordinatorRequest request,
            Func<DateTimeOffset?> observeSlotAcquisition = null, Guid? generation = null,
            CancellationToken deadline = default(CancellationToken), ForegroundSession session = null)
        {
            CheckpointDirectory heldStore;
            try
            {
                heldStore = route.OpenStorage();
            }
            catch (IOException)
            {
                return new CoordinatorProgress(CoordinatorPhase.Unavailable);
            }
            catch (UnauthorizedAccessException)
            {
                return new CoordinatorProgress(CoordinatorPhase.Unavailable);
            }

            bool reservationAttempted = false;
            try
            {
                // Reservation and engine startup may have stalled after the confirmation.
                // Recheck the same authenticated route in the worker, outside both coordinator locks.
                Action prepare = null;
                if (session != null && session.Save)
                    prepare = () =>
                    {
                        if (!session.PrepareReport(() => SelectReport(session, route, request)))
                            throw new UnauthorizedAccessException("Report selection could not be confirmed.");
                    };
                Action beforeExecution = null;
                if (operatorReader != null)
                    beforeExecution = () =>
                    {
                        bool allowed = session != null && session.Shared
                            ? session.CanDispatch(() => Approved(route, request.OperatorSid, "Dispatch"))
                            : Approved(route, request.OperatorSid, "Dispatch") && (session == null || !session.Detached);
                        if (!allowed)
                            throw new UnauthorizedAccessException("The operator approval is no longer current.");
                    };
                // Reserve after local admission checks and before the worker can dispatch.
                var admitted = route.Begin(heldStore, () => RecordSlotAdmission(observeSlotAcquisition, admittedUtc =>
                {
                    // Once reservation starts, the saved ID owns any uncertain reply.
                    if (!CurrentEdition || deadline.IsCancellationRequested ||
                        (session != null && (session.Expired || session.Detached)))
                        throw new InvalidOperationException("The coordinator offer expired before admission.");
                    reservationAttempted = true;
                    if (generation.HasValue)
                        journal.ReserveIssued(request, generation.Value);
                    else
                        journal.Reserve(request, admittedUtc);
                }), beforeExecution, prepare);
                heldStore = null;
                if (session != null)
                {
                    if (session.Save)
                        admitted.Saving = session;
                    session.Attach(admitted.Operation);
                }
                lock (controls)
                    activeWork = admitted;
                activeWork.Operation.Completion.ContinueWith(WorkerEnded, CancellationToken.None,
                    TaskContinuationOptions.None, TaskScheduler.Default);
                return ObserveActive();
            }
            catch (Exception error)
            {
                if (!IsJournalFailure(error) && !(error is InvalidOperationException) && !(error is ArgumentException))
                    throw;
                if (!reservationAttempted && session != null && session.Shared && session.Expired)
                    return new CoordinatorProgress(CoordinatorPhase.Busy);
                if (!reservationAttempted)
                    return new CoordinatorProgress(CoordinatorPhase.Unavailable);
                faulted = true;
                return new CoordinatorProgress(CoordinatorPhase.Unresolved, null);
            }
            finally
            {
                if (heldStore != null)
                    heldStore.Dispose();
            }
        }

        private static void RecordSlotAdmission(Func<DateTimeOffset?> observeSlotAcquisition,
            Action<DateTimeOffset?> reserve)
        {
            // ScanWorker invokes this after it takes its local slot and before it can launch the task.
            // Outstanding work can continue after the wait deadline once that slot is acquired.
            DateTimeOffset? admittedUtc = observeSlotAcquisition == null ? null : observeSlotAcquisition();
            reserve(admittedUtc);
        }

        private CoordinatorProgress Observe(Guid requestId, string caller, bool cancel, bool allowJournal)
        {
            var current = Reservation;
            if (current != null && current.Request.Id == requestId && current.Request.OperatorSid == caller)
            {
                if (current.Request.DueUtc.HasValue)
                {
                    // The ordinary pipe must not distinguish a scheduled ID from any unrelated lookup.
                    return new CoordinatorProgress(allowJournal && settling == null ?
                        CoordinatorPhase.Unknown : CoordinatorPhase.Unavailable);
                }
                return ObserveActive(cancel);
            }

            CoordinatorRecord receipt;
            if (!allowJournal || !TryFindCompleted(requestId, out receipt))
                return new CoordinatorProgress(CoordinatorPhase.Unavailable);
            return receipt == null || receipt.Request.OperatorSid != caller || receipt.Request.DueUtc.HasValue ?
                new CoordinatorProgress(CoordinatorPhase.Unknown) : CompletedProgress(receipt);
        }

        private CoordinatorProgress ObserveActive(bool cancel = false)
        {
            if (activeWork == null)
                return new CoordinatorProgress(CoordinatorPhase.Unresolved, null);
            if (cancel)
                activeWork.Operation.RequestCancellation();

            // The matched worker still owns cancellation and its result while journal settlement is uncertain.
            return CoordinatorProgress.Observe(activeWork.Operation.Snapshot(), false, faulted);
        }

        private CoordinatorProgress CompletedProgress(CoordinatorRecord record)
        {
            var progress = record.Progress;
            return new CoordinatorProgress(progress.State, progress.DirectoryReadAttempts, progress.CancellationRequested,
                lastResultId == record.Request.Id && (lastScan != null || lastCatalog != null || lastCheckpoint != null));
        }

        // Only the opted-in capture holds this binding, and only during encoding.
        internal sealed class IssuedCatalog
        {
            internal readonly CatalogResult Result;
            internal readonly CatalogSummary Summary;
            internal readonly Guid OperationId, Revision;
            internal readonly DateTimeOffset CompletedAt;
            internal readonly string OperatorSid, ReaderSid, BrokerSid, Intent, Audience;

            internal IssuedCatalog(CatalogResult result, ScanOperation operation, CoordinatorRequest request,
                ScanCoordinator broker, CatalogSummary summary, bool publish)
            {
                Audience = publish ? CatalogPublication.Audience : "BrokerOnly";
                Result = result;
                OperationId = operation.Id;
                CompletedAt = operation.CatalogCompletedAt;
                Summary = summary;
                // A later profile edit cannot relabel the admitted operation.
                Revision = broker.operatorRevision;
                OperatorSid = request.OperatorSid;
                ReaderSid = broker.sharedRoute == null ? null : broker.sharedRoute.ReaderSid;
                BrokerSid = broker.brokerSid;
                Intent = Convert.ToBase64String(request.Intent);
            }
        }

        private void WorkerEnded(Task completion)
        {
            Work work;
            ScanProgress snapshot;
            lock (gate)
            {
                work = activeWork;
                if (closing || faulted || settling != null || work == null || work.Operation.Completion != completion)
                    return;

                snapshot = work.Operation.Snapshot();
                // NotificationFailed is a completed callback with a fault, never a detached reader.
                bool notified = work.Operation.Owner is CatalogProfile && snapshot.CancellationRequested &&
                    snapshot.Phase == "Cancelled" && snapshot.CleanupState == "NotificationFailed";
                if (!snapshot.Settled || snapshot.ReadOutstanding || (snapshot.CleanupState != "Complete" && !notified))
                    return;

                // Only this continuation owns the journal until it publishes settlement.
                lock (controls)
                    settling = journal.Outstanding;
            }

            try
            {
                var scan = work.Checkpoint == null ? work.Operation.GetAvailableResult() : null;
                var catalog = work.Operation.GetAvailableCatalogResult();
                var summary = catalog != null && snapshot.Phase == "Completed"
                    ? CatalogSummary.Capture(settling.Request.Route, settling.Request.Id, catalog) : null;
                // Publishing counts cannot imply that the terminal journal write has settled.
                if (summary != null)
                {
                    lock (controls)
                        pendingSummary = summary;
                }
                // The worker still owns the slot. Recording cannot change its business result.
                var selected = work.Saving;
                bool capture = summary != null && recordingRoute != null && recordingRoute.Id == summary.RouteId;
                var issued = summary != null && (capture || selected != null) ?
                    new IssuedCatalog(catalog, work.Operation, settling.Request, this, summary, selected != null) : null;
                var recording = issued == null ? null : RecordSelected(issued, capture ? recordingRoute : sharedRoute,
                    capture ? recordingBudget : RecordedReport.Maximum);
                if (selected != null)
                    FinishReport(selected, recording, issued);
                var progress = work.Checkpoint == null ? null : work.Checkpoint.LastCommittedProgress;
                work.Dispose();
                journal.Complete(CoordinatorProgress.Observe(snapshot, true));
                if (selected != null && selected.SaveOutcome == "Published")
                    ConfirmReportSettlement(selected);

                lock (gate)
                lock (controls)
                {
                    if (summary != null)
                    {
                        summaries.Add(summary);
                        pendingSummary = null;
                    }
                    lastResultId = settling.Request.Id;
                    lastScan = scan;
                    lastCatalog = catalog;
                    lastRecording = capture ? recording : null;
                    lastCatalogProgress = work.Operation.Owner is CatalogProfile ? snapshot : null;
                    lastCheckpoint = progress;
                    activeWork = null;
                    settling = null;
                }
            }
            catch (Exception error)
            {
                lock (gate)
                lock (controls)
                {
                    // An uncertain write keeps the worker charged and its issued result available.
                    faulted = true;
                    settling = null;
                }
                if (!IsJournalFailure(error) && !(error is InvalidOperationException))
                    throw;
            }
        }

        private static bool IsJournalFailure(Exception error)
        {
            return error is IOException || error is UnauthorizedAccessException ||
                error is CryptographicException || error is InvalidDataException;
        }

        public ScanResult GetScanResult(Guid requestId)
        {
            lock (controls)
            {
                if (activeWork != null && activeWork.Checkpoint == null && Reservation.Request.Id == requestId)
                    return activeWork.Operation.GetAvailableResult();
                return lastResultId == requestId ? lastScan : null;
            }
        }

        // Only the trusted broker owns these objects. No pipe frame grants access to them.
        public CatalogResult GetCatalogResult(Guid requestId)
        {
            lock (controls)
            {
                if (activeWork != null && Reservation.Request.Id == requestId)
                    return activeWork.Operation.GetAvailableCatalogResult();
                return lastResultId == requestId ? lastCatalog : null;
            }
        }

        public ScanProgress GetCatalogProgress(Guid requestId)
        {
            lock (controls)
            {
                if (activeWork != null && Reservation.Request.Id == requestId)
                    return activeWork.Operation.Owner is CatalogProfile ? activeWork.Operation.Snapshot() : null;
                return lastResultId == requestId ? lastCatalogProgress : null;
            }
        }

        public CheckpointScanProgress GetCheckpointProgress(Guid requestId)
        {
            lock (controls)
            {
                if (activeWork != null && activeWork.Checkpoint != null && Reservation.Request.Id == requestId)
                    return activeWork.Checkpoint.LastCommittedProgress;
                return lastResultId == requestId ? lastCheckpoint : null;
            }
        }

        public void Dispose()
        {
            var elapsed = Stopwatch.StartNew();
            var budget = TimeSpan.FromSeconds(6);
            const string timeout = "The coordinator listener did not stop within its shutdown budget.";
            Task drain;
            if (!Monitor.TryEnter(gate, budget))
                throw new InvalidOperationException(timeout);
            try
            {
                if (activeWork != null)
                    throw new InvalidOperationException("The coordinator still owns unsettled work.");
                if (shutdown == null)
                {
                    closing = true;
                    shutdown = Task.Run(new Func<Task>(DrainAsync));
                }
                drain = shutdown;
            }
            finally
            {
                Monitor.Exit(gate);
            }

            // Timing out stops this wait only. Repeated disposals join the single owner of shutdown.
            var remaining = budget - elapsed.Elapsed;
            try
            {
                if (!drain.Wait(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero))
                    throw new InvalidOperationException(timeout);
            }
            catch (AggregateException)
            {
                drain.GetAwaiter().GetResult();
            }
        }

        private async Task DrainAsync()
        {
            stopping.Cancel();
            CloseListeners();
            var listener = server;
            if (listener != null)
            {
                // Observe a listener fault after the journal and route resources have drained.
                await Task.WhenAny(listener).ConfigureAwait(false);
            }

            if (turnover != null)
                await Task.WhenAny(turnover).ConfigureAwait(false);
            if (approvals != null)
                await approvals.Drain().ConfigureAwait(false);
            var fault = listener == null ? null : listener.Exception;
            var retirementFault = turnover == null ? null : turnover.Exception;
            if (journal != null)
                journal.Dispose();
            foreach (var route in routes.Values)
                route.Dispose();
            if (listener != null)
                listener.Dispose();
            reportWake.Dispose();
            stopping.Dispose();
            if (fault != null)
                throw new IOException("The coordinator listener ended unexpectedly.", fault);
            if (retirementFault != null)
                throw new IOException("The coordinator could not retire its completed request batch.", retirementFault);
        }

        internal static Guid ParseGuid(byte[] frame, int offset)
        {
            var bytes = new byte[16];
            Buffer.BlockCopy(frame, offset, bytes, 0, bytes.Length);
            return new Guid(bytes);
        }

        private sealed class Work : IDisposable
        {
            internal readonly ScanOperation Operation;
            internal ForegroundSession Saving;
            internal readonly CheckpointScanOperation Checkpoint;
            private readonly CheckpointDirectory heldStore;

            internal Work(ScanOperation operation, CheckpointScanOperation checkpoint = null, CheckpointDirectory heldStore = null)
            {
                Operation = operation;
                Checkpoint = checkpoint;
                this.heldStore = heldStore;
            }

            public void Dispose()
            {
                Operation.Dispose();
                if (heldStore != null)
                    heldStore.Dispose();
            }
        }

        internal static byte[] FingerprintDomainPlan(Plan plan)
        {
            return Route.FingerprintDomainPlan(plan);
        }

        private sealed class Route : IDisposable
        {
            internal readonly Guid Id;
            internal readonly string OperatorSid;
            internal byte[] Intent { get; private set; }
            private readonly Operations assessment;
            private readonly CatalogProfile catalog;
            internal readonly string ReaderSid;
            internal readonly string[] Operators;
            internal bool Shared { get { return ReaderSid != null; } }

            internal bool Admits(string caller)
            {
                return Shared ? Array.IndexOf(Operators, caller) >= 0 : OperatorSid == caller;
            }

            private readonly Plan plan;
            private readonly CheckpointScanPlan checkpoint;
            private readonly Guid checkpointRequestId;
            private readonly CheckpointProfile storage;
            private readonly bool resume;
            private readonly string storeId;
            private readonly PSCredential credential;
            internal bool IsCheckpoint { get { return checkpoint != null; } }
            internal CatalogPlan PilotPlan { get { return catalog == null ? null : catalog.Plan(); } }

            private Route(Guid id, string operatorSid)
            {
                if (id == Guid.Empty)
                    throw new ArgumentException("Select a nonempty approved coordinator route.", "id");
                var sid = new SecurityIdentifier(operatorSid);
                if (sid.AccountDomainSid == null || sid.IsWellKnown(WellKnownSidType.AnonymousSid))
                    throw new ArgumentException("Select an explicit Windows operator account SID.", "operatorSid");
                Id = id;
                OperatorSid = sid.Value;
            }

            internal Route(Guid id, string[] operatorSids, string readerSid, CatalogProfile catalog, byte[] intent)
            {
                if (id == Guid.Empty || operatorSids == null || operatorSids.Length == 0 ||
                    operatorSids.Length > MaximumRoutes)
                    throw new ArgumentException("Select a shared route and a bounded set of operator accounts.");
                Id = id;
                this.catalog = catalog;
                Intent = intent;
                ReaderSid = RequireAccount(readerSid);
                Operators = (string[])operatorSids.Clone();
                var distinct = new HashSet<string>(StringComparer.Ordinal);
                foreach (var sid in Operators)
                    if (!distinct.Add(RequireAccount(sid)) || sid == ReaderSid)
                        throw new ArgumentException("Select distinct operator accounts separate from the reader.");
            }

            private static string RequireAccount(string value)
            {
                var sid = new SecurityIdentifier(value);
                if (sid.AccountDomainSid == null || !sid.IsAccountSid() || sid.Value != value)
                    throw new ArgumentException("Select a canonical Windows account SID.");
                return value;
            }

            internal Route(Guid id, string operatorSid, CatalogProfile catalog, byte[] intent) : this(id, operatorSid)
            {
                this.catalog = catalog;
                Intent = intent;
            }

            internal Route(Guid id, string operatorSid, Operations assessment, Plan plan,
                CheckpointScanPlan checkpoint, Guid checkpointRequestId, CheckpointProfile storage,
                bool resume, PSCredential credential) : this(id, operatorSid)
            {
                this.assessment = assessment;
                this.plan = plan;
                this.checkpoint = checkpoint;
                this.checkpointRequestId = checkpointRequestId;
                this.storage = storage;
                this.resume = resume;
                if (storage != null)
                {
                    using (var selected = storage.Open())
                        storeId = selected.StoreId;
                }
                Intent = Fingerprint();
                SecureString copied = credential.Password.Copy();
                try
                {
                    copied.MakeReadOnly();
                    this.credential = new PSCredential(credential.UserName, copied);
                }
                catch
                {
                    copied.Dispose();
                    throw;
                }
            }

            internal CheckpointDirectory OpenStorage()
            {
                if (storage == null)
                    return null;
                var held = storage.Open();
                if (held.StoreId == storeId)
                    return held;
                held.Dispose();
                throw new UnauthorizedAccessException("The coordinator checkpoint store identity changed.");
            }

            internal void BindRevision(Guid revision)
            {
                // Persist the authority revision in the existing receipt digest. Restored content
                // or a legacy owner-only receipt cannot silently become a current authorization.
                Intent = WithRevision(revision, Intent);
            }

            private byte[] Fingerprint()
            {
                if (plan != null && plan.Domain != null)
                    return FingerprintDomainPlan(plan);

                using (var input = new MemoryStream())
                using (var writer = new BinaryWriter(input))
                {
                    writer.Write("ADAnalyzer.CoordinatorRoute.v1");
                    writer.Write(checkpoint != null);
                    if (checkpoint == null)
                    {
                        writer.Write(CheckpointStore.Fingerprint(plan));
                        writer.Write((plan.OriginalSubjectGuid ?? Guid.Empty).ToByteArray());
                    }
                    else
                    {
                        writer.Write(CheckpointSession.Fingerprint(checkpoint));
                        writer.Write(checkpointRequestId.ToByteArray());
                        writer.Write(resume);
                        writer.Write(storeId);
                        for (int index = 0; index < 2; index++)
                        {
                            var window = checkpoint.Approval(index).Window;
                            writer.Write(window.Earliest.UtcTicks);
                            writer.Write(window.Latest.UtcTicks);
                        }
                    }
                    using (var hash = SHA256.Create())
                        return hash.ComputeHash(input.GetBuffer(), 0, (int)input.Length);
                }
            }

            internal static byte[] FingerprintDomainPlan(Plan domainPlan)
            {
                var profile = domainPlan.Profile;
                var domain = domainPlan.Domain;
                using (var input = new MemoryStream())
                {
                    using (var writer = new BinaryWriter(input, new UTF8Encoding(false, true), true))
                    {
                        // Preserve the exact bytes of previously admitted implicit Domain requests.
                        var families = domain.ExplicitFamilies;
                        if (domain.Population != null)
                        {
                            writer.Write("ADAnalyzer.CoordinatorRoute.Domain.Population.v1");
                            writer.Write(domain.Population.AuthorityId);
                        }
                        else
                        {
                            writer.Write(families == null
                                ? "ADAnalyzer.CoordinatorRoute.Domain.v1"
                                : "ADAnalyzer.CoordinatorRoute.Domain.Families.v1");
                        }
                        writer.Write(profile.ProfileId);
                        WriteOptionalText(writer, profile.CheckId);
                        WriteOptionalText(writer, profile.RuleId);
                        writer.Write(profile.DirectoryAuthority);
                        writer.Write(profile.NamingContext);
                        writer.Write(profile.SourceId);
                        writer.Write(profile.Server);
                        writer.Write(profile.ReaderViewId);
                        writer.Write(profile.ReaderIdentity);
                        writer.Write(profile.ScopeId);
                        writer.Write(profile.SearchBase);
                        writer.Write(profile.AllowPasswordNeverExpires);
                        writer.Write(domain.PageSize);
                        writer.Write(domain.MaximumPages);
                        writer.Write(domain.MaximumRows);
                        if (domain.UsesAutomaticPaging())
                            writer.Write("ADAnalyzer.AutomaticPaging.v1");
                        writer.Write(domain.Checks.Count);
                        foreach (var check in domain.Checks)
                        {
                            writer.Write(check.CheckId);
                            writer.Write(check.RuleId);
                            writer.Write(check.AllowPasswordNeverExpires);
                            if (check.GetGroupGuid().HasValue)
                                WriteOptionalGuid(writer, check.GetGroupGuid());
                            if (families != null)
                                writer.Write(check.ObjectFamily);
                        }

                        var declared = domain.GetDeclaredChecks();
                        if (declared.Count != 0 && declared[0].DefinitionVersion != 0)
                        {
                            writer.Write(declared[0].Check.Catalog == null ? "ADAnalyzer.DomainDefinitions.v1" :
                                "ADAnalyzer.DomainCatalogDefinitions.v1");
                            writer.Write(declared.Count);
                            foreach (var definition in declared)
                            {
                                if (definition.Check.Catalog != null)
                                    writer.Write(definition.Check.Catalog.Descriptor);
                                writer.Write(definition.DefinitionVersion);
                                writer.Write(definition.CheckId);
                                writer.Write(definition.RuleId);
                                writer.Write(definition.Enabled);
                                writer.Write(definition.Family);
                                writer.Write(definition.AppliesTo);
                                writer.Write(definition.Operator);
                                writer.Write(definition.Unit);
                                if (definition.Expected is Guid)
                                    writer.Write(((Guid)definition.Expected).ToByteArray());
                                else
                                    writer.Write((bool)definition.Expected);
                                writer.Write(definition.Severity);
                                writer.Write(definition.Guidance);
                            }
                        }

                        // Leave the exact pre-limits fingerprint unchanged for existing approvals.
                        var limits = domain.GetLimits();
                        if (limits != null)
                        {
                            writer.Write("ADAnalyzer.DomainLimits.v1");
                            writer.Write(limits.DeadlineMilliseconds.GetValueOrDefault());
                            writer.Write(limits.MaximumProviderAttempts.GetValueOrDefault());
                            writer.Write(limits.MaximumAllocationBytes.GetValueOrDefault());
                        }
                        WriteOptionalGuid(writer, domainPlan.SubjectGuid);
                        WriteOptionalGuid(writer, domainPlan.OriginalSubjectGuid);
                        writer.Write(domainPlan.AuthorizedRead);
                        writer.Write(domainPlan.EvidenceBoundary);
                        WriteDomainRequest(writer, domainPlan.IdentityRequest);
                        if (families == null)
                            WriteDomainRequest(writer, domainPlan.UserRequest);
                        else
                        {
                            writer.Write(families.Count);
                            for (int index = 0; index < families.Count; index++)
                            {
                                writer.Write(families[index]);
                                WriteDomainRequest(writer, domainPlan.DomainRequests[index]);
                            }
                        }
                    }

                    using (var hash = SHA256.Create())
                        return hash.ComputeHash(input.GetBuffer(), 0, (int)input.Length);
                }
            }

            private static void WriteDomainRequest(BinaryWriter writer, DirectoryRequest request)
            {
                writer.Write(request.Operation);
                writer.Write(request.DirectoryAuthority);
                writer.Write(request.SourceId);
                writer.Write(request.Server);
                writer.Write(request.ReaderViewId);
                writer.Write(request.ReaderIdentity);
                WriteOptionalText(writer, request.ScopeId);
                WriteOptionalText(writer, request.SearchBase);
                WriteOptionalText(writer, request.SearchScope);
                WriteOptionalText(writer, request.PopulationFilter);
                writer.Write(request.PageSize);
                WriteOptionalText(writer, request.ContinuationToken);
                writer.Write(request.Properties.Count);
                foreach (var property in request.Properties)
                    writer.Write(property);
            }

            private static void WriteOptionalText(BinaryWriter writer, string value)
            {
                writer.Write(value != null);
                if (value != null)
                    writer.Write(value);
            }

            private static void WriteOptionalGuid(BinaryWriter writer, Guid? value)
            {
                writer.Write(value.HasValue);
                if (value.HasValue)
                    writer.Write(value.Value.ToByteArray());
            }

            internal Work Begin(CheckpointDirectory heldStore, Action beforeDispatch, Action beforeExecution, Action prepare)
            {
                if (catalog != null)
                    return new Work(ScanWorker.StartCatalog(catalog, false, beforeDispatch, beforeExecution, prepare));
                if (checkpoint == null)
                    return new Work(assessment.StartScan(plan, credential, "Start", beforeDispatch, beforeExecution));
                var operation = assessment.RunCheckpointStep(checkpoint, checkpointRequestId, storage, credential,
                    resume, beforeDispatch);
                return new Work(operation.Operation, operation, heldStore);
            }

            public void Dispose()
            {
                if (credential != null)
                    credential.Password.Dispose();
            }
        }
    }

    public sealed class ScanCoordinatorClient
    {
        private readonly SecurityIdentifier owner;

        public ScanCoordinatorClient(string expectedCoordinatorSid)
        {
            owner = new SecurityIdentifier(expectedCoordinatorSid);
        }

        public CoordinatorProgress Start(Guid route, Guid request)
        {
            return Send(Command.Start, route, request);
        }

        // A lost reply is not a refusal. Reconcile the broker's protected selection before retrying.
        public string SelectProfileRevision(Guid route, Guid expected, Guid proposed)
        {
            if (route == Guid.Empty || expected == Guid.Empty || proposed == Guid.Empty || expected == proposed)
                throw new ArgumentException("Select a route and two different profile revisions.");
            using (var pipe = CoordinatorPipe.Connect(owner))
            {
                var frame = new byte[ScanCoordinator.RequestLength + 16];
                frame[0] = 5;
                frame[1] = (byte)Command.Edit;
                route.ToByteArray().CopyTo(frame, 2);
                expected.ToByteArray().CopyTo(frame, 18);
                proposed.ToByteArray().CopyTo(frame, ScanCoordinator.RequestLength);
                CoordinatorPipe.WriteFrame(pipe, frame, CancellationToken.None).GetAwaiter().GetResult();
                var reply = CoordinatorPipe.ReadFrame(pipe, 1, CancellationToken.None).GetAwaiter().GetResult();
                return reply[0] == 1 ? "Selected" : reply[0] == 0 ? "Refused" : "Uncertain";
            }
        }

        // Retain the ID before confirming. If the final reply is lost, query Status with
        // that exact ID. Disconnection or timeout never causes an automatic second send.
        public CoordinatorProgress StartNew(Guid route, Action<Guid> recordId)
        {
            if (route == Guid.Empty || recordId == null)
                throw new ArgumentException("Select an approved route and retain the request ID before dispatch.");
            using (var pipe = CoordinatorPipe.Connect(owner))
            {
                var frame = new byte[ScanCoordinator.RequestLength];
                frame[0] = 2;
                frame[1] = (byte)Command.Issue;
                Buffer.BlockCopy(route.ToByteArray(), 0, frame, 2, 16);
                CoordinatorPipe.WriteFrame(pipe, frame, CancellationToken.None).GetAwaiter().GetResult();
                var offer = CoordinatorPipe.ReadFrame(pipe, ScanCoordinator.OfferLength,
                    CancellationToken.None).GetAwaiter().GetResult();
                var phase = (CoordinatorPhase)offer[1];
                var id = ScanCoordinator.ParseGuid(offer, 2);
                if (offer[0] != 2 || (id == Guid.Empty ?
                    phase != CoordinatorPhase.Busy && phase != CoordinatorPhase.Unavailable && phase != CoordinatorPhase.Denied :
                    phase != CoordinatorPhase.Unknown))
                    throw new InvalidDataException("The coordinator offer is invalid.");
                if (id == Guid.Empty)
                    return new CoordinatorProgress(phase);

                recordId(id);
                frame[1] = (byte)Command.Confirm;
                Buffer.BlockCopy(id.ToByteArray(), 0, frame, 18, 16);
                CoordinatorPipe.WriteFrame(pipe, frame, CancellationToken.None).GetAwaiter().GetResult();
                var result = CoordinatorPipe.ReadFrame(pipe, CoordinatorProgress.FrameLength,
                    CancellationToken.None).GetAwaiter().GetResult();
                return CoordinatorProgress.FromFrame(result);
            }
        }

        public CoordinatorProgress Status(Guid request)
        {
            return Send(Command.Status, Guid.Empty, request);
        }

        // A null response supplies no answer. It does not establish that a scan never started.
        public CatalogSummary ReadSummary(Guid route, Guid request)
        {
            if (route == Guid.Empty || request == Guid.Empty)
                throw new ArgumentException("Select an approved route and a nonempty coordinator request.");
            using (var pipe = CoordinatorPipe.Connect(owner))
            {
                var frame = new byte[ScanCoordinator.RequestLength];
                frame[0] = CatalogSummary.Version;
                frame[1] = (byte)Command.Summary;
                Buffer.BlockCopy(route.ToByteArray(), 0, frame, 2, 16);
                Buffer.BlockCopy(request.ToByteArray(), 0, frame, 18, 16);
                CoordinatorPipe.WriteFrame(pipe, frame, CancellationToken.None).GetAwaiter().GetResult();
                var answer = CoordinatorPipe.ReadFrame(pipe, CatalogSummary.FrameLength,
                    CancellationToken.None).GetAwaiter().GetResult();
                return CatalogSummary.Decode(answer, route, request);
            }
        }

        public CoordinatorProgress StatusWithCleanup(Guid request)
        {
            return Send(Command.StatusWithCleanup, Guid.Empty, request);
        }

        private CoordinatorProgress Send(Command command, Guid route, Guid request)
        {
            return CoordinatorPipe.Send(owner, command, route, request);
        }

        public CoordinatorProgress Cancel(Guid request)
        {
            return Send(Command.Cancel, Guid.Empty, request);
        }
    }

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

        private async Task ServeSavedReport(NamedPipeServerStream pipe, byte[] frame, string caller,
            bool ownsTransfer, CancellationToken token)
        {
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

                if (!ownsTransfer)
                {
                    // Disclose only route contention, never whether this report or object exists.
                    if (reportStore == null || route != reportApproval.Route ||
                        !MayReadReport(caller, reportApproval, "ReportLookup", token) ||
                        CoordinatorPipe.GetClientSid(pipe).Value != caller)
                        throw new UnauthorizedAccessException();
                    complete = true;
                    await ForegroundPilot.Send(pipe, ForegroundPilot.ReportDenied,
                        ForegroundPilot.ReportBusyText, token).ConfigureAwait(false);
                    return;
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
            // The single admitted reader can block on storage. Keep the pool available
            // for validation heartbeats, acknowledgments and other clients' controls.
            var opening = Task.Factory.StartNew(() => OpenReportSelection(route, request, caller, family, subject),
                CancellationToken.None, TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach,
                TaskScheduler.Default);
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
        internal static string Token(string value)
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

    internal sealed class CoordinatorRequest
    {
        internal readonly Guid Id;
        internal readonly Guid Route;
        internal readonly string OperatorSid;
        internal readonly byte[] Intent;
        internal readonly DateTimeOffset? DueUtc;

        internal CoordinatorRequest(Guid id, Guid route, string operatorSid, byte[] intent)
            : this(id, route, operatorSid, intent, null)
        {
        }

        internal CoordinatorRequest(Guid id, Guid route, string operatorSid, byte[] intent, DateTimeOffset? dueUtc)
        {
            Id = id;
            Route = route;
            OperatorSid = operatorSid;
            Intent = intent;
            DueUtc = dueUtc;
        }

        internal bool Matches(CoordinatorRequest other)
        {
            return Id == other.Id && Route == other.Route && OperatorSid == other.OperatorSid && DueUtc == other.DueUtc &&
                StructuralComparisons.StructuralEqualityComparer.Equals(Intent, other.Intent);
        }
    }

    internal sealed class CoordinatorRecord
    {
        internal readonly CoordinatorRequest Request;
        internal readonly CoordinatorProgress Progress;
        internal readonly DateTimeOffset? QueuedUtc;
        internal readonly DateTimeOffset? AdmittedUtc;
        internal readonly bool Skipped;

        internal CoordinatorRecord(CoordinatorRequest request, CoordinatorProgress progress,
            DateTimeOffset? queuedUtc = null, bool skipped = false, DateTimeOffset? admittedUtc = null)
        {
            Request = request;
            Progress = progress;
            QueuedUtc = queuedUtc;
            Skipped = skipped;
            AdmittedUtc = admittedUtc;
        }
    }

    internal sealed class CoordinatorJournal : IDisposable
    {
        private const string Seal = "coordinator.ready";
        private const string ScheduledTransition = "coordinator.schedule-v2";
        private const string Active = "coordinator.active";
        private const string Pending = "coordinator.pending";
        private const int MaximumRecord = 512;
        // Bound both retained histories and startup enumeration. Old IDs never become new work.
        private const int MaximumReceipts = 16384;
        // Retain the newest completed batch when making room for the next one.
        private const int BatchCapacity = MaximumReceipts / 2;
        private const string Batches = "coordinator.batches";
        private const string Turnover = "coordinator.turnover";
        private static readonly Encoding Utf8 = new UTF8Encoding(false, true);
        private readonly CheckpointDirectory directory;
        private readonly SafeFileHandle lease;
        private readonly byte[] custody;
        private int receipts;
        private Guid previous;
        private Guid current;

        private enum SealState { Empty, Ordinary, TransitionStarted, TransitionGap, Scheduling, Issued, Restricted }
        private readonly SealState issuedMode;
        private int IssuedVersion { get { return issuedMode == SealState.Restricted ? 4 : 3; } }

        internal CoordinatorRecord Outstanding { get; private set; }
        internal CoordinatorRecord ScheduledPending { get; private set; }
        internal bool SchedulingEnabled { get; private set; }
        internal bool IssuedRequests { get; private set; }

        internal static void Initialize(CheckpointProfile profile)
        {
            using (var directory = profile.OpenCoordinatorRoot())
            using (var lease = Acquire(directory))
            {
                var state = ReadSealState(directory);
                if (state == SealState.Ordinary || state == SealState.Scheduling)
                    return;
                if (state != SealState.Empty)
                    throw new InvalidOperationException("Finish the approved coordinator storage transition.");

                foreach (string entry in Directory.EnumerateFileSystemEntries(directory.Root))
                {
                    if (Path.GetFileName(entry) != "scan.lease")
                        throw new IOException("An existing coordinator journal cannot be initialized again.");
                }
                CheckpointStore.EnsureProtected(directory, Seal, SealBytes(directory), MaximumRecord);
            }
        }

        internal static void InitializeIssued(CheckpointProfile profile, bool restricted = false)
        {
            using (var directory = profile.OpenCoordinatorRoot())
            using (var lease = Acquire(directory))
            {
                var mode = ReadSealState(directory);
                if (mode == (restricted ? SealState.Restricted : SealState.Issued))
                    return;
                if (mode != SealState.Empty)
                    throw new InvalidOperationException("Issued requests require fresh coordinator storage.");

                // The explicit initializer can resume after its first protected write.
                foreach (string entry in Directory.EnumerateFileSystemEntries(directory.Root))
                {
                    var name = Path.GetFileName(entry);
                    if (name != "scan.lease" && name != Batches)
                        throw new IOException("An existing coordinator journal cannot be initialized again.");
                }
                var head = ReadBatchIds(directory, Batches);
                if (head == null)
                    CheckpointStore.EnsureProtected(directory, Batches,
                        BatchIds(directory, Guid.Empty, Guid.NewGuid()), MaximumRecord);
                else if (head[0] != Guid.Empty)
                    throw InvalidBatches();
                CheckpointStore.EnsureProtected(directory, Seal, IssuedSeal(directory, restricted), MaximumRecord);
            }
        }

        internal static void EnableScheduling(CheckpointProfile profile)
        {
            using (var directory = profile.OpenCoordinatorRoot())
            using (var lease = Acquire(directory))
            {
                var state = ReadSealState(directory);
                if (state == SealState.Scheduling)
                    return;
                if (state == SealState.Issued || state == SealState.Restricted)
                    throw new InvalidOperationException("Issued coordinator storage cannot accept scheduled occurrences.");
                if (state == SealState.Empty)
                    throw new InvalidOperationException("Initialize the approved coordinator journal first.");
                if (CheckpointStore.ReadProtected(directory, Active, MaximumRecord) != null ||
                    CheckpointStore.ReadProtected(directory, Pending, MaximumRecord) != null)
                    throw new InvalidOperationException("Resolve existing coordinator work before enabling scheduling.");

                // Keep the witness across the gap so an older initializer cannot create its v1 seal.
                CheckpointStore.EnsureProtected(directory, ScheduledTransition, TransitionBytes(directory), MaximumRecord);
                if (state != SealState.TransitionGap &&
                    !directory.DiscardAuthenticatedChild(Seal, input =>
                        RequireBytes(CheckpointStore.ReadProtected(input, MaximumRecord), SealBytes(directory))))
                    throw new IOException("The previous coordinator storage seal could not be confirmed for retirement.");

                CheckpointStore.EnsureProtected(directory, Seal, SealBytes(directory, scheduled: true), MaximumRecord);
                if (ReadSealState(directory) != SealState.Scheduling)
                    throw new IOException("The scheduling storage transition could not be confirmed.");
            }
        }

        internal CoordinatorJournal(CheckpointProfile profile) : this(profile, false)
        {
        }

        internal CoordinatorJournal(CheckpointProfile profile, bool restricted)
        {
            directory = profile.OpenCoordinatorRoot();
            try
            {
                lease = Acquire(directory);
                custody = CheckpointStore.HashCustody(directory);
                var sealState = ReadSealState(directory);
                // Reject a different operator boundary before recovery can settle or retire records.
                if (restricted != (sealState == SealState.Restricted))
                    throw new InvalidOperationException("The coordinator storage requires its original operator access mode.");
                issuedMode = sealState;
                IssuedRequests = sealState == SealState.Issued || sealState == SealState.Restricted;
                if (IssuedRequests)
                    OpenIssued();
                else
                {
                    if (sealState != SealState.Ordinary && sealState != SealState.Scheduling)
                        throw new InvalidDataException("The approved coordinator storage seal is incomplete.");
                    SchedulingEnabled = sealState == SealState.Scheduling;
                    foreach (string entry in Directory.EnumerateFiles(directory.Root, "complete-*.receipt"))
                    {
                        if (++receipts > MaximumReceipts)
                            throw new IOException("The coordinator receipt journal exceeds its size limit.");
                    }
                }
                Outstanding = Read(Active);
                if (Outstanding != null)
                {
                    if (Outstanding.Progress.State != CoordinatorPhase.Preparing || Outstanding.Skipped ||
                        (Outstanding.Request.DueUtc.HasValue && !Outstanding.AdmittedUtc.HasValue))
                        throw new InvalidDataException("The active coordinator record is not a reservation.");
                    var completed = IssuedRequests ? FindIssued(current, Outstanding.Request.Id) :
                        FindCompleted(Outstanding.Request.Id);
                    if (IssuedRequests && (FindIssued(previous, Outstanding.Request.Id) != null ||
                        (completed == null && !HasReceiptCapacity)))
                        throw InvalidBatches();
                    if (completed != null)
                    {
                        if (completed.Skipped || !SameReservation(Outstanding, completed))
                            throw new InvalidDataException("The coordinator receipt does not match the active reservation.");
                        ClearActive(Outstanding);
                        Outstanding = null;
                    }
                }
                if (IssuedRequests)
                    return;
                ScheduledPending = Read(Pending);
                if (ScheduledPending != null)
                {
                    if (!ScheduledPending.QueuedUtc.HasValue || ScheduledPending.AdmittedUtc.HasValue ||
                        ScheduledPending.Skipped ||
                        ScheduledPending.Progress.State != CoordinatorPhase.Preparing)
                        throw new InvalidDataException("The pending coordinator record is not a scheduled reservation.");

                    var terminal = FindCompleted(ScheduledPending.Request.Id);
                    if (HasScheduledSuccessor(ScheduledPending, Outstanding, terminal))
                        ClearScheduledPending();
                }
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        private static SafeFileHandle Acquire(CheckpointDirectory directory)
        {
            var owned = directory.TryAcquireScanLease();
            if (owned == null)
                throw new InvalidOperationException("This machine already has a coordinator storage owner.");
            return owned;
        }

        private static SealState ReadSealState(CheckpointDirectory directory)
        {
            byte[] ready = CheckpointStore.ReadProtected(directory, Seal, MaximumRecord);
            byte[] witness = CheckpointStore.ReadProtected(directory, ScheduledTransition, MaximumRecord);
            if (witness == null)
            {
                if (StructuralComparisons.StructuralEqualityComparer.Equals(ready, IssuedSeal(directory, false)))
                    return SealState.Issued;
                if (StructuralComparisons.StructuralEqualityComparer.Equals(ready, IssuedSeal(directory, true)))
                    return SealState.Restricted;
            }
            return ClassifySeal(ready, witness, SealBytes(directory), SealBytes(directory, scheduled: true),
                TransitionBytes(directory));
        }

        private static SealState ClassifySeal(byte[] ready, byte[] witness, byte[] legacySeal, byte[] scheduledSeal,
            byte[] expectedWitness)
        {
            if (witness != null)
                RequireBytes(witness, expectedWitness);
            if (ready == null)
                return witness == null ? SealState.Empty : SealState.TransitionGap;
            if (StructuralComparisons.StructuralEqualityComparer.Equals(ready, legacySeal))
                return witness == null ? SealState.Ordinary : SealState.TransitionStarted;
            if (witness != null && StructuralComparisons.StructuralEqualityComparer.Equals(ready, scheduledSeal))
                return SealState.Scheduling;
            throw new InvalidDataException("The approved coordinator storage seal does not match its generation.");
        }

        private static byte[] SealBytes(CheckpointDirectory directory, bool scheduled = false)
        {
            return Utf8.GetBytes((scheduled ? "ADAnalyzer.ScanCoordinator.v2|" : "ADAnalyzer.ScanCoordinator.v1|") +
                directory.OwnerSid + "|" + directory.StoreId);
        }

        private static byte[] TransitionBytes(CheckpointDirectory directory)
        {
            return Utf8.GetBytes("ADAnalyzer.ScanCoordinator.v1-to-v2|" + directory.OwnerSid + "|" + directory.StoreId);
        }

        private static byte[] IssuedSeal(CheckpointDirectory directory, bool restricted)
        {
            return Utf8.GetBytes((restricted ? "ADAnalyzer.ScanCoordinator.v4|" : "ADAnalyzer.ScanCoordinator.v3|") +
                directory.OwnerSid + "|" + directory.StoreId);
        }

        private static InvalidDataException InvalidBatches()
        {
            return new InvalidDataException("The issued coordinator receipt history cannot be verified.");
        }

        // A head binds previous/current. A turnover witness binds previous/current/next.
        private static byte[] BatchIds(CheckpointDirectory directory, params Guid[] ids)
        {
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream))
            {
                writer.Write((byte)ids.Length);
                writer.Write(CheckpointStore.HashCustody(directory));
                foreach (var id in ids)
                    writer.Write(id.ToByteArray());
                return stream.ToArray();
            }
        }

        private static Guid[] ReadBatchIds(CheckpointDirectory directory, string file)
        {
            var bytes = CheckpointStore.ReadProtected(directory, file, MaximumRecord);
            if (bytes == null)
                return null;
            int count = file == Batches ? 2 : 3;
            var custody = CheckpointStore.HashCustody(directory);
            if (bytes.Length != 1 + custody.Length + 16 * count || bytes[0] != count)
                throw InvalidBatches();
            using (var input = new BinaryReader(new MemoryStream(bytes, 1, bytes.Length - 1, false)))
            {
                RequireBytes(input.ReadBytes(custody.Length), custody);
                var ids = new Guid[count];
                for (int i = 0; i < count; i++)
                {
                    ids[i] = new Guid(input.ReadBytes(16));
                    if ((i != 0 && ids[i] == Guid.Empty) || Array.IndexOf(ids, ids[i], 0, i) >= 0)
                        throw InvalidBatches();
                }
                return ids;
            }
        }

        private void OpenIssued()
        {
            var move = ReadBatchIds(directory, Turnover);
            if (move != null)
            {
                FinishTurnover(move);
                return;
            }
            var head = ReadBatchIds(directory, Batches);
            if (head == null)
                throw InvalidBatches();
            previous = head[0];
            current = head[1];
            receipts = InspectBatches(previous, current, BatchPhase.Startup);
        }

        private enum BatchPhase { Startup, Sealed, Draining, Drained }

        // Keep this bounded index only during startup or turnover. A newly admitted
        // request cannot reuse a key from either retained generation.
        private int InspectBatches(Guid older, Guid newer, BatchPhase phase, List<Guid> retiring = null)
        {
            directory.RequireOwner();
            var seen = new HashSet<Guid>();
            int oldCount = 0, newCount = 0;
            foreach (string entry in Directory.EnumerateFileSystemEntries(directory.Root))
            {
                string name = Path.GetFileName(entry);
                if (name == Seal || name == Batches || name == "scan.lease" ||
                    (phase == BatchPhase.Startup ? name == Active : name == Turnover))
                    continue;
                var parts = name.Split('-', '.');
                Guid batch, id;
                if (parts.Length != 4 || parts[0] != "complete" || parts[3] != "receipt" ||
                    !Guid.TryParseExact(parts[1], "N", out batch) || !Guid.TryParseExact(parts[2], "N", out id) ||
                    batch == Guid.Empty || id == Guid.Empty || name != IssuedName(batch, id) || !seen.Add(id))
                    throw InvalidBatches();
                if (batch == newer)
                    newCount++;
                else if (batch == older)
                {
                    oldCount++;
                    if (retiring != null)
                        retiring.Add(id);
                }
                else
                    throw InvalidBatches();
                if (oldCount > BatchCapacity || newCount > BatchCapacity)
                    throw InvalidBatches();
                if (retiring != null && FindIssued(batch, id) == null)
                    throw InvalidBatches();
            }
            if ((older != Guid.Empty && phase != BatchPhase.Draining && oldCount != BatchCapacity) ||
                (retiring != null && newCount != BatchCapacity))
                throw InvalidBatches();
            return seen.Count;
        }

        private void RequireIssuedHead()
        {
            if (!IssuedRequests || ReadSealState(directory) != issuedMode ||
                ReadBatchIds(directory, Turnover) != null ||
                CheckpointStore.ReadProtected(directory, Pending, MaximumRecord) != null)
                throw InvalidBatches();
            RequireBytes(CheckpointStore.ReadProtected(directory, Batches, MaximumRecord),
                BatchIds(directory, previous, current));
        }

        internal Guid PrepareIssue()
        {
            if (!IssuedRequests || Outstanding != null)
                throw new InvalidOperationException("An idle issued coordinator is required.");
            RequireIssuedHead();
            if (Read(Active) != null)
                throw InvalidBatches();
            if (!HasReceiptCapacity)
            {
                var move = new[] { previous, current, Guid.NewGuid() };
                if (move[2] == Guid.Empty || move[2] == current || move[2] == previous)
                    throw InvalidBatches();
                CheckpointStore.EnsureProtected(directory, Turnover, BatchIds(directory, move), MaximumRecord);
                FinishTurnover(move);
            }
            return current;
        }

        private void FinishTurnover(Guid[] move)
        {
            var head = ReadBatchIds(directory, Batches);
            bool published = head != null && head[0] == move[1] && head[1] == move[2];
            if (!published && head != null && (head[0] != move[0] || head[1] != move[1]))
                throw InvalidBatches();

            var retiring = new List<Guid>();
            InspectBatches(move[0], move[1], published ? BatchPhase.Draining : BatchPhase.Sealed, retiring);
            if (!published)
            {
                if (head != null)
                    RetireControl(Batches, BatchIds(directory, head));
                CheckpointStore.EnsureProtected(directory, Batches, BatchIds(directory, move[1], move[2]), MaximumRecord);
            }

            // Pin the authority to retire this generation through the last deletion.
            var witness = BatchIds(directory, move);
            using (var mode = CheckpointStore.OpenExisting(directory, Seal))
            using (var activeHead = CheckpointStore.OpenExisting(directory, Batches))
            using (var authorized = CheckpointStore.OpenExisting(directory, Turnover))
            {
                if (mode == null || activeHead == null || authorized == null)
                    throw InvalidBatches();
                RequireBytes(CheckpointStore.ReadProtected(mode, MaximumRecord),
                    IssuedSeal(directory, issuedMode == SealState.Restricted));
                RequireBytes(CheckpointStore.ReadProtected(activeHead, MaximumRecord),
                    BatchIds(directory, move[1], move[2]));
                RequireBytes(CheckpointStore.ReadProtected(authorized, MaximumRecord), witness);
                foreach (Guid id in retiring)
                {
                    if (!directory.DiscardAuthenticatedChild(IssuedName(move[0], id), input =>
                        RequireTerminal(Decode(CheckpointStore.ReadProtected(input, MaximumRecord), move[0]), id)))
                        throw InvalidBatches();
                }
                if (InspectBatches(move[1], move[2], BatchPhase.Drained) != BatchCapacity)
                    throw InvalidBatches();
            }
            RetireControl(Turnover, witness);
            previous = move[1];
            current = move[2];
            receipts = BatchCapacity;
        }

        private void RetireControl(string name, byte[] expected)
        {
            if (!directory.DiscardAuthenticatedChild(name,
                input => RequireBytes(CheckpointStore.ReadProtected(input, MaximumRecord), expected)))
                throw InvalidBatches();
        }

        private static string IssuedName(Guid generation, Guid id)
        {
            return "complete-" + generation.ToString("N") + "-" + id.ToString("N") + ".receipt";
        }

        private static CoordinatorRecord RequireTerminal(CoordinatorRecord record, Guid id)
        {
            if (record == null || record.Request.Id != id || !record.Progress.Settled)
                throw new InvalidDataException("The coordinator terminal receipt has an invalid binding.");
            return record;
        }

        private CoordinatorRecord FindIssued(Guid generation, Guid id)
        {
            if (generation == Guid.Empty)
                return null;
            var bytes = CheckpointStore.ReadProtected(directory, IssuedName(generation, id), MaximumRecord);
            return bytes == null ? null : RequireTerminal(Decode(bytes, generation), id);
        }

        internal CoordinatorRecord FindCompleted(Guid id)
        {
            if (IssuedRequests)
            {
                RequireIssuedHead();
                return FindIssued(current, id) ?? FindIssued(previous, id);
            }
            var record = Read(ReceiptName(id));
            return record == null ? null : RequireTerminal(record, id);
        }

        internal bool HasReceiptCapacity
        {
            get
            {
                if (IssuedRequests)
                    return receipts < (previous == Guid.Empty ? BatchCapacity : MaximumReceipts);
                return receipts < MaximumReceipts - (ScheduledPending == null ? 0 : 1);
            }
        }

        internal bool HasScheduledReceiptCapacity { get { return SchedulingEnabled && receipts < MaximumReceipts; } }

        internal bool CanQueueScheduled
        {
            get { return SchedulingEnabled && ScheduledPending == null &&
                receipts < MaximumReceipts - (Outstanding == null ? 0 : 1); }
        }

        private static bool HasScheduledSuccessor(CoordinatorRecord pending, CoordinatorRecord active,
            CoordinatorRecord terminal)
        {
            bool matchesActiveId = active != null && active.Request.Id == pending.Request.Id;
            if ((matchesActiveId && (!SameOccurrence(pending, active) || !active.AdmittedUtc.HasValue)) ||
                (terminal != null && !SameOccurrence(pending, terminal)) ||
                (matchesActiveId && terminal != null && (terminal.Skipped || !SameReservation(active, terminal))))
                throw new InvalidDataException("The pending occurrence differs from its admission or receipt.");
            return matchesActiveId || terminal != null;
        }

        internal void QueueScheduled(CoordinatorRequest request, DateTimeOffset now)
        {
            if (!CanQueueScheduled || !request.DueUtc.HasValue || now.Offset != TimeSpan.Zero ||
                now < request.DueUtc.Value)
                throw new InvalidOperationException("The coordinator cannot queue this scheduled occurrence.");
            var record = new CoordinatorRecord(request, new CoordinatorProgress(CoordinatorPhase.Preparing), now);
            CheckpointStore.EnsureProtected(directory, Pending, Encode(record), MaximumRecord);
            ScheduledPending = record;
        }

        internal void Reserve(CoordinatorRequest request, DateTimeOffset? admittedUtc)
        {
            if (IssuedRequests)
                throw new InvalidOperationException("Only coordinator-issued requests may be admitted.");
            bool scheduled = request.DueUtc.HasValue;
            bool matchesPending = ScheduledPending != null && ScheduledPending.Request.Matches(request);
            bool canReserve = scheduled
                ? matchesPending && HasScheduledReceiptCapacity && admittedUtc.HasValue &&
                    ScheduledScanApproval.CanAdmitAt(request.DueUtc.Value, ScheduledPending.QueuedUtc.Value,
                        admittedUtc.Value)
                : !admittedUtc.HasValue && HasReceiptCapacity &&
                    (ScheduledPending == null || ScheduledPending.Request.Id != request.Id);
            if (Outstanding != null || !canReserve)
                throw new InvalidOperationException("The coordinator cannot admit another operation.");
            var record = new CoordinatorRecord(request, new CoordinatorProgress(CoordinatorPhase.Preparing),
                scheduled ? ScheduledPending.QueuedUtc : null, admittedUtc: admittedUtc);
            CheckpointStore.EnsureProtected(directory, Active, Encode(record), MaximumRecord);
            Outstanding = record;
            if (scheduled)
                ClearScheduledPending();
        }

        internal void ReserveIssued(CoordinatorRequest request, Guid generation)
        {
            if (!IssuedRequests || current != generation || !HasReceiptCapacity || Outstanding != null ||
                request == null || request.Id == Guid.Empty || request.Route == Guid.Empty || request.DueUtc.HasValue ||
                request.Intent == null || request.Intent.Length != 32 || string.IsNullOrEmpty(request.OperatorSid))
                throw new InvalidOperationException("The issued request cannot be admitted.");
            if (FindCompleted(request.Id) != null || Read(Active) != null)
                throw InvalidBatches();
            var record = new CoordinatorRecord(request, new CoordinatorProgress(CoordinatorPhase.Preparing));
            CheckpointStore.EnsureProtected(directory, Active, Encode(record), MaximumRecord);
            Outstanding = record;
        }

        internal void SkipExpiredSchedule(DateTimeOffset now)
        {
            if (!SchedulingEnabled || ScheduledPending == null || !ScheduledPending.Request.DueUtc.HasValue ||
                now.Offset != TimeSpan.Zero || now < ScheduledPending.QueuedUtc.Value ||
                now < ScheduledPending.Request.DueUtc.Value.Add(ScheduledScanApproval.WaitLimit) ||
                (Outstanding != null && Outstanding.Request.Id == ScheduledPending.Request.Id) ||
                !HasScheduledReceiptCapacity)
                throw new InvalidOperationException("The coordinator cannot confirm expiry before admission.");
            var receipt = new CoordinatorRecord(ScheduledPending.Request,
                new CoordinatorProgress(CoordinatorPhase.Cancelled), ScheduledPending.QueuedUtc, skipped: true);
            WriteTerminal(receipt);
            ClearScheduledPending();
        }

        internal void Complete(CoordinatorProgress progress)
        {
            if (Outstanding == null || !progress.Settled)
                throw new InvalidOperationException("The coordinator has no confirmed terminal work.");
            var receipt = new CoordinatorRecord(Outstanding.Request, progress, Outstanding.QueuedUtc,
                admittedUtc: Outstanding.AdmittedUtc);
            WriteTerminal(receipt);
            ClearActive(Outstanding);
            Outstanding = null;
        }

        private void WriteTerminal(CoordinatorRecord receipt)
        {
            if (IssuedRequests)
            {
                if (Outstanding == null || !HasReceiptCapacity || FindCompleted(receipt.Request.Id) != null)
                    throw InvalidBatches();
                RequireBytes(CheckpointStore.ReadProtected(directory, Active, MaximumRecord), Encode(Outstanding));
            }
            var name = IssuedRequests ? IssuedName(current, receipt.Request.Id) : ReceiptName(receipt.Request.Id);
            CheckpointStore.EnsureProtected(directory, name, Encode(receipt), MaximumRecord);
            ++receipts;
        }

        private static bool SameOccurrence(CoordinatorRecord left, CoordinatorRecord right)
        {
            return left.Request.Matches(right.Request) && left.QueuedUtc == right.QueuedUtc;
        }

        private static bool SameReservation(CoordinatorRecord left, CoordinatorRecord right)
        {
            return SameOccurrence(left, right) && left.AdmittedUtc == right.AdmittedUtc;
        }

        private void ClearActive(CoordinatorRecord record)
        {
            ClearReservation(Active, record);
        }

        private void ClearScheduledPending()
        {
            ClearReservation(Pending, ScheduledPending);
            ScheduledPending = null;
        }

        private void ClearReservation(string name, CoordinatorRecord record)
        {
            byte[] expected = Encode(record);
            if (!directory.DiscardAuthenticatedChild(name,
                input => RequireBytes(CheckpointStore.ReadProtected(input, MaximumRecord), expected)))
                throw new IOException("The coordinator reservation could not be confirmed for retirement.");
        }

        private static string ReceiptName(Guid id)
        {
            return "complete-" + id.ToString("N") + ".receipt";
        }

        private static void RequireBytes(byte[] current, byte[] expected)
        {
            if (current == null || !StructuralComparisons.StructuralEqualityComparer.Equals(current, expected))
                throw new InvalidDataException("The coordinator journal is missing, changed or belongs to another storage identity.");
        }

        private byte[] Encode(CoordinatorRecord record)
        {
            using (var bytes = new MemoryStream())
            using (var writer = new BinaryWriter(bytes, Utf8))
            {
                writer.Write((byte)(IssuedRequests ? IssuedVersion : record.Request.DueUtc.HasValue ? 2 : 1));
                writer.Write(custody);
                if (IssuedRequests)
                    writer.Write(current.ToByteArray());
                writer.Write(record.Request.Id.ToByteArray());
                writer.Write(record.Request.Route.ToByteArray());
                writer.Write(record.Request.OperatorSid);
                writer.Write(record.Request.Intent);
                writer.Write(record.Progress.ToFrame());
                if (record.Request.DueUtc.HasValue)
                {
                    writer.Write(record.Request.DueUtc.Value.UtcTicks);
                    writer.Write(record.QueuedUtc.Value.UtcTicks);
                    writer.Write(record.AdmittedUtc.HasValue ? record.AdmittedUtc.Value.UtcTicks : 0L);
                    writer.Write(record.Skipped);
                }
                return bytes.ToArray();
            }
        }

        private CoordinatorRecord Read(string name)
        {
            byte[] clear = CheckpointStore.ReadProtected(directory, name, MaximumRecord);
            if (clear == null)
                return null;
            return Decode(clear, current);
        }

        private CoordinatorRecord Decode(byte[] clear, Guid generation)
        {
            try
            {
                return ReadRecord(clear, generation);
            }
            catch (ArgumentException error)
            {
                if (!IssuedRequests)
                    throw;
                throw new InvalidDataException("The issued coordinator receipt is malformed.", error);
            }
            catch (FormatException error)
            {
                if (!IssuedRequests)
                    throw;
                throw new InvalidDataException("The issued coordinator receipt is malformed.", error);
            }
        }

        private CoordinatorRecord ReadRecord(byte[] clear, Guid generation)
        {
            using (var bytes = new MemoryStream(clear, false))
            using (var reader = new BinaryReader(bytes, Utf8))
            {
                byte version = reader.ReadByte();
                if (IssuedRequests ? version != IssuedVersion : version != 1 && version != 2)
                    throw new InvalidDataException("The coordinator record version is unsupported.");
                RequireBytes(reader.ReadBytes(custody.Length), custody);
                if (IssuedRequests)
                    RequireBytes(reader.ReadBytes(16), generation.ToByteArray());
                var id = new Guid(reader.ReadBytes(16));
                var route = new Guid(reader.ReadBytes(16));
                string sid = new SecurityIdentifier(reader.ReadString()).Value;
                byte[] intent = reader.ReadBytes(32);
                var progress = CoordinatorProgress.FromFrame(reader.ReadBytes(CoordinatorProgress.FrameLength));
                DateTimeOffset? dueUtc = null;
                DateTimeOffset? queuedUtc = null;
                DateTimeOffset? admittedUtc = null;
                bool skipped = false;
                if (version == 2)
                {
                    long dueTicks = reader.ReadInt64();
                    long queuedTicks = reader.ReadInt64();
                    long admittedTicks = reader.ReadInt64();
                    byte disposition = reader.ReadByte();
                    RequireScheduledTiming(dueTicks, queuedTicks, admittedTicks, disposition, progress);
                    dueUtc = new DateTimeOffset(dueTicks, TimeSpan.Zero);
                    queuedUtc = new DateTimeOffset(queuedTicks, TimeSpan.Zero);
                    if (!SchedulingEnabled)
                        throw new InvalidDataException("Scheduled records require the confirmed coordinator storage transition.");
                    if (admittedTicks != 0)
                        admittedUtc = new DateTimeOffset(admittedTicks, TimeSpan.Zero);
                    skipped = disposition == 1;
                }
                if (bytes.Position != bytes.Length || id == Guid.Empty || route == Guid.Empty || intent.Length != 32)
                    throw new InvalidDataException("The coordinator record is incomplete.");
                return new CoordinatorRecord(new CoordinatorRequest(id, route, sid, intent, dueUtc), progress,
                    queuedUtc, skipped, admittedUtc);
            }
        }

        private static void RequireScheduledTiming(long dueTicks, long queuedTicks, long admittedTicks,
            byte disposition, CoordinatorProgress progress)
        {
            if (dueTicks <= 0 || dueTicks > ScheduledScanApproval.LatestDueTicks ||
                queuedTicks < dueTicks || queuedTicks > DateTimeOffset.MaxValue.UtcTicks ||
                admittedTicks < 0 || (admittedTicks != 0 &&
                    (admittedTicks < queuedTicks ||
                        admittedTicks >= dueTicks + ScheduledScanApproval.WaitLimit.Ticks)) ||
                disposition > 1 || (disposition == 0 && admittedTicks == 0 &&
                    progress.State != CoordinatorPhase.Preparing) ||
                (disposition == 1 && (admittedTicks != 0 ||
                    progress.State != CoordinatorPhase.Cancelled || progress.DirectoryReadAttempts != 0 ||
                    progress.ResultAvailable || progress.CancellationRequested)))
                throw new InvalidDataException("The scheduled coordinator record has invalid timing or disposition.");
        }

        public void Dispose()
        {
            try
            {
                directory.Dispose();
            }
            finally
            {
                if (lease != null)
                    lease.Dispose();
            }
        }
    }
}
