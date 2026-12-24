using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Management.Automation;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ADAnalyzer.Assessment
{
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

    internal enum CoordinatorPhase : byte
    {
        Unknown, Denied, Busy, Conflict, Unavailable, Preparing, Collecting,
        Evaluating, Settling, Cancelling, Unresolved, Completed, Cancelled, Failed
    }

    public sealed class CoordinatorProgress
    {
        internal const int FrameLength = 7;
        internal CoordinatorPhase State { get; private set; }
        public string Phase { get { return State.ToString(); } }
        public int? DirectoryReadAttempts { get; private set; }
        public bool CancellationRequested { get; private set; }
        public bool ResultAvailable { get; private set; }
        // Only detailed observations of the live operation carry an independent cleanup state.
        private enum Cleanup : byte { Unknown, NotStarted, Running, Pending, Complete }
        private const int ReadOutstandingBit = 32;
        // A managed page or roster read is not a directory call.
        private const int CatalogReadBit = 64;
        private bool catalogRead;
        private Cleanup cleanup;
        public bool? ReadOutstanding { get; private set; }
        public string CleanupState { get { return cleanup == Cleanup.Unknown ? null : cleanup.ToString(); } }
        public bool Settled
        {
            get
            {
                return State == CoordinatorPhase.Completed || State == CoordinatorPhase.Cancelled ||
                    State == CoordinatorPhase.Failed;
            }
        }

        internal CoordinatorProgress(CoordinatorPhase phase, int? attempts = 0,
            bool cancelled = false, bool resultAvailable = false)
        {
            State = phase;
            DirectoryReadAttempts = attempts;
            CancellationRequested = cancelled;
            ResultAvailable = resultAvailable;
        }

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

        internal byte[] ToFrame(bool includeCleanup = false)
        {
            var frame = new byte[FrameLength];
            frame[0] = 1;
            frame[1] = (byte)State;
            frame[2] = (byte)((CancellationRequested ? 1 : 0) | (ResultAvailable ? 2 : 0));
            // Old clients and persisted receipts use the original seven bytes without the extension.
            if (includeCleanup)
            {
                frame[2] |= (byte)((int)cleanup << 2);
                if (ReadOutstanding == true)
                    frame[2] |= ReadOutstandingBit;
                if (catalogRead)
                    frame[2] |= CatalogReadBit;
            }
            Buffer.BlockCopy(BitConverter.GetBytes(DirectoryReadAttempts ?? -1), 0, frame, 3, 4);
            return frame;
        }

        internal static CoordinatorProgress FromFrame(byte[] frame, bool includeCleanup = false)
        {
            if (frame.Length != FrameLength || frame[0] != 1 || frame[1] > (byte)CoordinatorPhase.Failed)
                throw new InvalidDataException("The coordinator progress frame is invalid.");
            var phase = (CoordinatorPhase)frame[1];
            int attempts = BitConverter.ToInt32(frame, 3);
            if (attempts < 0 && (attempts != -1 || phase != CoordinatorPhase.Unresolved))
                throw new InvalidDataException("The coordinator progress attempt count is invalid.");
            bool outstanding = (frame[2] & ReadOutstandingBit) != 0;
            bool catalog = (frame[2] & CatalogReadBit) != 0;
            var state = (Cleanup)((frame[2] & ~(ReadOutstandingBit | CatalogReadBit)) >> 2);
            if (catalog && (!includeCleanup || attempts != 0 || state != Cleanup.NotStarted ||
                (!outstanding && phase != CoordinatorPhase.Collecting) || (frame[2] & 2) != 0))
                throw new InvalidDataException("The catalog read state is invalid.");
            if (outstanding && (state != Cleanup.NotStarted || (!catalog && attempts < 1) || (frame[2] & 2) != 0 ||
                (phase != CoordinatorPhase.Collecting && phase != CoordinatorPhase.Cancelling &&
                 phase != CoordinatorPhase.Unresolved)))
                throw new InvalidDataException("The coordinator read state is invalid.");
            bool cancelled = (frame[2] & 1) != 0;
            bool available = (frame[2] & 2) != 0;
            if (state != Cleanup.Unknown)
            {
                if (!includeCleanup || attempts < 0 || state > Cleanup.Complete || (cancelled && available))
                    throw new InvalidDataException("The coordinator progress frame is invalid.");

                // A journal fault can hide any live phase, without changing the worker snapshot.
                if (phase != CoordinatorPhase.Unresolved)
                {
                    bool cancelling = phase == CoordinatorPhase.Cancelling;
                    bool cleaning = phase == CoordinatorPhase.Settling;
                    if (phase < CoordinatorPhase.Preparing || phase > CoordinatorPhase.Cancelling ||
                        (phase == CoordinatorPhase.Preparing && attempts != 0) ||
                        (phase == CoordinatorPhase.Collecting && attempts == 0 && !catalog) ||
                        cancelling != cancelled || state > Cleanup.Running ||
                        (cleaning && state != Cleanup.Running) ||
                        (!cleaning && !cancelling && state != Cleanup.NotStarted))
                        throw new InvalidDataException("The coordinator cleanup state is invalid.");
                }
            }
            return new CoordinatorProgress(phase, attempts < 0 ? (int?)null : attempts, cancelled, available)
            {
                cleanup = state,
                catalogRead = catalog,
                ReadOutstanding = state == Cleanup.Unknown ? (bool?)null : outstanding
            };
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
        internal const int RequestLength = 34;
        internal enum Command : byte { Start = 1, Status, Cancel, StatusWithCleanup, Issue, Confirm, Summary, Edit }
        internal const int OfferLength = 18;
        private int issuing;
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

        public static void InitializeProfileEdits(CheckpointProfile store, CatalogApproval original)
        {
            ProfileHistory.Initialize(store, original);
        }

        // Reconcile an interrupted reply before registering a new listener.
        public static Guid ReadSelectedProfileRevision(CheckpointProfile store, CatalogApproval[] editions)
        {
            return new ProfileHistory(store, editions).Selected;
        }

        // The host supplies the approved sequence. Clients can select the next edition only.
        public void EnableProfileEdits(CheckpointProfile store, CatalogApproval[] editions)
        {
            lock (gate)
            {
                if (server != null || closing || sharedRoute == null || profileHistory != null)
                    throw new InvalidOperationException("Configure the shared profile before listening.");
                var history = new ProfileHistory(store, editions);
                history.RequireRegistration(sharedRoute, operatorRevision);
                profileHistory = history;
            }
        }

        public Guid SelectedProfileRevision
        {
            get { return profileHistory == null ? operatorRevision : profileHistory.Selected; }
        }

        private bool CurrentEdition
        {
            get { return profileHistory == null || profileHistory.Selected == operatorRevision; }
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
                    return 1;
                }
                catch (Exception error)
                {
                    if (!IsJournalFailure(error) && !(error is InvalidOperationException) &&
                        !(error is ArgumentException))
                        throw;
                    // Only reopening the protected history can resolve an uncertain write.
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

            internal Guid Selected
            {
                get
                {
                    int current = index;
                    return current < 0 ? Guid.Empty : editions[current].Revision;
                }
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
                int selected = 0;
                for (int i = 0; i < editions.Length; i++)
                {
                    byte[] bytes = CheckpointStore.ReadProtected(directory, Name(editions[i]), 1024);
                    if (bytes == null)
                        continue;
                    if (i != selected || i + 1 >= editions.Length ||
                        !Matches(bytes, directory, editions[i], editions[i + 1]))
                        throw new InvalidDataException("The profile change history is incomplete or inconsistent.");
                    selected = i + 1;
                }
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

            internal void Commit(CatalogApproval current, CatalogApproval next, string caller)
            {
                using (var directory = store.Open())
                {
                    if (directory.StoreId != storeId || directory.OwnerSid != current.Broker ||
                        editions[ReadSelection(directory)] != current)
                        throw new InvalidDataException("The profile directory or selected revision changed.");
                    var change = Change(directory, current, next, caller, DateTimeOffset.UtcNow.UtcTicks);
                    CheckpointStore.EnsureProtected(directory, Name(current), change, 1024);
                    index = Array.IndexOf(editions, next);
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
        private bool Approved(Route route, string caller, string purpose, CatalogApproval prior = null)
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
                purpose == "Confirm" || purpose == "Admit" || purpose == "Dispatch";
            if (admission && !CurrentEdition)
                return false;
            if (prior != null)
            {
                // Both grants share the ordinary permission deadline and reader slot.
                return route.Shared && CurrentEdition && approvals.Check(() => ReadApproval(request),
                    () => ReadApproval(new OperatorRequest(caller, prior.Route, prior.Revision, prior.Intent,
                        "Receipt" + purpose, prior.Reader, brokerSid)));
            }
            bool allowed = route.Shared ? approvals.Check(() => ReadApproval(request)) : ReadApproval(request);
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
            private const int Budget = CoordinatorPipe.TimeoutMilliseconds / 5;
            private readonly BlockingCollection<Action> work = new BlockingCollection<Action>(Capacity);
            private readonly List<Task> readers = new List<Task>();
            private int outstanding;

            internal bool Check(Func<bool> read, Func<bool> second = null)
            {
                var elapsed = Stopwatch.StartNew();
                var answer = new TaskCompletionSource<bool>();
                lock (readers)
                {
                    if (work.IsAddingCompleted || outstanding == Capacity)
                        return false;
                    if (readers.Count == outstanding)
                        readers.Add(Task.Factory.StartNew(Consume, CancellationToken.None,
                            TaskCreationOptions.LongRunning, TaskScheduler.Default));
                    outstanding++;
                    work.Add(() =>
                    {
                        bool allowed = false;
                        try
                        {
                            allowed = elapsed.ElapsedMilliseconds < Budget && read() &&
                                (second == null || (elapsed.ElapsedMilliseconds < Budget && second()));
                        }
                        finally
                        {
                            lock (readers)
                                outstanding--;
                            answer.TrySetResult(allowed);
                        }
                    });
                }
                var remaining = Budget - (int)Math.Min(Budget, elapsed.ElapsedMilliseconds);
                return remaining > 0 && answer.Task.Wait(remaining) &&
                    elapsed.ElapsedMilliseconds < Budget && answer.Task.Result;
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
                        route.BindRevision(operatorRevision);
                    routes.Add(route.Id, route);
                    if (route.Shared)
                    {
                        sharedRoute = route;
                        approvals = new SharedApprovals();
                    }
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
            lock (gate)
            {
                if (closing || server != null || routes.Count == 0)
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
                        server = Task.WhenAll(listeners.Select(listener => Task.Run(() => ServeAsync(listener))));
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
                try
                {
                    await listener.WaitForConnectionAsync(stopping.Token).ConfigureAwait(false);
                    accepted = true;
                    byte[] frame = await CoordinatorPipe.ReadFrame(listener, RequestLength, stopping.Token).ConfigureAwait(false);
                    string caller = CoordinatorPipe.GetClientSid(listener).Value;
                    if (frame[0] == 5 && frame[1] == (byte)Command.Edit)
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
            if (!Approved(route, caller, cancel ? "Cancel" : "Status", prior))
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
            if (!Approved(route, caller, "Disclose", prior))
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
                        if (!session.CanDispatch(() => SelectReport(session, route, request)))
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
                var recording = summary != null && (capture || selected != null) ?
                    RecordSelected(new IssuedCatalog(catalog, work.Operation, settling.Request, this, summary, selected != null),
                        capture ? recordingRoute : sharedRoute, capture ? recordingBudget : RecordedReport.Maximum) : null;
                if (selected != null)
                    FinishReport(selected, recording);
                var progress = work.Checkpoint == null ? null : work.Checkpoint.LastCommittedProgress;
                work.Dispose();
                journal.Complete(CoordinatorProgress.Observe(snapshot, true));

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
            return Send(ScanCoordinator.Command.Start, route, request);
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
                frame[1] = (byte)ScanCoordinator.Command.Edit;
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
                frame[1] = (byte)ScanCoordinator.Command.Issue;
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
                frame[1] = (byte)ScanCoordinator.Command.Confirm;
                Buffer.BlockCopy(id.ToByteArray(), 0, frame, 18, 16);
                CoordinatorPipe.WriteFrame(pipe, frame, CancellationToken.None).GetAwaiter().GetResult();
                var result = CoordinatorPipe.ReadFrame(pipe, CoordinatorProgress.FrameLength,
                    CancellationToken.None).GetAwaiter().GetResult();
                return CoordinatorProgress.FromFrame(result);
            }
        }

        public CoordinatorProgress Status(Guid request)
        {
            return Send(ScanCoordinator.Command.Status, Guid.Empty, request);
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
                frame[1] = (byte)ScanCoordinator.Command.Summary;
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
            return Send(ScanCoordinator.Command.StatusWithCleanup, Guid.Empty, request);
        }

        public CoordinatorProgress Cancel(Guid request)
        {
            return Send(ScanCoordinator.Command.Cancel, Guid.Empty, request);
        }

        private CoordinatorProgress Send(ScanCoordinator.Command command, Guid route, Guid request)
        {
            if (request == Guid.Empty || (command == ScanCoordinator.Command.Start && route == Guid.Empty))
                throw new ArgumentException("Select the approved route and nonempty logical coordinator request.");
            using (var pipe = CoordinatorPipe.Connect(owner))
            {
                var frame = new byte[ScanCoordinator.RequestLength];
                frame[0] = 1;
                frame[1] = (byte)command;
                Buffer.BlockCopy(route.ToByteArray(), 0, frame, 2, 16);
                Buffer.BlockCopy(request.ToByteArray(), 0, frame, 18, 16);
                CoordinatorPipe.WriteFrame(pipe, frame, CancellationToken.None).GetAwaiter().GetResult();
                var result = CoordinatorPipe.ReadFrame(pipe, CoordinatorProgress.FrameLength,
                    CancellationToken.None).GetAwaiter().GetResult();
                return CoordinatorProgress.FromFrame(result, command == ScanCoordinator.Command.StatusWithCleanup);
            }
        }
    }
}
