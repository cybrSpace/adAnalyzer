using System;
using System.Collections.Generic;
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

        internal static CoordinatorProgress Observe(ScanProgress progress, bool terminal)
        {
            CoordinatorPhase phase;
            if (!Enum.TryParse(progress.Phase, out phase) || (progress.Settled && !terminal))
                phase = CoordinatorPhase.Unresolved;
            return new CoordinatorProgress(phase, progress.DirectoryReadAttempts,
                progress.CancellationRequested, progress.ResultAvailable);
        }

        internal byte[] ToFrame()
        {
            var frame = new byte[FrameLength];
            frame[0] = 1;
            frame[1] = (byte)State;
            frame[2] = (byte)((CancellationRequested ? 1 : 0) | (ResultAvailable ? 2 : 0));
            Buffer.BlockCopy(BitConverter.GetBytes(DirectoryReadAttempts ?? -1), 0, frame, 3, 4);
            return frame;
        }

        internal static CoordinatorProgress FromFrame(byte[] frame)
        {
            if (frame.Length != FrameLength || frame[0] != 1 || frame[1] > (byte)CoordinatorPhase.Failed || frame[2] > 3)
                throw new InvalidDataException("The coordinator progress frame is invalid.");
            var phase = (CoordinatorPhase)frame[1];
            int attempts = BitConverter.ToInt32(frame, 3);
            if (attempts < 0 && (attempts != -1 || phase != CoordinatorPhase.Unresolved))
                throw new InvalidDataException("The coordinator progress attempt count is invalid.");
            return new CoordinatorProgress(phase, attempts < 0 ? (int?)null : attempts,
                (frame[2] & 1) != 0, (frame[2] & 2) != 0);
        }
    }

    // Caller-supplied IPC contains selectors only. Plans, credentials and worker entry points
    // stay in the separately operated Windows coordinator process.
    public sealed class ScanCoordinator : IDisposable
    {
        internal const int RequestLength = 34;
        internal enum Command : byte { Start = 1, Status, Cancel }

        private const int MaximumRoutes = 64;
        private readonly object gate = new object();
        private readonly Dictionary<Guid, Route> routes = new Dictionary<Guid, Route>();
        private readonly CancellationTokenSource stopping = new CancellationTokenSource();
        private CoordinatorJournal journal;
        private NamedPipeServerStream pipe;
        private Task server;
        private Work activeWork;
        private Guid lastResultId;
        private ScanResult lastScan;
        private CheckpointScanProgress lastCheckpoint;
        private bool faulted;
        private bool closing;
        private bool disposed;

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

        public void RegisterScan(Guid route, string operatorSid, Operations assessment, Plan plan, PSCredential credential)
        {
            if (assessment == null)
                throw new ArgumentNullException("assessment");
            assessment.RequireWorkerCredential(plan, credential, "RegisterScan");
            Register(new Route(route, operatorSid, assessment, plan, null, Guid.Empty, null, false, credential));
        }

        public void RegisterCheckpoint(Guid route, string operatorSid, Operations assessment,
            CheckpointScanPlan plan, Guid checkpointRequestId, CheckpointProfile storage,
            bool resume, PSCredential credential)
        {
            if (assessment == null)
                throw new ArgumentNullException("assessment");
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
                    routes.Add(route.Id, route);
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
                    if (identity.User == null || routes.Values.Any(route => route.OperatorSid == identity.User.Value))
                        throw new UnauthorizedAccessException("The coordinator must be run by a separate Windows account.");
                    journal = new CoordinatorJournal(storage);
                    try
                    {
                        pipe = CoordinatorPipe.CreateServer(identity.User,
                            routes.Values.Select(route => route.OperatorSid).Distinct(StringComparer.Ordinal));
                        server = ServeAsync(pipe);
                    }
                    catch
                    {
                        if (pipe != null)
                            pipe.Dispose();
                        journal.Dispose();
                        journal = null;
                        throw;
                    }
                }
            }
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
                    var response = Dispatch(frame, caller);
                    await CoordinatorPipe.WriteFrame(listener, response.ToFrame(), stopping.Token).ConfigureAwait(false);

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

        private CoordinatorProgress Dispatch(byte[] frame, string caller)
        {
            var command = (Command)frame[1];
            var route = ParseGuid(frame, 2);
            var request = ParseGuid(frame, 18);
            if (frame[0] != 1 || request == Guid.Empty || command < Command.Start || command > Command.Cancel ||
                ((command == Command.Start) != (route != Guid.Empty)))
                return new CoordinatorProgress(CoordinatorPhase.Denied);

            lock (gate)
            {
                if (closing)
                    return new CoordinatorProgress(CoordinatorPhase.Unavailable);

                Refresh();
                try
                {
                    return command == Command.Start ? Start(route, request, caller) :
                        Observe(request, caller, command == Command.Cancel);
                }
                catch (Exception error)
                {
                    if (!IsJournalFailure(error))
                        throw;
                    faulted = true;
                    return new CoordinatorProgress(CoordinatorPhase.Unavailable);
                }
            }
        }

        private CoordinatorProgress Start(Guid routeId, Guid requestId, string caller)
        {
            Route route;
            if (!routes.TryGetValue(routeId, out route) || route.OperatorSid != caller)
                return new CoordinatorProgress(CoordinatorPhase.Denied);
            var request = new CoordinatorRequest(requestId, routeId, caller, route.Intent);
            var current = journal.Outstanding;
            if (current != null && current.Request.Id == requestId)
            {
                if (current.Request.OperatorSid != caller)
                    return new CoordinatorProgress(CoordinatorPhase.Busy);
                return current.Request.Matches(request) ? ObserveActive() : new CoordinatorProgress(CoordinatorPhase.Conflict);
            }

            var completed = journal.FindCompleted(requestId);
            if (completed != null)
            {
                if (completed.Request.OperatorSid != caller)
                    return new CoordinatorProgress(CoordinatorPhase.Denied);
                return completed.Request.Matches(request) ? CompletedProgress(completed) :
                    new CoordinatorProgress(CoordinatorPhase.Conflict);
            }
            if (current != null)
                return new CoordinatorProgress(CoordinatorPhase.Busy);
            if (faulted || !journal.HasReceiptCapacity)
                return new CoordinatorProgress(CoordinatorPhase.Unavailable);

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
                // Reserve after local admission checks and before the worker can dispatch.
                activeWork = route.Begin(heldStore, () =>
                {
                    reservationAttempted = true;
                    journal.Reserve(request);
                });
                heldStore = null;
                activeWork.Operation.Completion.ContinueWith(WorkerEnded, CancellationToken.None,
                    TaskContinuationOptions.None, TaskScheduler.Default);
                return ObserveActive();
            }
            catch (Exception error)
            {
                if (!IsJournalFailure(error) && !(error is InvalidOperationException) && !(error is ArgumentException))
                    throw;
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

        private CoordinatorProgress Observe(Guid requestId, string caller, bool cancel)
        {
            var current = journal.Outstanding;
            if (current != null && current.Request.Id == requestId && current.Request.OperatorSid == caller)
            {
                if (cancel && !faulted && activeWork != null)
                    activeWork.Operation.RequestCancellation();
                return ObserveActive();
            }
            var receipt = journal.FindCompleted(requestId);
            return receipt == null || receipt.Request.OperatorSid != caller ?
                new CoordinatorProgress(CoordinatorPhase.Unknown) : CompletedProgress(receipt);
        }

        private CoordinatorProgress ObserveActive()
        {
            return faulted || activeWork == null ? new CoordinatorProgress(CoordinatorPhase.Unresolved, null) :
                CoordinatorProgress.Observe(activeWork.Operation.Snapshot(), false);
        }

        private CoordinatorProgress CompletedProgress(CoordinatorRecord record)
        {
            var progress = record.Progress;
            return new CoordinatorProgress(progress.State, progress.DirectoryReadAttempts, progress.CancellationRequested,
                lastResultId == record.Request.Id && (lastScan != null || lastCheckpoint != null));
        }

        private void WorkerEnded(Task completion)
        {
            lock (gate)
            {
                if (!closing)
                    Refresh();
            }
        }

        private void Refresh()
        {
            if (activeWork == null || faulted)
                return;
            var snapshot = activeWork.Operation.Snapshot();
            if (!snapshot.Settled || snapshot.CleanupState != "Complete")
                return;

            try
            {
                // The worker owns provider and module cleanup. The coordinator also pins the
                // approved checkpoint store until the worker relinquishes its reservation.
                var scan = activeWork.Checkpoint == null ? activeWork.Operation.GetAvailableResult() : null;
                var progress = activeWork.Checkpoint == null ? null : activeWork.Checkpoint.LastCommittedProgress;
                activeWork.Dispose();
                var requestId = journal.Outstanding.Request.Id;
                journal.Complete(CoordinatorProgress.Observe(snapshot, true));
                lastResultId = requestId;
                lastScan = scan;
                lastCheckpoint = progress;
                activeWork = null;
            }
            catch (Exception error)
            {
                if (!IsJournalFailure(error) && !(error is InvalidOperationException))
                    throw;
                // An uncertain terminal write never reopens the machine-wide slot.
                faulted = true;
            }
        }

        private static bool IsJournalFailure(Exception error)
        {
            return error is IOException || error is UnauthorizedAccessException ||
                error is CryptographicException || error is InvalidDataException;
        }

        public ScanResult GetScanResult(Guid requestId)
        {
            lock (gate)
            {
                if (activeWork != null && activeWork.Checkpoint == null && journal.Outstanding.Request.Id == requestId)
                    return activeWork.Operation.GetAvailableResult();
                return lastResultId == requestId ? lastScan : null;
            }
        }

        public CheckpointScanProgress GetCheckpointProgress(Guid requestId)
        {
            lock (gate)
            {
                if (activeWork != null && activeWork.Checkpoint != null && journal.Outstanding.Request.Id == requestId)
                    return activeWork.Checkpoint.LastCommittedProgress;
                return lastResultId == requestId ? lastCheckpoint : null;
            }
        }

        public void Dispose()
        {
            Task listener;
            lock (gate)
            {
                if (disposed)
                    return;
                Refresh();
                if (activeWork != null)
                    throw new InvalidOperationException("The coordinator still owns unsettled work.");
                closing = true;
                stopping.Cancel();
                if (pipe != null)
                    pipe.Dispose();
                listener = server;
            }

            if (listener != null && !((IAsyncResult)listener).AsyncWaitHandle.WaitOne(TimeSpan.FromSeconds(6)))
                throw new InvalidOperationException("The coordinator listener did not stop within its shutdown budget.");
            AggregateException fault = listener == null ? null : listener.Exception;
            lock (gate)
            {
                if (disposed)
                    return;
                if (journal != null)
                    journal.Dispose();
                foreach (var route in routes.Values)
                    route.Dispose();
                if (listener != null)
                    listener.Dispose();
                stopping.Dispose();
                disposed = true;
            }
            if (fault != null)
                throw new IOException("The coordinator listener ended unexpectedly.", fault);
        }

        private static Guid ParseGuid(byte[] frame, int offset)
        {
            var bytes = new byte[16];
            Buffer.BlockCopy(frame, offset, bytes, 0, bytes.Length);
            return new Guid(bytes);
        }

        private sealed class Work : IDisposable
        {
            internal readonly ScanOperation Operation;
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

        private sealed class Route : IDisposable
        {
            internal readonly Guid Id;
            internal readonly string OperatorSid;
            internal readonly byte[] Intent;
            private readonly Operations assessment;
            private readonly Plan plan;
            private readonly CheckpointScanPlan checkpoint;
            private readonly Guid checkpointRequestId;
            private readonly CheckpointProfile storage;
            private readonly bool resume;
            private readonly string storeId;
            private readonly PSCredential credential;

            internal Route(Guid id, string operatorSid, Operations assessment, Plan plan,
                CheckpointScanPlan checkpoint, Guid checkpointRequestId, CheckpointProfile storage,
                bool resume, PSCredential credential)
            {
                if (id == Guid.Empty)
                    throw new ArgumentException("Select a nonempty approved coordinator route.", "id");
                var sid = new SecurityIdentifier(operatorSid);
                if (sid.AccountDomainSid == null || sid.IsWellKnown(WellKnownSidType.AnonymousSid))
                    throw new ArgumentException("Select an explicit Windows operator account SID.", "operatorSid");
                Id = id;
                OperatorSid = sid.Value;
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

            private static byte[] FingerprintDomainPlan(Plan domainPlan)
            {
                var profile = domainPlan.Profile;
                var domain = domainPlan.Domain;
                using (var input = new MemoryStream())
                {
                    using (var writer = new BinaryWriter(input, new UTF8Encoding(false, true), true))
                    {
                        // Domain intent has its own format so existing route receipts still match.
                        writer.Write("ADAnalyzer.CoordinatorRoute.Domain.v1");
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
                        writer.Write(domain.Checks.Count);
                        foreach (var check in domain.Checks)
                        {
                            writer.Write(check.CheckId);
                            writer.Write(check.RuleId);
                            writer.Write(check.AllowPasswordNeverExpires);
                        }

                        WriteOptionalGuid(writer, domainPlan.SubjectGuid);
                        WriteOptionalGuid(writer, domainPlan.OriginalSubjectGuid);
                        writer.Write(domainPlan.AuthorizedRead);
                        writer.Write(domainPlan.EvidenceBoundary);
                        WriteDomainRequest(writer, domainPlan.IdentityRequest);
                        WriteDomainRequest(writer, domainPlan.UserRequest);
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

            internal Work Begin(CheckpointDirectory heldStore, Action beforeDispatch)
            {
                if (checkpoint == null)
                    return new Work(assessment.StartScan(plan, credential, "Start", beforeDispatch));
                var operation = assessment.RunCheckpointStep(checkpoint, checkpointRequestId, storage, credential,
                    resume, beforeDispatch);
                return new Work(operation.Operation, operation, heldStore);
            }

            public void Dispose()
            {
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

        public CoordinatorProgress Status(Guid request)
        {
            return Send(ScanCoordinator.Command.Status, Guid.Empty, request);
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
                return CoordinatorProgress.FromFrame(result);
            }
        }
    }
}
