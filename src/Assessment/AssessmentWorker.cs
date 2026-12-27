using System;
using System.Collections.Generic;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Security;
using System.Threading;
using System.Threading.Tasks;

namespace ADAnalyzer.Assessment
{
    public sealed class ScanProgress
    {
        public string Phase { get; private set; }
        public int DirectoryReadAttempts { get; private set; }
        public int CatalogPopulationAttempts { get; private set; }
        public int CatalogPageAttempts { get; private set; }
        public bool CancellationRequested { get; private set; }
        public bool Settled { get; private set; }
        public bool ResultAvailable { get; private set; }
        public string CleanupState { get; private set; }
        public int Admissions { get { return 1; } }

        internal bool ReadOutstanding { get; private set; }

        internal ScanProgress(string phase, int attempts, bool cancelled, bool settled,
            bool resultAvailable, string cleanupState, bool readOutstanding, int populationAttempts, int pageAttempts)
        {
            Phase = phase;
            DirectoryReadAttempts = attempts;
            CatalogPopulationAttempts = populationAttempts;
            CatalogPageAttempts = pageAttempts;
            CancellationRequested = cancelled;
            Settled = settled;
            ResultAvailable = resultAvailable;
            CleanupState = cleanupState;
            ReadOutstanding = readOutstanding;
        }
    }

    public sealed class ScanOperation : IDisposable
    {
        private readonly object gate = new object();
        private readonly Plan callerPlan;
        private readonly TaskCompletionSource<WorkerCompletion> completion = new TaskCompletionSource<WorkerCompletion>();
        private readonly List<KeyValuePair<string, object>> diagnostics = new List<KeyValuePair<string, object>>();
        private string phase = "Preparing";
        private string cleanupState = "NotStarted";
        private Guid workerRunspace;
        private ScanResult result;
        private CatalogResult catalogResult;
        private int populationAttempts;
        private int pageAttempts;
        private readonly CancellationTokenSource catalogCancellation;
        private Task notification;
        private bool notificationFailed;
        // Child tasks keep the guard without retaining the operation or any catalog evidence.
        private static readonly AsyncLocal<Guid> currentCatalog = new AsyncLocal<Guid>();
        private int attempts;
        private int outstandingReads;
        private bool cancelled;
        private bool settled;

        public Guid Id { get; private set; }
        internal DateTimeOffset CatalogCompletedAt { get; private set; }
        internal object Owner { get; private set; }
        internal DomainBudget Budget { get; private set; }
        internal DomainCheckpointStep DomainStep { get; private set; }
        internal Task Completion { get { return completion.Task; } }

        private readonly PopulationPin populationPin;

        internal void RequirePopulationAuthority()
        {
            if (populationPin != null)
                populationPin.RequireCurrent();
        }

        internal ScanOperation(object owner, Plan plan, PopulationPin populationPin = null,
            DomainCheckpointStep domainStep = null)
        {
            this.populationPin = populationPin;
            Owner = owner;
            callerPlan = plan;
            Budget = DomainBudget.Start(plan.Domain);
            DomainStep = domainStep;
            Id = Guid.NewGuid();
        }

        internal ScanOperation(CatalogProfile owner, CancellationTokenSource source)
        {
            Owner = owner;
            Id = Guid.NewGuid();
            catalogCancellation = source;
        }

        private bool ResultAvailable { get { return result != null || catalogResult != null; } }

        internal ScanProgress Snapshot()
        {
            lock (gate)
                return new ScanProgress(phase, attempts, cancelled, settled, ResultAvailable, cleanupState,
                    outstandingReads != 0, populationAttempts, pageAttempts);
        }

        internal void BindRunspace(Runspace runspace)
        {
            lock (gate)
                workerRunspace = runspace.InstanceId;
        }

        private void RequireIndependentCaller()
        {
            var caller = Runspace.DefaultRunspace;
            lock (gate)
            {
                if ((!settled && currentCatalog.Value == Id) || (caller != null && caller.InstanceId == workerRunspace))
                    throw new InvalidOperationException("The scan worker cannot wait for or dispose of its own operation.");
            }
        }

        public void Dispose()
        {
            RequireIndependentCaller();
            lock (gate)
            {
                if (!settled)
                    throw new InvalidOperationException("The scan operation still owns unsettled work.");
            }
        }

        internal ScanProgress Shutdown(TimeSpan timeout)
        {
            RequireIndependentCaller();
            if (timeout < TimeSpan.Zero || timeout > TimeSpan.FromSeconds(30))
                throw new ArgumentOutOfRangeException("timeout", "Select a shutdown timeout of zero to 30 seconds.");
            RequestCancellation();
            completion.Task.Wait(timeout);
            return Snapshot();
        }

        internal ScanResult GetAvailableResult()
        {
            lock (gate)
                return result;
        }

        internal CatalogResult GetAvailableCatalogResult()
        {
            lock (gate)
                return catalogResult;
        }

        internal bool RequestCancellation()
        {
            lock (gate)
            {
                if (settled || cancelled || ResultAvailable || cleanupState == "Pending" ||
                    (catalogCancellation != null && cleanupState == "Running"))
                    return false;
                // Token registrations can block. Notify outside the caller and retain capacity until they return.
                if (catalogCancellation != null)
                    notification = Task.Run((Action)NotifyCatalogCancellation);
                cancelled = true;
                phase = "Cancelling";
                return true;
            }
        }

        private void NotifyCatalogCancellation()
        {
            var previous = currentCatalog.Value;
            currentCatalog.Value = Id;
            try { catalogCancellation.Cancel(); }
            catch (AggregateException)
            {
                // Cancel has invoked every registration. Surface the fault without retaining a settled slot.
                notificationFailed = true;
            }
            finally { currentCatalog.Value = previous; }
        }

        internal TReply ReadCatalog<TRequest, TReply>(Func<TRequest, TReply> reader,
            TRequest request, bool population)
        {
            lock (gate)
            {
                RequireActive();
                phase = "Collecting";
                if (population)
                    populationAttempts++;
                else
                    pageAttempts++;
                outstandingReads++;
            }
            try { return reader(request); }
            finally { EndRead(); }
        }

        internal WorkerCompletion ExecuteCatalog(CatalogProfile profile, bool overlap, Action beforeExecution, Action prepare)
        {
            var outcome = new WorkerCompletion();
            var previous = currentCatalog.Value;
            currentCatalog.Value = Id;
            try
            {
                ScanWorker.RequireStartupPolicy();
                // Persist explicit recording intent even when collection makes no provider calls.
                if (prepare != null)
                    prepare();
                var evaluation = profile.Execute(this, catalogCancellation.Token, overlap, beforeExecution);
                lock (gate)
                {
                    RequireActive();
                    catalogResult = evaluation;
                }
            }
            catch (Exception)
            {
                // A provider's exception can carry opaque evidence and does not prove user cancellation.
                outcome.Error = new InvalidOperationException("The packaged catalog worker failed.");
            }
            finally
            {
                BeginCleanup();
                try
                {
                    if (notification != null)
                        notification.GetAwaiter().GetResult();
                }
                finally
                {
                    currentCatalog.Value = previous;
                    catalogCancellation.Dispose();
                }
            }
            return outcome;
        }

        internal CatalogResult GetCatalogResult()
        {
            WaitForResult(null, null, null);
            return catalogResult;
        }

        internal bool CancellationRequested
        {
            get
            {
                lock (gate)
                    return cancelled;
            }
        }

        internal void RequireActive()
        {
            lock (gate)
            {
                if (cancelled)
                    throw new OperationCanceledException("The assessment scan was cancelled.");
            }
        }

        internal void BeforeDirectoryRead()
        {
            TryBeginRead(null, 0, 0);
        }

        internal bool TryBeginRead(DomainBudget budget, int pageSize, int checks)
        {
            lock (gate)
            {
                // The committed handoff may finish after cancellation. No later handoff can win.
                RequireActive();
                RequirePopulationAuthority();
                if (budget != null && !budget.TryBeginRead(pageSize, checks))
                    return false;
                phase = "Collecting";
                attempts++;
                outstandingReads++;
                return true;
            }
        }

        // A cancelled handoff still owns its synchronous read until the provider returns or throws.
        internal void EndRead()
        {
            lock (gate)
                outstandingReads--;
        }

        internal void BeforeEvaluation()
        {
            lock (gate)
            {
                RequireActive();
                phase = "Evaluating";
            }
        }

        internal void BeginCleanup()
        {
            lock (gate)
            {
                cleanupState = "Running";
                if (!cancelled)
                    phase = "Settling";
            }
        }

        internal ScanResult PublishResult(ScanResult evaluation, bool preserveWorkerPlan = false)
        {
            lock (gate)
            {
                RequireActive();
                result = preserveWorkerPlan ? evaluation : evaluation.WithPlan(callerPlan);
                return result;
            }
        }

        internal void RecordDiagnostic(string stream, object message)
        {
            lock (gate)
                diagnostics.Add(new KeyValuePair<string, object>(stream, message));
        }

        internal void RecordInformation(InformationRecord information)
        {
            RecordDiagnostic("Information", CopyInformation(information));
        }

        private static InformationRecord CopyInformation(InformationRecord information)
        {
            // Keep the producer's message and tags without evaluating lazy host metadata.
            object message = information.MessageData;
            if (message != null && message.GetType() == typeof(HostInformationMessage))
            {
                var hostMessage = (HostInformationMessage)message;
                message = new HostInformationMessage
                {
                    Message = hostMessage.Message,
                    ForegroundColor = hostMessage.ForegroundColor,
                    BackgroundColor = hostMessage.BackgroundColor,
                    NoNewLine = hostMessage.NoNewLine
                };
            }
            var detached = new InformationRecord(message, information.Source)
            {
                TimeGenerated = information.TimeGenerated
            };
            detached.Tags.AddRange(information.Tags);
            return detached;
        }

        private bool ReadDiagnostic(int position, out KeyValuePair<string, object> diagnostic)
        {
            lock (gate)
            {
                if (position < diagnostics.Count)
                {
                    diagnostic = diagnostics[position];
                    return true;
                }
            }
            diagnostic = default(KeyValuePair<string, object>);
            return false;
        }

        private void EmitDiagnostics(Action<string, string> emit,
            Action<InformationRecord> emitInformation, ref int position)
        {
            if (emit == null && emitInformation == null)
                return;
            KeyValuePair<string, object> diagnostic;
            while (ReadDiagnostic(position, out diagnostic))
            {
                var information = diagnostic.Value as InformationRecord;
                if (information != null)
                {
                    if (emitInformation != null)
                        emitInformation(CopyInformation(information));
                }
                else if (emit != null)
                    emit(diagnostic.Key, (string)diagnostic.Value);
                position++;
            }
        }

        internal void Complete(WorkerCompletion outcome, Action release)
        {
            lock (gate)
            {
                if (outcome.CleanupPending)
                {
                    phase = "CleanupPending";
                    cleanupState = "Pending";
                }
                else
                {
                    settled = true;
                    cleanupState = notificationFailed ? "NotificationFailed" : "Complete";
                    if (cancelled)
                    {
                        outcome.Result = null;
                        outcome.Error = new OperationCanceledException("The assessment scan was cancelled.");
                    }
                    phase = cancelled ? "Cancelled" : outcome.Error == null ? "Completed" : "Failed";
                    if (phase == "Completed" && catalogResult != null)
                        CatalogCompletedAt = DateTimeOffset.UtcNow;
                    release();
                }
                completion.SetResult(outcome);
            }
        }

        internal ScanResult GetResult(Action observeCaller, Action<string, string> emit,
            Action<InformationRecord> emitInformation)
        {
            return WaitForResult(observeCaller, emit, emitInformation).Result;
        }

        private WorkerCompletion WaitForResult(Action observeCaller, Action<string, string> emit,
            Action<InformationRecord> emitInformation)
        {
            RequireIndependentCaller();
            WorkerCompletion outcome;
            int position = 0;
            try
            {
                if (observeCaller != null)
                {
                    do
                    {
                        observeCaller();
                        EmitDiagnostics(emit, emitInformation, ref position);
                    }
                    while (!completion.Task.Wait(50));
                    observeCaller();
                }
                outcome = completion.Task.GetAwaiter().GetResult();
                EmitDiagnostics(emit, emitInformation, ref position);
            }
            catch
            {
                RequestCancellation();
                throw;
            }

            if (outcome.Error != null)
                throw outcome.Error;
            return outcome;
        }
    }

    // The envelope crosses the runspace boundary with immutable inputs.
    public sealed class ScanWork
    {
        private readonly Guid? subject;
        private readonly Guid? originalSubject;
        private readonly Plan domainIntent;
        private readonly ScanOperation operation;
        private readonly CheckpointStep checkpoint;
        private readonly Action beforeExecution;
        private int executed;

        public Profile Profile { get; private set; }
        internal bool ModuleCleanupPending { get; private set; }

        public bool UsesCheckpoint { get { return checkpoint != null; } }
        internal CheckpointStep CheckpointOwnership { get { return checkpoint; } }

        internal ScanWork(Plan plan, ScanOperation operation, CheckpointStep checkpoint = null, Action beforeExecution = null)
        {
            this.beforeExecution = beforeExecution;
            Profile = plan.Profile;
            subject = plan.SubjectGuid;
            originalSubject = plan.OriginalSubjectGuid;
            if (plan.Domain != null)
                domainIntent = plan.DetachDomainIntent();
            this.operation = operation;
            this.checkpoint = checkpoint;
        }

        public bool UsesPopulation { get { return Profile.Domain != null && Profile.Domain.OneLevel; } }

        public ScanResult Execute(Operations assessment, PSCredential credential)
        {
            return Execute(assessment, credential, null);
        }

        public ScanResult Execute(Operations assessment, PSCredential credential, Func<PSCredential, object> openPopulation)
        {
            if (checkpoint != null || assessment == null || Interlocked.Exchange(ref executed, 1) != 0)
                throw new InvalidOperationException("The worker requires one new assessment execution.");

            operation.RequireActive();
            if (beforeExecution != null)
            {
                beforeExecution();
                operation.RequireActive();
            }
            var result = assessment.ScanInWorker(Profile, subject, originalSubject, credential, operation, domainIntent, openPopulation);
            return operation.PublishResult(result);
        }

        public ScanResult ExecuteCheckpoint(PSCredential credential,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            if (checkpoint == null || dispatch == null || Interlocked.Exchange(ref executed, 1) != 0)
                throw new InvalidOperationException("The worker requires one new checkpoint step.");
            operation.RequireActive();
            var result = checkpoint.Execute(operation, credential, dispatch);
            return operation.PublishResult(result, preserveWorkerPlan: true);
        }

        internal void CompleteCheckpoint()
        {
            if (checkpoint != null)
                checkpoint.Complete();
        }

        public void BeginCleanup()
        {
            ModuleCleanupPending = true;
            operation.BeginCleanup();
        }

        public void CompleteModuleCleanup()
        {
            ModuleCleanupPending = false;
        }
    }

    internal sealed class WorkerCompletion
    {
        internal ScanResult Result;
        internal Exception Error;
        internal bool CleanupPending;
        internal void Capture(PSObject item, ScanOperation operation, bool captureInformation)
        {
            var value = item.BaseObject;
            var verbose = value as VerboseRecord;
            var warning = value as WarningRecord;
            var debug = value as DebugRecord;
            var information = value as InformationRecord;
            if (verbose != null)
                operation.RecordDiagnostic("Verbose", verbose.Message);
            else if (warning != null)
                operation.RecordDiagnostic("Warning", warning.Message);
            else if (debug != null)
                operation.RecordDiagnostic("Debug", debug.Message);
            else if (information != null)
            {
                if (captureInformation)
                    operation.RecordInformation(information);
            }
            else if (Result == null && value is ScanResult)
                Result = (ScanResult)value;
            else
                throw new InvalidOperationException("The scan worker did not return exactly one assessment result.");
        }
    }

    internal sealed class ScanWorker
    {
        private static readonly SemaphoreSlim Capacity = new SemaphoreSlim(1, 1);
        private static object retainedCleanup;
        private readonly string manifest;
        private readonly Action observeCaller;
        private readonly Action<string, string> emit;
        private readonly Action<InformationRecord> emitInformation;

        internal ScanWorker(string manifest, Action observeCaller, Action<string, string> emit,
            Action<InformationRecord> emitInformation)
        {
            if (string.IsNullOrEmpty(manifest) || !Path.IsPathRooted(manifest) ||
                Path.GetFileName(manifest) != "ADEnvironment.psd1")
                throw new ArgumentException("The worker requires the owning package manifest.", "manifest");

            this.manifest = manifest;
            this.observeCaller = observeCaller;
            this.emit = emit;
            this.emitInformation = emitInformation;
        }

        internal static IDisposable ReserveForegroundRead()
        {
            if (Volatile.Read(ref retainedCleanup) != null || !Capacity.Wait(0))
                throw new InvalidOperationException("The packaged scan worker is at capacity.");
            return new ForegroundReadReservation();
        }

        private sealed class ForegroundReadReservation : IDisposable
        {
            private int released;

            public void Dispose()
            {
                if (Interlocked.Exchange(ref released, 1) == 0)
                    Capacity.Release();
            }
        }

        internal static void RequireStartupPolicy()
        {
            if (Environment.GetEnvironmentVariable("ADPS_LoadDefaultDrive") != "0")
                throw new InvalidOperationException("Set ADPS_LoadDefaultDrive to 0 before using the packaged scan worker.");
        }

        internal static ScanOperation StartCatalog(CatalogProfile profile, bool overlap, Action beforeDispatch = null,
            Action beforeExecution = null, Action prepare = null)
        {
            RequireStartupPolicy();
            var reservation = ReserveForegroundRead();
            CancellationTokenSource source = null;
            try
            {
                source = new CancellationTokenSource();
                var operation = new ScanOperation(profile, source);
                Queue(operation, () => operation.ExecuteCatalog(profile, overlap, beforeExecution, prepare),
                    reservation.Dispose, beforeDispatch);
                return operation;
            }
            catch
            {
                if (source != null)
                    source.Dispose();
                reservation.Dispose();
                throw;
            }
        }

        private static void Queue(ScanOperation operation, Func<WorkerCompletion> execute, Action release,
            Action beforeDispatch)
        {
            var task = new Task<WorkerCompletion>(execute);
            task.ContinueWith(ended =>
            {
                var outcome = ended.Status == TaskStatus.RanToCompletion ? ended.Result : new WorkerCompletion
                {
                    Error = new InvalidOperationException("The scan worker ended without confirming cleanup.",
                        operation.Owner is CatalogProfile ? null : ended.Exception),
                    CleanupPending = true
                };
                operation.Complete(outcome, release);
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            if (beforeDispatch != null)
                beforeDispatch();
            task.Start(TaskScheduler.Default);
        }

        internal ScanOperation Start(Plan plan, PSCredential credential, object owner, CheckpointStep checkpoint = null,
            Action beforeDispatch = null, PopulationPin populationPin = null, DomainCheckpointStep domainStep = null,
            Action beforeExecution = null)
        {
            RequireStartupPolicy();
            SecureString password = null;
            bool ownsCapacity = false;
            try
            {
                try
                {
                    password = credential.Password.Copy();
                }
                catch (ObjectDisposedException error)
                {
                    throw new ArgumentException("The worker requires a usable PowerShell credential.", "credential", error);
                }
                password.MakeReadOnly();
                if (Volatile.Read(ref retainedCleanup) != null)
                    throw new InvalidOperationException("A packaged scan worker is holding capacity for pending cleanup.");
                ownsCapacity = Capacity.Wait(0);
                if (!ownsCapacity)
                    throw new InvalidOperationException("The packaged scan worker is at capacity.");

                var workerCredential = new PSCredential(credential.UserName, password);
                var operation = new ScanOperation(owner, plan, populationPin, domainStep);
                var work = new ScanWork(plan, operation, checkpoint, beforeExecution);
                Queue(operation, () => Execute(work, workerCredential, operation), () => Capacity.Release(), beforeDispatch);
                return operation;
            }
            catch
            {
                if (password != null)
                    password.Dispose();
                if (ownsCapacity)
                    Capacity.Release();
                throw;
            }
        }

        internal ScanResult GetResult(ScanOperation operation)
        {
            // Observe foreground Stop while leaving the worker in charge of settlement.
            bool hasCaller = Runspace.DefaultRunspace != null;
            return operation.GetResult(hasCaller ? observeCaller : null, hasCaller ? emit : null,
                hasCaller ? emitInformation : null);
        }

        private WorkerCompletion Execute(ScanWork work, PSCredential credential, ScanOperation operation)
        {
            var outcome = new WorkerCompletion();
            Runspace runspace = null;
            PowerShell shell = null;
            try
            {
                operation.RequireActive();
                RequireStartupPolicy();
                runspace = RunspaceFactory.CreateRunspace(InitialSessionState.CreateDefault2());
                runspace.ThreadOptions = PSThreadOptions.ReuseThread;
                operation.BindRunspace(runspace);
                runspace.Open();
                shell = PowerShell.Create();
                shell.Runspace = runspace;
                shell.AddScript(InvokeScan).AddArgument(manifest).AddArgument(work).AddArgument(credential);
                bool captureInformation = emitInformation != null;
                using (var output = new PSDataCollection<PSObject>())
                {
                    // Capture diagnostics while the provider and cleanup still belong to this operation.
                    output.DataAdded += (sender, added) => outcome.Capture(output[added.Index], operation, captureInformation);
                    shell.Invoke<PSObject, PSObject>(null, output, null);
                }
                if (shell.HadErrors || outcome.Result == null)
                    throw new InvalidOperationException("The scan worker did not return a successful assessment.");
            }
            catch (Exception error)
            {
                outcome.Error = new InvalidOperationException("The packaged scan worker failed.", error);
            }
            finally
            {
                operation.BeginCleanup();
                bool shellDisposed = TryDispose(ref shell);
                bool runspaceDisposed = TryDispose(ref runspace);
                var password = credential.Password;
                // Retire the credential once the engine is closed, even if module removal was not acknowledged.
                bool resourcesDisposed = shellDisposed && runspaceDisposed && TryDispose(ref password);
                bool cleanupPending = !resourcesDisposed || work.ModuleCleanupPending;
                if (!cleanupPending)
                {
                    try
                    {
                        work.CompleteCheckpoint();
                        if (operation.DomainStep != null)
                            operation.DomainStep.Close(operation.Snapshot().ReadOutstanding);
                    }
                    catch (Exception error)
                    {
                        outcome.Error = new InvalidOperationException("The checkpoint could not confirm terminal settlement.",
                            outcome.Error == null ? error : new AggregateException(outcome.Error, error));
                        cleanupPending = true;
                    }
                }
                if (cleanupPending)
                {
                    // Keep the charge and only the resources whose disposal is still uncertain.
                    Volatile.Write(ref retainedCleanup, work.UsesCheckpoint
                        ? new object[] { shell, runspace, password, work.CheckpointOwnership }
                        : new object[] { shell, runspace, password, operation });
                    outcome.CleanupPending = true;
                    if (outcome.Error == null)
                        outcome.Error = new InvalidOperationException("Packaged scan worker cleanup remains pending.");
                }
            }
            return outcome;
        }

        private static bool TryDispose<T>(ref T resource) where T : class, IDisposable
        {
            if (resource == null)
                return true;
            try
            {
                resource.Dispose();
                resource = null;
                return true;
            }
            catch
            {
                return false;
            }
        }

        private const string InvokeScan = @"
param($Manifest, $Work, $Credential)
$ErrorActionPreference = 'Stop'
$VerbosePreference = 'Continue'
$DebugPreference = 'Continue'
& {
    $module = Microsoft.PowerShell.Core\Import-Module -Name $Manifest -PassThru -DisableNameChecking -Verbose:$false -Debug:$false
    try {
        & $module {
            param($Work, $Credential)
            Initialize-ADAnalyzerAssessmentTypes

            if ($Work.UsesCheckpoint) {
                $dispatch = [Action[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryReadResponse]] {
                    param($Request, [pscredential]$SelectedCredential, $Response)

                    Invoke-ADAnalyzerAuthorizedDirectoryRead -Request $Request -Credential $SelectedCredential -Response $Response
                }
                $Work.ExecuteCheckpoint($Credential, $dispatch)
            }
            else {
                $analyzer = New-ADAnalyzerAssessmentInstance -Configuration $Work.Profile
                if ($Work.UsesPopulation) {
                    $open = [Func[pscredential, object]] {
                        param([pscredential]$Selected)
                        Open-ADAnalyzerPopulationSession -Credential $Selected
                    }
                    $Work.Execute($analyzer.Assessment, $Credential, $open)
                }
                else {
                    $Work.Execute($analyzer.Assessment, $Credential)
                }
            }
        } $Work $Credential
    }
    finally {
        $Work.BeginCleanup()
        Microsoft.PowerShell.Core\Remove-Module -ModuleInfo $module -ErrorAction Stop -Verbose:$false -Debug:$false
        $Work.CompleteModuleCleanup()
    }
} 3>&1 4>&1 5>&1 6>&1
";
    }
}
