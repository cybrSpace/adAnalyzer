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
        public bool CancellationRequested { get; private set; }
        public bool Settled { get; private set; }
        public bool ResultAvailable { get; private set; }
        public string CleanupState { get; private set; }
        public int Admissions { get { return 1; } }

        internal ScanProgress(string phase, int attempts, bool cancelled, bool settled,
            bool resultAvailable, string cleanupState)
        {
            Phase = phase;
            DirectoryReadAttempts = attempts;
            CancellationRequested = cancelled;
            Settled = settled;
            ResultAvailable = resultAvailable;
            CleanupState = cleanupState;
        }
    }

    public sealed class ScanOperation : IDisposable
    {
        private readonly object gate = new object();
        private readonly Plan callerPlan;
        private readonly TaskCompletionSource<WorkerCompletion> completion = new TaskCompletionSource<WorkerCompletion>();
        private readonly List<KeyValuePair<string, string>> diagnostics = new List<KeyValuePair<string, string>>();
        private string phase = "Preparing";
        private string cleanupState = "NotStarted";
        private Guid workerRunspace;
        private ScanResult result;
        private int attempts;
        private bool cancelled;
        private bool settled;

        public Guid Id { get; private set; }
        internal object Owner { get; private set; }

        internal ScanOperation(object owner, Plan plan)
        {
            Owner = owner;
            callerPlan = plan;
            Id = Guid.NewGuid();
        }

        internal ScanProgress Snapshot()
        {
            lock (gate)
                return new ScanProgress(phase, attempts, cancelled, settled, result != null, cleanupState);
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
                if (caller != null && caller.InstanceId == workerRunspace)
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

        internal bool RequestCancellation()
        {
            lock (gate)
            {
                if (settled || cancelled || result != null || cleanupState == "Pending")
                    return false;
                cancelled = true;
                phase = "Cancelling";
                return true;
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
            lock (gate)
            {
                // The committed handoff may finish after cancellation. No later handoff can win.
                RequireActive();
                phase = "Collecting";
                attempts++;
            }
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

        internal ScanResult PublishResult(ScanResult evaluation)
        {
            lock (gate)
            {
                RequireActive();
                result = evaluation.WithPlan(callerPlan);
                return result;
            }
        }

        internal void RecordDiagnostic(string stream, string message)
        {
            lock (gate)
                diagnostics.Add(new KeyValuePair<string, string>(stream, message));
        }

        private bool ReadDiagnostic(int position, out KeyValuePair<string, string> diagnostic)
        {
            lock (gate)
            {
                if (position < diagnostics.Count)
                {
                    diagnostic = diagnostics[position];
                    return true;
                }
            }
            diagnostic = default(KeyValuePair<string, string>);
            return false;
        }

        private void EmitDiagnostics(Action<string, string> emit, ref int position)
        {
            if (emit == null)
                return;
            KeyValuePair<string, string> diagnostic;
            while (ReadDiagnostic(position, out diagnostic))
            {
                emit(diagnostic.Key, diagnostic.Value);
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
                    cleanupState = "Complete";
                    if (cancelled)
                    {
                        outcome.Result = null;
                        outcome.Error = new OperationCanceledException("The assessment scan was cancelled.");
                    }
                    phase = cancelled ? "Cancelled" : outcome.Error == null ? "Completed" : "Failed";
                    release();
                }
                completion.SetResult(outcome);
            }
        }

        internal ScanResult GetResult(Action observeCaller, Action<string, string> emit)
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
                        EmitDiagnostics(emit, ref position);
                    }
                    while (!completion.Task.Wait(50));
                    observeCaller();
                }
                outcome = completion.Task.GetAwaiter().GetResult();
                EmitDiagnostics(emit, ref position);
            }
            catch
            {
                RequestCancellation();
                throw;
            }

            if (outcome.Error != null)
                throw outcome.Error;
            return outcome.Result;
        }
    }

    // The envelope crosses the runspace boundary with immutable inputs.
    public sealed class ScanWork
    {
        private readonly Guid? subject;
        private readonly Guid? originalSubject;
        private readonly ScanOperation operation;
        private int executed;

        public Profile Profile { get; private set; }
        internal bool ModuleCleanupPending { get; private set; }

        internal ScanWork(Plan plan, ScanOperation operation)
        {
            Profile = plan.Profile;
            subject = plan.SubjectGuid;
            originalSubject = plan.OriginalSubjectGuid;
            this.operation = operation;
        }

        public ScanResult Execute(Operations assessment, PSCredential credential)
        {
            if (assessment == null || Interlocked.Exchange(ref executed, 1) != 0)
                throw new InvalidOperationException("The worker requires one new assessment execution.");

            operation.RequireActive();
            var result = assessment.ScanInWorker(Profile, subject, originalSubject, credential, operation);
            return operation.PublishResult(result);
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
        internal void Capture(PSObject item, ScanOperation operation)
        {
            var value = item.BaseObject;
            var verbose = value as VerboseRecord;
            var warning = value as WarningRecord;
            var debug = value as DebugRecord;
            if (verbose != null)
                operation.RecordDiagnostic("Verbose", verbose.Message);
            else if (warning != null)
                operation.RecordDiagnostic("Warning", warning.Message);
            else if (debug != null)
                operation.RecordDiagnostic("Debug", debug.Message);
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

        internal ScanWorker(string manifest, Action observeCaller, Action<string, string> emit)
        {
            if (string.IsNullOrEmpty(manifest) || !Path.IsPathRooted(manifest) ||
                Path.GetFileName(manifest) != "ADEnvironment.psd1")
                throw new ArgumentException("The worker requires the owning package manifest.", "manifest");

            this.manifest = manifest;
            this.observeCaller = observeCaller;
            this.emit = emit;
        }

        private static void RequireStartupPolicy()
        {
            if (Environment.GetEnvironmentVariable("ADPS_LoadDefaultDrive") != "0")
                throw new InvalidOperationException("Set ADPS_LoadDefaultDrive to 0 before using the packaged scan worker.");
        }

        internal ScanOperation Start(Plan plan, PSCredential credential, object owner)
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
                var operation = new ScanOperation(owner, plan);
                var work = new ScanWork(plan, operation);
                var task = new Task<WorkerCompletion>(() => Execute(work, workerCredential, operation));
                task.ContinueWith(ended =>
                {
                    var outcome = ended.Status == TaskStatus.RanToCompletion ? ended.Result : new WorkerCompletion
                    {
                        Error = new InvalidOperationException("The scan worker ended without confirming cleanup.", ended.Exception),
                        CleanupPending = true
                    };
                    operation.Complete(outcome, () => Capacity.Release());
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                task.Start(TaskScheduler.Default);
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
            return operation.GetResult(hasCaller ? observeCaller : null, hasCaller ? emit : null);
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
                using (var output = new PSDataCollection<PSObject>())
                {
                    // Capture diagnostics while the provider and cleanup still belong to this operation.
                    output.DataAdded += (sender, added) => outcome.Capture(output[added.Index], operation);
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
                if (!resourcesDisposed || work.ModuleCleanupPending)
                {
                    // Keep the charge and only the resources whose disposal is still uncertain.
                    Volatile.Write(ref retainedCleanup, new object[] { shell, runspace, password });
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

            $analyzer = New-ADAnalyzerAssessmentInstance -Configuration $Work.Profile
            $Work.Execute($analyzer.Assessment, $Credential)
        } $Work $Credential
    }
    finally {
        $Work.BeginCleanup()
        Microsoft.PowerShell.Core\Remove-Module -ModuleInfo $module -ErrorAction Stop -Verbose:$false -Debug:$false
        $Work.CompleteModuleCleanup()
    }
} 3>&1 4>&1 5>&1
";
    }
}
