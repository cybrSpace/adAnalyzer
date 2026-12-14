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

        internal ScanProgress(string phase, int attempts, bool cancelled, bool settled)
        {
            Phase = phase;
            DirectoryReadAttempts = attempts;
            CancellationRequested = cancelled;
            Settled = settled;
        }
    }

    public sealed class ScanOperation
    {
        private readonly object gate = new object();
        private readonly TaskCompletionSource<WorkerCompletion> completion = new TaskCompletionSource<WorkerCompletion>();
        private string phase = "Preparing";
        private int attempts;
        private bool cancelled;
        private bool settled;

        public Guid Id { get; private set; }
        internal object Owner { get; private set; }

        internal ScanOperation(object owner)
        {
            Owner = owner;
            Id = Guid.NewGuid();
        }

        internal ScanProgress Snapshot()
        {
            lock (gate)
                return new ScanProgress(phase, attempts, cancelled, settled);
        }

        internal bool RequestCancellation()
        {
            lock (gate)
            {
                if (settled || cancelled || phase == "CleanupPending")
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
                if (!cancelled)
                    phase = "Settling";
            }
        }

        internal void Complete(WorkerCompletion outcome, Action release)
        {
            lock (gate)
            {
                if (outcome.CleanupPending)
                {
                    phase = "CleanupPending";
                }
                else
                {
                    settled = true;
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
            try
            {
                if (observeCaller != null)
                {
                    while (!completion.Task.Wait(50))
                        observeCaller();
                    observeCaller();
                }
                var outcome = completion.Task.GetAwaiter().GetResult();
                if (emit != null)
                {
                    foreach (var message in outcome.Messages)
                        emit(message.Key, message.Value);
                }
                if (outcome.Error != null)
                    throw outcome.Error;
                return outcome.Result;
            }
            catch (PipelineStoppedException)
            {
                RequestCancellation();
                throw;
            }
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
            return assessment.ScanInWorker(Profile, subject, originalSubject, credential, operation);
        }

        public void BeginCleanup()
        {
            operation.BeginCleanup();
        }
    }

    internal sealed class WorkerCompletion
    {
        internal ScanResult Result;
        internal Exception Error;
        internal bool CleanupPending;
        internal readonly List<KeyValuePair<string, string>> Messages = new List<KeyValuePair<string, string>>();

        internal void Capture(PSObject item)
        {
            var value = item.BaseObject;
            var verbose = value as VerboseRecord;
            var warning = value as WarningRecord;
            var debug = value as DebugRecord;
            if (verbose != null)
                Messages.Add(new KeyValuePair<string, string>("Verbose", verbose.Message));
            else if (warning != null)
                Messages.Add(new KeyValuePair<string, string>("Warning", warning.Message));
            else if (debug != null)
                Messages.Add(new KeyValuePair<string, string>("Debug", debug.Message));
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
            if (Volatile.Read(ref retainedCleanup) != null)
                throw new InvalidOperationException("A packaged scan worker is holding capacity for pending cleanup.");
            if (!Capacity.Wait(0))
                throw new InvalidOperationException("The packaged scan worker is at capacity.");

            SecureString password = null;
            try
            {
                password = credential.Password.Copy();
                password.MakeReadOnly();
                var workerCredential = new PSCredential(credential.UserName, password);
                var operation = new ScanOperation(owner);
                var work = new ScanWork(plan, operation);
                var task = new Task<WorkerCompletion>(() => Execute(work, workerCredential, operation));
                task.ContinueWith(ended =>
                {
                    var outcome = ended.Status == TaskStatus.RanToCompletion ? ended.Result :
                        new WorkerCompletion { Error = new InvalidOperationException("The scan worker did not complete.") };
                    if (outcome.Result != null)
                        outcome.Result = outcome.Result.WithPlan(plan);
                    operation.Complete(outcome, () => Capacity.Release());
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                task.Start(TaskScheduler.Default);
                return operation;
            }
            catch
            {
                if (password != null)
                    password.Dispose();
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
                runspace.Open();
                shell = PowerShell.Create();
                shell.Runspace = runspace;
                shell.AddScript(InvokeScan).AddArgument(manifest).AddArgument(work).AddArgument(credential);
                foreach (var item in shell.Invoke())
                    outcome.Capture(item);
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
                bool clean = TryDispose(shell);
                clean = TryDispose(runspace) && clean;
                if (!clean)
                {
                    // A failed cleanup retains the charge and resources.
                    Volatile.Write(ref retainedCleanup, new object[] { shell, runspace, credential });
                    outcome.CleanupPending = true;
                    if (outcome.Error == null)
                        outcome.Error = new InvalidOperationException("Packaged scan worker cleanup remains pending.");
                }
                else
                {
                    credential.Password.Dispose();
                }
            }
            return outcome;
        }

        private static bool TryDispose(IDisposable resource)
        {
            if (resource == null)
                return true;
            try
            {
                resource.Dispose();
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
    $module = Microsoft.PowerShell.Core\Import-Module -Name $Manifest -PassThru -DisableNameChecking
    try {
        & $module {
            param($Work, $Credential)

            $analyzer = New-ADAnalyzerAssessmentInstance -Configuration $Work.Profile
            $Work.Execute($analyzer.Assessment, $Credential)
        } $Work $Credential
    }
    finally {
        $Work.BeginCleanup()
        Microsoft.PowerShell.Core\Remove-Module -ModuleInfo $module -ErrorAction Stop
    }
} 3>&1 4>&1 5>&1
";
    }
}
