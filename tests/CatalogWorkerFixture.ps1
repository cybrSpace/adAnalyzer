# Close the two delegate signatures over the package's actual in-memory types.
# No worker thread runs a PowerShell callback, and only the fixture owns the barriers.
Add-Type -TypeDefinition @'
using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;

public sealed class SyntheticCatalogSource<TRequest, TReply>
{
    public readonly ConcurrentQueue<object> Calls = new ConcurrentQueue<object>();
    public ConcurrentQueue<string> Order;
    public Hashtable Inputs;
    public int HoldAt, ConfiguredReads;
    public int SuppliedRows, SuppliedFacts, FactTextBytes;
    public bool HoldAfterCapture;
    public string LastHeldReply;
    public int HoldSeconds = 45;
    public ManualResetEventSlim Entered, Release;
    public bool WrongThread, TimedOut, RejectedSelfWait;
    public object Owner, Operation;
    public ManualResetEventSlim TrySelfWait, CheckedSelfWait;
    public Exception ProviderFailure;
    private void TryWait()
    {
        try { Owner.GetType().GetMethod("GetResult").Invoke(Owner, new object[] { Operation }); }
        catch (System.Reflection.TargetInvocationException error)
        {
            var reason = error.GetBaseException();
            if (!(reason is InvalidOperationException) || !reason.Message.Contains("its own operation")) return;
            try { ((IDisposable)Operation).Dispose(); }
            catch (InvalidOperationException failure)
            {
                RejectedSelfWait = failure.Message.Contains("its own operation");
            }
        }
    }
    public ManualResetEventSlim Notifying, FinishNotification;
    public int Notifications;
    private void OnCancel()
    {
        Interlocked.Increment(ref Notifications);
        Notifying.Set();
        if (!FinishNotification.Wait(TimeSpan.FromSeconds(45))) TimedOut = true;
        throw new InvalidOperationException("Synthetic observer fault");
    }
    private readonly int caller = Thread.CurrentThread.ManagedThreadId;
    public Func<TRequest, TReply> Callback { get { return Read; } }

    private static object Field(TRequest request, string name)
    {
        return typeof(TRequest).GetProperty(name).GetValue(request, null);
    }

    // A cancelled request refuses new capture. Hold an already formed reply at the return boundary.
    private void HoldReply(string method)
    {
        LastHeldReply = method;
        Entered.Set();
        if (!Release.Wait(TimeSpan.FromSeconds(HoldSeconds)))
        {
            TimedOut = true;
            throw new TimeoutException();
        }
    }

    public TReply Read(TRequest request)
    {
        Calls.Enqueue(request);
        if (Thread.CurrentThread.ManagedThreadId == caller) WrongThread = true;
        var family = (string)Field(request, "Family");
        bool proof = typeof(TRequest).Name == "CatalogPopulationRequest";
        var key = proof ? family : family + "/" + (string)Field(request, "ContinuationToken");
        Order.Enqueue((proof ? "proof/" : "page/") + key);
        bool held = HoldAt == Calls.Count;
        if (held && !HoldAfterCapture)
        {
            var token = (CancellationToken)Field(request, "CancellationToken");
            if (Notifying != null) token.Register(OnCancel);
            Entered.Set();
            if (TrySelfWait != null)
            {
                if (!TrySelfWait.Wait(20000) ||
                    !Task.Factory.StartNew(TryWait, CancellationToken.None, TaskCreationOptions.None,
                        TaskScheduler.Default).Wait(10000)) TimedOut = true;
                CheckedSelfWait.Set();
            }
            if (!Release.Wait(TimeSpan.FromSeconds(HoldSeconds)))
            {
                TimedOut = true;
                throw new TimeoutException();
            }
        }
        var response = (Hashtable)Inputs[key];
        if (response == null) throw new InvalidOperationException("Unapproved synthetic request.");
        string method = (string)response["Reply"];
        if (method == "Throw") throw ProviderFailure;
        if (method == "Missing")
        {
            if (held && HoldAfterCapture) HoldReply(method);
            return default(TReply);
        }
        if (method == "Failure") throw new InvalidOperationException("Synthetic read failure.");
        object[] args;
        if (proof)
        {
            var grant = (Hashtable)((Hashtable)response["Grant"]).Clone();
            grant["CollectionId"] = Field(request, "CollectionId");
            args = new object[] { grant };
        }
        else if (method == "Denied") args = new object[0];
        else
        {
            var projection = (string)response["Projection"];
            var measure = (string)response["MeasureFacts"];
            var requested = (System.Collections.Generic.IEnumerable<string>)Field(request, "RequiredFacts");
            if ((projection != null && String.Join("|", requested) != projection) ||
                (measure != null && String.Join("|", requested) != measure))
                throw new InvalidOperationException("Unexpected synthetic field request.");
            var rows = (Hashtable[])response["Rows"];
            object[] bound = new object[rows.Length];
            for (int i = 0; i < rows.Length; i++)
            {
                var row = (Hashtable)rows[i].Clone();
                if (projection != null)
                {
                    var facts = (Hashtable)((Hashtable)row["Facts"]).Clone();
                    if (System.Linq.Enumerable.Contains(requested, "configuredProtocols"))
                    {
                        ConfiguredReads++;
                        if (response.ContainsKey("Configured")) facts["configuredProtocols"] = response["Configured"];
                    }
                    else facts["configuredProtocols"] = new[] { "unsolicited" };
                    row["Facts"] = facts;
                }
                // The synthetic graph and policy are fresh observations of this page.
                foreach (string name in new[] { "Policy", "Membership" })
                {
                    if (!row.ContainsKey(name)) continue;
                    var detail = (Hashtable)((Hashtable)row[name]).Clone();
                    detail["CollectionId"] = Field(request, "CollectionId");
                    detail["RequestId"] = Field(request, "RequestId");
                    detail["ObservedFrom"] = Field(request, "StartedAt");
                    detail["ObservedThrough"] = DateTimeOffset.UtcNow;
                    row[name] = detail;
                }
                // Count only opted-in passive replies. Measure the fixture's UTF-8 name=value lines
                // before capture so a rejected late row still costs a read.
                if (measure != null)
                {
                    SuppliedRows++;
                    foreach (DictionaryEntry field in (Hashtable)row["Facts"])
                    {
                        if (!System.Linq.Enumerable.Contains(requested, (string)field.Key))
                            throw new InvalidOperationException("Unrequested synthetic fact.");
                        SuppliedFacts++;
                        FactTextBytes += System.Text.Encoding.UTF8.GetByteCount((string)field.Key + "=" +
                            Convert.ToString(field.Value, System.Globalization.CultureInfo.InvariantCulture) + "\n");
                    }
                }
                bound[i] = row;
            }
            object cohort = response["Cohort"] ?? "sample";
            args = method == "ContinueFrom"
                ? new object[] { bound, response["Next"], response["Source"], cohort }
                : new object[] { bound, response["Source"], cohort };
        }
        var result = (TReply)typeof(TRequest).GetMethod(method).Invoke(request, args);
        // Advance only this fixture's inventory expiry between the two page requests.
        if (response.ContainsKey("Expire"))
            ((System.Reflection.MethodInfo)response["Expire"]).Invoke(response["Inventory"], new object[] { DateTimeOffset.MinValue });
        if (held && HoldAfterCapture) HoldReply(method);
        return result;
    }
}
// Supply an independent, request-bound response to the managed worker.
public sealed class CatalogApprovalSource<T>
{
    public DateTimeOffset? HoldUntil;
    public Hashtable Reply;
    public readonly ConcurrentQueue<T> Calls = new ConcurrentQueue<T>();
    private readonly int caller = Thread.CurrentThread.ManagedThreadId;
    public ConcurrentQueue<string> ApprovalTrace;
    public bool WrongThread;
    public Func<T, object> Callback { get { return Read; } }
    public object Read(T request)
    {
        Calls.Enqueue(request);
        if (Thread.CurrentThread.ManagedThreadId == caller) WrongThread = true;
        if (ApprovalTrace != null) ApprovalTrace.Enqueue("approve");
        if (HoldUntil.HasValue)
        {
            TimeSpan interval = HoldUntil.Value - DateTimeOffset.UtcNow;
            if (interval > TimeSpan.Zero && interval < TimeSpan.FromSeconds(5))
                Thread.Sleep(interval + TimeSpan.FromMilliseconds(10));
        }
        var result = (Hashtable)Reply.Clone();
        result.Add("RequestId", typeof(T).GetProperty("RequestId").GetValue(request, null));
        result.Add("ObservedAt", DateTimeOffset.UtcNow);
        return result;
    }
}

// Close both generic types over the loaded package. Only the binding and raw row are synthetic.
public sealed class CatalogDaclSource<TRequest, TSession>
{
    private readonly int caller = Thread.CurrentThread.ManagedThreadId;
    public readonly ConcurrentQueue<string> Trace = new ConcurrentQueue<string>();
    public readonly ConcurrentQueue<TRequest> Opens = new ConcurrentQueue<TRequest>();
    public readonly CatalogApprovalSource<TRequest> Rows = new CatalogApprovalSource<TRequest>();
    public Hashtable Binding;
    public bool WrongThread;
    public Func<TRequest, object> Callback { get { return Open; } }

    public object Open(TRequest request)
    {
        Opens.Enqueue(request);
        Trace.Enqueue("open");
        if (Thread.CurrentThread.ManagedThreadId == caller) WrongThread = true;
        var bound = (Hashtable)Binding.Clone();
        bound.Add("RequestId", typeof(TRequest).GetProperty("RequestId").GetValue(request, null));
        return Activator.CreateInstance(typeof(TSession), new object[] {
            bound, new Func<TRequest, object>(Search), new Action(Close)
        });
    }

    private object Search(TRequest request)
    {
        Trace.Enqueue("search");
        return Rows.Read(request);
    }

    private void Close()
    {
        Trace.Enqueue("close");
        if (Thread.CurrentThread.ManagedThreadId == caller) WrongThread = true;
    }
}

'@

function New-CatalogWorkerCase($Definition, $Enrollment, $Rosters, $Inputs, $Inventory = $null,
    $Scope = 'approved', $View = 'reader') {
    $order = [Collections.Concurrent.ConcurrentQueue[string]]::new()
    $reader = 'SyntheticCatalogSource`2' -as [type]
    $pages = [Activator]::CreateInstance($reader.MakeGenericType(
        [ADAnalyzer.Assessment.CatalogPageRequest], [ADAnalyzer.Assessment.CatalogPage]))
    $proofs = [Activator]::CreateInstance($reader.MakeGenericType(
        [ADAnalyzer.Assessment.CatalogPopulationRequest], [ADAnalyzer.Assessment.CatalogPopulation]))
    $pages.Order = $proofs.Order = $order
    $pages.Inputs = $Inputs
    $proofs.Inputs = @{}
    $at = [DateTimeOffset]::UtcNow
    foreach ($name in $Enrollment.Keys) {
        $proofs.Inputs[$name] = @{
            Reply = 'Seal'
            Grant = @{
                Family = $name; SubjectIds = $Rosters[$name]; ProfileId = $Definition.ProfileId
                ScopeId = $Scope; ReaderViewId = $View; CohortId = 'sample'
                SourceId = $Enrollment[$name].SourceId; AuthorityId = $Enrollment[$name].AuthorityId
                ValidFrom = $at.AddMinutes(-1); ValidUntil = $at.AddMinutes(5)
            }
        }
    }
    $profile = $Definition
    if ($null -ne $Inventory) { $profile = [ADAnalyzer.Assessment.DomainProfile]::WithInventory($Definition, $Inventory) }
    $owner = [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker(
        $profile, $pages.Callback, $proofs.Callback, $Enrollment).Assessment
    $plan = $owner.Plan()
    if ($order.Count -or $pages.Calls.Count -or $proofs.Calls.Count) { throw 'Worker read before admission.' }
    @{ Scope = $Scope; View = $View; Owner = $owner; Plan = $plan; Pages = $pages; Proofs = $proofs; Order = $order
        Policy = $Definition.Contains('PolicyAuthority'); Graph = $Definition.Contains('MembershipAuthority') }
}

function Invoke-CatalogWorkerCase($Case, [string[]]$Pages, [switch]$Overlap) {
    $owner = $Case.Owner
    if ($Overlap) { $op = $owner.Start($Case.Plan, $true) }
    else { $op = $owner.Start($Case.Plan) }
    try {
        $result = $owner.GetResult($op)
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
        if ($Case.ContainsKey('Timing')) { $Case.ReportMs = $Case.Timing.Elapsed.TotalMilliseconds }
        # Scheduling can serialize eligible work. A reservation is deterministic, an observed overlap is not.
        $eligible = $Overlap -and $result.Decisions.Count -gt 1 -and
            $result.Evidence.EstimatedResultBytes + 2MB -le $result.Evidence.RetainedByteLimit
        $reserve = if ($eligible) { 2MB } else { 0 }
        if ($result.EvaluationScratchBytes -ne $reserve -or
            $result.OverlappingBatches -ne ($result.WithinFamilyOverlaps + $result.CrossFamilyOverlaps) -or
            $result.ReversedOverlaps -gt $result.OverlappingBatches -or
            (-not $eligible -and $result.OverlappingBatches)) { throw 'Wrong evaluation reserve or activity.' }
        $status = $owner.Status($op)
        $Case.Receipt = $status
        $families = $Case.Plan.Families
        $trace = @(foreach ($name in $families) { "proof/$name" }) + @(foreach ($page in $Pages) { "page/$page" })
        if ($status.Phase -cne 'Completed' -or $status.CleanupState -cne 'Complete' -or -not $status.Settled -or -not $status.ResultAvailable -or
            $status.Admissions -ne 1 -or $status.DirectoryReadAttempts -or $status.CancellationRequested -or
            $status.CatalogPopulationAttempts -ne $families.Count -or $status.CatalogPageAttempts -ne $Pages.Count -or
            $result.Evidence.PagesAttempted -ne $Pages.Count -or $Case.Pages.WrongThread -or $Case.Proofs.WrongThread -or
            $Case.Pages.TimedOut -or $Case.Proofs.TimedOut -or
            -not [object]::ReferenceEquals($Case.Plan, $result.Plan) -or
            -not [object]::ReferenceEquals($result, $report.Evaluation) -or
            -not [object]::ReferenceEquals($result, $owner.GetResult($op)) -or
            ($Case.Order.ToArray() -join '|') -cne ($trace -join '|')) {
            throw "Worker changed the admission, issue or reads ($($Case.Order.ToArray() -join '|'))."
        }
        $id = $result.Evidence.CollectionId
        $requests = [Collections.Generic.HashSet[guid]]::new()
        foreach ($grant in $Case.Proofs.Calls) {
            $expected = $Case.Proofs.Inputs[$grant.Family].Grant
            if ($id -eq [guid]::Empty -or $grant.CollectionId -ne $id -or
                -not [object]::ReferenceEquals($grant.Plan, $Case.Plan) -or
                $grant.ScopeId -cne $Case.Scope -or $grant.ReaderViewId -cne $Case.View -or
                $grant.ProfileId -cne $expected.ProfileId -or $grant.SourceId -cne $expected.SourceId -or
                $grant.AuthorityId -cne $expected.AuthorityId) { throw 'Unapproved population request.' }
        }
        foreach ($page in $Case.Pages.Calls) {
            $key = $page.Family + '/' + $page.ContinuationToken
            $projection = $Case.Pages.Inputs[$key]['Projection']
            if ($null -eq $projection) { $projection = $Case.Plan.RequiredFacts($page.Family) -join '|' }
            if ($page.RequestId -eq [guid]::Empty -or -not $requests.Add($page.RequestId) -or
                $page.CollectionId -ne $id -or $page.ScopeId -cne $Case.Scope -or $page.ReaderViewId -cne $Case.View -or
                ($page.RequiredFacts -join '|') -cne $projection) {
                throw 'Worker changed page identity, scope or fields.'
            }
            # In mixed scans only User pages may acquire the membership graph.
            $expectsGraph = $Case.Graph -and $page.Family -ceq 'User'
            if (($null -ne $page.PolicyAuthority) -ne $Case.Policy -or
                ($null -ne $page.MembershipAuthority) -ne $expectsGraph) { throw 'Unexpected authority.' }
            foreach ($authority in $page.MembershipAuthority, $page.PolicyAuthority) {
                if ($null -ne $authority -and ($authority.ForestId -cne 'forest' -or
                    $authority.DomainId -cne 'domain' -or $authority.SourceId -cne 'dc1')) { throw 'Worker changed joint authority.' }
            }
        }
        return $report
    } finally { $op.Dispose() }
}

function Assert-CatalogWorkerParity($Actual, $Expected, $Blocked = @{}) {
    $gaps = $Blocked.Clone()
    if ($Actual.BlockedChecks.Count -ne $gaps.Count) { throw 'Worker changed the blocked check count.' }
    if ($Actual.Evidence.CollectionId -eq $Expected.Evidence.CollectionId -or
        $Actual.Status -cne $Expected.Status -or $Actual.Decisions.Count -ne $Expected.Decisions.Count -or
        $Actual.Evidence.Observed -ne $Expected.Evidence.Observed -or
        $Actual.Evidence.DuplicateObservations -ne $Expected.Evidence.DuplicateObservations) {
        throw 'Worker lost observations, duplicated a capture or changed decision coverage.'
    }
    for ($i = 0; $i -lt $Expected.Decisions.Count; $i++) {
        $a = $Actual.Decisions[$i]
        $b = $Expected.Decisions[$i]
        if ($gaps.ContainsKey($b.CheckId)) {
            if ($a.Outcome -cne 'Unknown' -or $a.Reason -cne $gaps[$b.CheckId] -or
                $Actual.BlockedChecks[$b.CheckId] -cne $gaps[$b.CheckId]) { throw "Wrong missing authority on $($b.CheckId)." }
            $gaps.Remove($b.CheckId)
        } elseif ($a.Reason -cne $b.Reason) { throw "Worker changed the reason for $($b.CheckId)." }
        foreach ($key in 'RuleId', 'CheckId', 'DefinitionVersion', 'Family', 'SubjectId', 'Outcome', 'EvidenceId') {
            if ($a.$key -cne $b.$key) { throw "Worker changed $key at decision $i." }
        }
        if ($a.Dimensions.Count -ne $b.Dimensions.Count) { throw 'Worker changed dimension count.' }
        foreach ($key in $b.Dimensions.Keys) {
            if ($a.Dimensions[$key] -cne $b.Dimensions[$key]) { throw "Worker changed $key." }
        }
        if (($null -eq $a.Policy) -ne ($null -eq $b.Policy)) { throw 'Worker changed policy availability.' }
        if ($null -ne $a.Policy -and ($a.Policy.PolicyId -ne $b.Policy.PolicyId -or
            $a.Policy.Version -ne $b.Policy.Version -or $a.Policy.Basis -cne $b.Policy.Basis -or
            $a.Policy.CollectionId -ne $Actual.Evidence.CollectionId -or
            $a.Policy.ObservedFrom -gt $a.Policy.ObservedThrough)) { throw 'Wrong worker policy evidence.' }
    }
    if ($gaps.Count) { throw 'A blocked position was lost.' }
}
