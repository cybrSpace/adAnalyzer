using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Management.Automation;
using System.Threading;

namespace ADAnalyzer.Assessment
{
    // A plan pins the independent onboarding record. It never grants permission to read.
    public sealed class InventoryPlan
    {
        internal readonly Dictionary<string, object> Selection;
        internal readonly Dictionary<string, object> Enrollment;
        internal readonly DateTimeOffset Expires;
        internal readonly TimeSpan Duration;
        public string DomainId { get { return (string)Selection["DomainId"]; } }
        public string ScopeId { get { return (string)Selection["ScopeId"]; } }
        public string Operation { get { return (string)Selection["Operation"]; } }

        internal InventoryPlan(object selection, object inventory)
        {
            Selection = CatalogInput.Map(selection, 8);
            foreach (string key in new[] { "DomainId", "ScopeId", "SourceId", "AuthorityId", "ReaderId", "ReaderViewId" })
                CatalogInput.Name(CatalogInput.Require(Selection, key));
            if (!"AdminSDHolder.Identity".Equals(CatalogInput.Require(Selection, "Operation")) ||
                !(CatalogInput.Require(Selection, "Version") is int) || (int)Selection["Version"] < 1)
                throw CatalogInput.Invalid();

            if (inventory == null)
                return;
            var record = CatalogInput.Map(inventory, 13);
            if (record.Count != 13 || !Matches(Selection, record) ||
                !(CatalogInput.Require(record, "Approved") is bool) ||
                !(CatalogInput.Require(record, "ObjectId") is Guid) || (Guid)record["ObjectId"] == Guid.Empty ||
                !(CatalogInput.Require(record, "ExpiresUtc") is DateTimeOffset) ||
                !(CatalogInput.Require(record, "MaximumDuration") is TimeSpan))
                throw CatalogInput.Invalid();
            CatalogInput.Name(CatalogInput.Require(record, "ApprovalId"));
            Expires = (DateTimeOffset)record["ExpiresUtc"];
            Duration = (TimeSpan)record["MaximumDuration"];
            if (Duration <= TimeSpan.Zero || Duration > TimeSpan.FromSeconds(30))
                throw CatalogInput.Invalid();
            if ((bool)record["Approved"])
                Enrollment = record;
        }

        internal static bool Matches(Dictionary<string, object> expected, Dictionary<string, object> actual)
        {
            foreach (var pair in expected)
            {
                object value;
                if (!actual.TryGetValue(pair.Key, out value) || !pair.Value.Equals(value))
                    return false;
            }
            return true;
        }
    }

    // The source never receives the expected GUID or the approval. Each call must
    // independently attest the identity it observed during this request.
    public sealed class InventoryRequest
    {
        public Guid RequestId { get; private set; }
        public string Operation { get; private set; }
        public string DomainId { get; private set; }
        public string ScopeId { get; private set; }
        public string SourceId { get; private set; }
        public string AuthorityId { get; private set; }
        public string ReaderId { get; private set; }
        public string ReaderViewId { get; private set; }
        public DateTimeOffset StartedAt { get; private set; }
        public TimeSpan Remaining { get; private set; }
        public CancellationToken Cancellation { get; private set; }

        internal InventoryRequest(InventoryPlan plan, Stopwatch watch, CancellationToken cancellation)
        {
            RequestId = Guid.NewGuid();
            Operation = plan.Operation;
            DomainId = plan.DomainId;
            ScopeId = plan.ScopeId;
            SourceId = (string)plan.Selection["SourceId"];
            AuthorityId = (string)plan.Selection["AuthorityId"];
            ReaderId = (string)plan.Selection["ReaderId"];
            ReaderViewId = (string)plan.Selection["ReaderViewId"];
            Cancellation = cancellation;
            StartedAt = DateTimeOffset.UtcNow;
            Remaining = plan.Duration - watch.Elapsed;
            if (Remaining > plan.Expires - StartedAt)
                Remaining = plan.Expires - StartedAt;
        }

        internal bool Fresh(Dictionary<string, object> fields, DateTimeOffset finished)
        {
            object id, time;
            return fields.TryGetValue("RequestId", out id) && RequestId.Equals(id) &&
                fields.TryGetValue("ObservedAt", out time) && time is DateTimeOffset &&
                (DateTimeOffset)time >= StartedAt && (DateTimeOffset)time <= finished;
        }
    }

    public sealed class InventoryResult
    {
        public string Status { get; private set; }
        public string Reason { get; private set; }
        public int ReadAttempts { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }

        internal InventoryResult(string reason, int attempts, DateTimeOffset? observed = null)
        {
            Status = observed.HasValue ? "IdentityMatched" : "Unknown";
            Reason = reason;
            ReadAttempts = attempts;
            ObservedAt = observed;
        }
    }

    public sealed class InventoryReview
    {
        private readonly InventoryPlan plan;
        private readonly Func<InventoryRequest, object> current, read;

        public InventoryReview(object selection, object inventory, Func<InventoryRequest, object> currentApproval,
            Func<InventoryRequest, object> recordSource)
        {
            if (currentApproval == null || recordSource == null || currentApproval.Equals(recordSource))
                throw CatalogInput.Invalid();
            plan = new InventoryPlan(selection, inventory);
            current = currentApproval;
            read = recordSource;
        }

        public InventoryPlan Plan() { return plan; }

        public InventoryResult Scan(InventoryPlan selected)
        {
            return Scan(selected, CancellationToken.None);
        }

        public InventoryResult Scan(InventoryPlan selected, CancellationToken cancellation)
        {
            if (!Object.ReferenceEquals(selected, plan))
                throw CatalogInput.Invalid();
            cancellation.ThrowIfCancellationRequested();
            if (plan.Enrollment == null)
                return new InventoryResult("ApprovalRequired", 0);
            var watch = Stopwatch.StartNew();
            int attempts = 0;
            try
            {
                var challenge = new InventoryRequest(plan, watch, cancellation);
                if (challenge.Remaining <= TimeSpan.Zero)
                    return new InventoryResult("ApprovalExpired", 0);
                var grant = CatalogInput.Map(current(challenge), 15);
                cancellation.ThrowIfCancellationRequested();
                if (grant.Count != 15 || !challenge.Fresh(grant, DateTimeOffset.UtcNow) ||
                    !InventoryPlan.Matches(plan.Enrollment, grant))
                    return new InventoryResult("ApprovalNotCurrent", 0);

                var request = new InventoryRequest(plan, watch, cancellation);
                if (request.Remaining <= TimeSpan.Zero || request.StartedAt < (DateTimeOffset)grant["ObservedAt"])
                    return new InventoryResult("ApprovalExpired", 0);
                cancellation.ThrowIfCancellationRequested();
                attempts++;
                var reply = CatalogInput.Map(read(request), 13);
                cancellation.ThrowIfCancellationRequested();
                var finished = DateTimeOffset.UtcNow;
                if (finished >= plan.Expires || watch.Elapsed >= plan.Duration)
                    return new InventoryResult("ObservationExpired", attempts);
                if (reply.Count != 13 || !request.Fresh(reply, finished) || !InventoryPlan.Matches(plan.Selection, reply) ||
                    !(CatalogInput.Require(reply, "ObjectId") is Guid) || (Guid)reply["ObjectId"] == Guid.Empty ||
                    !true.Equals(CatalogInput.Require(reply, "Visible")) || !true.Equals(CatalogInput.Require(reply, "Complete")))
                    return new InventoryResult("UnqualifiedObservation", attempts);
                if (!plan.Enrollment["ObjectId"].Equals(CatalogInput.Require(reply, "ObjectId")))
                    return new InventoryResult("IdentityChanged", attempts);
                return new InventoryResult("ApprovedIdentityObserved", attempts, (DateTimeOffset)reply["ObservedAt"]);
            }
            catch (PipelineStoppedException) { throw; }
            catch (OperationCanceledException) { throw; }
            catch (Exception)
            {
                cancellation.ThrowIfCancellationRequested();
                return new InventoryResult(attempts == 0 ? "ApprovalUnavailable" : "RecordUnavailable", attempts);
            }
        }
    }
}
