using System;

namespace ADAnalyzer.Assessment
{
    public sealed class ObservationWindow
    {
        public ObservationWindow(DateTimeOffset earliest, DateTimeOffset latest)
        {
            if (earliest == DateTimeOffset.MinValue || earliest > latest)
                throw new ArgumentException("The observation requires ordered, bounded times.");

            Earliest = earliest;
            Latest = latest;
        }

        public DateTimeOffset Earliest { get; private set; }
        public DateTimeOffset Latest { get; private set; }

        internal bool Contains(DateTimeOffset observation)
        {
            return Earliest <= observation && observation <= Latest;
        }
    }

    public sealed class AccountRecheckSelection
    {
        public AccountRecheckSelection(string artifactId, string artifactVersion, string sha256,
            string evaluationId, string findingId, string observationId, string ruleVersion, Guid subjectGuid,
            DateTimeOffset observedAt, ObservationWindow originalWindow, DateTimeOffset validThrough)
        {
            if (!SavedFields.IsText(artifactId) || !SavedFields.IsText(artifactVersion) ||
                !Documents.IsDigest(sha256) || !SavedFields.IsText(evaluationId) || !SavedFields.IsText(findingId) ||
                !SavedFields.IsText(observationId) || !SavedFields.IsText(ruleVersion) || subjectGuid == Guid.Empty)
                throw new ArgumentException("An independently approved original artifact, observation, rule and finding are required.");
            if (originalWindow == null || !originalWindow.Contains(observedAt) || validThrough <= originalWindow.Latest)
                throw new ArgumentException("Approved original observation and retention bounds are required.");

            ArtifactId = artifactId;
            ArtifactVersion = artifactVersion;
            Sha256 = sha256;
            EvaluationId = evaluationId;
            FindingId = findingId;
            ObservationId = observationId;
            RuleVersion = ruleVersion;
            SubjectGuid = subjectGuid;
            ObservedAt = observedAt;
            OriginalWindow = originalWindow;
            ValidThrough = validThrough;
        }

        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string Sha256 { get; private set; }
        public string EvaluationId { get; private set; }
        public string FindingId { get; private set; }
        public string ObservationId { get; private set; }
        public string RuleVersion { get; private set; }
        public Guid SubjectGuid { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }
        public ObservationWindow OriginalWindow { get; private set; }
        public DateTimeOffset ValidThrough { get; private set; }
    }

    public sealed class DecisiveAccountObservation
    {
        public DecisiveAccountObservation(DirectoryRequest request, string observationId,
            string readerViewId, ObservationWindow window)
        {
            if (request == null || !SavedFields.IsText(observationId) ||
                !SavedFields.IsText(readerViewId) || window == null)
                throw new ArgumentException("The provider observation requires a request, identity, reader view and time bounds.");

            Request = request;
            ObservationId = observationId;
            ReaderViewId = readerViewId;
            Window = window;
        }

        internal DirectoryRequest Request { get; private set; }
        public string ObservationId { get; private set; }
        public string ReaderViewId { get; private set; }
        public ObservationWindow Window { get; private set; }
    }

    public sealed class AccountRecheckPlan
    {
        internal AccountRecheckPlan(Plan collectionPlan, AccountRecheckSelection selection)
        {
            CollectionPlan = collectionPlan;
            Selection = selection;
        }

        internal Plan CollectionPlan { get; private set; }
        public AccountRecheckSelection Selection { get; private set; }
        public DirectoryRequest IdentityRequest { get { return CollectionPlan.IdentityRequest; } }
        public DirectoryRequest UserRequest { get { return CollectionPlan.UserRequest; } }
    }

    public sealed class AccountRecheckResult
    {
        private AccountRecheckResult(AccountRecheckPlan plan, AccountResult account, string outcome,
            string reason, DateTimeOffset? observedAt, DecisiveAccountObservation observation = null)
        {
            Selection = plan.Selection;
            ObservedAccount = account;
            Outcome = outcome;
            Reason = reason;
            ObservedAt = observedAt;
            FreshObservationId = observation == null ? null : observation.ObservationId;
            FreshWindow = observation == null ? null : observation.Window;
        }

        public AccountRecheckSelection Selection { get; private set; }
        public AccountResult ObservedAccount { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }
        public string FreshObservationId { get; private set; }
        public ObservationWindow FreshWindow { get; private set; }

        internal static AccountRecheckResult FromObservation(AccountRecheckPlan approved, DirectoryRequest actualRequest,
            UserPage page, ScanResult scan, DateTimeOffset startedAt, DateTimeOffset completedAt,
            TimeSpan maximumEvidenceAge)
        {
            var account = scan.Results[0];
            if (completedAt < startedAt)
                return new AccountRecheckResult(approved, account, "Incomplete", "RecheckClockMovedBackward", scan.ObservedAt);
            if (completedAt > approved.Selection.ValidThrough)
                return new AccountRecheckResult(approved, account, "Incomplete", "RecheckApprovalExpiredDuringCollection",
                    scan.ObservedAt);
            if (scan.Status != "Complete" && account.Outcome != "Unknown")
                return new AccountRecheckResult(approved, account, "Incomplete", "FreshCoverageUnverified", scan.ObservedAt);
            if (scan.Status != "Complete" || account.Enabled != true || !account.PasswordNeverExpires.HasValue)
                return new AccountRecheckResult(approved, account, "Incomplete", account.Reason, scan.ObservedAt);

            var observation = page.DecisiveObservation;
            if (observation == null || !ReferenceEquals(actualRequest, observation.Request) ||
                observation.ObservationId == approved.Selection.ObservationId ||
                observation.ReaderViewId != actualRequest.ReaderViewId || !observation.Window.Contains(page.ObservedAt))
                return new AccountRecheckResult(approved, account, "Incomplete", "FreshObservationUnverified", scan.ObservedAt);

            var window = observation.Window;
            if (window.Earliest <= approved.Selection.OriginalWindow.Latest || window.Latest > completedAt ||
                completedAt - window.Earliest > maximumEvidenceAge)
                return new AccountRecheckResult(approved, account, "Incomplete", "FreshObservationNotComparable",
                    scan.ObservedAt, observation);

            return new AccountRecheckResult(approved, account,
                account.PasswordNeverExpires.Value ? "Persists" : "VerifiedAbsentWithinCheckedScope",
                account.Reason, scan.ObservedAt, observation);
        }
    }
}
