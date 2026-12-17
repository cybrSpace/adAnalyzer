using System;
using System.IO;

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

        internal bool Matches(AccountRecheckSelection other)
        {
            return other != null && ArtifactId == other.ArtifactId && ArtifactVersion == other.ArtifactVersion &&
                StringComparer.OrdinalIgnoreCase.Equals(Sha256, other.Sha256) && EvaluationId == other.EvaluationId &&
                FindingId == other.FindingId && ObservationId == other.ObservationId && RuleVersion == other.RuleVersion &&
                SubjectGuid == other.SubjectGuid && ObservedAt.EqualsExact(other.ObservedAt) &&
                OriginalWindow.Earliest.EqualsExact(other.OriginalWindow.Earliest) &&
                OriginalWindow.Latest.EqualsExact(other.OriginalWindow.Latest) && ValidThrough.EqualsExact(other.ValidThrough);
        }
    }

    public sealed class AccountOriginSelection
    {
        public AccountOriginSelection(AccountRecheckSelection finding, string artifactPath, string originPath,
            string originSha256)
        {
            if (finding == null)
                throw new ArgumentNullException("finding");
            if (!Documents.IsExactLocalPathShape(artifactPath) || !Documents.IsExactLocalPathShape(originPath) ||
                StringComparer.OrdinalIgnoreCase.Equals(artifactPath, originPath) ||
                !StringComparer.Ordinal.Equals(Path.GetDirectoryName(artifactPath), Path.GetDirectoryName(originPath)))
                throw new ArgumentException("Select two different exact files in one approved local directory.");
            if (!Documents.IsDigest(originSha256))
                throw new ArgumentException("An independently approved origin SHA-256 is required.", "originSha256");

            Finding = finding;
            ArtifactPath = artifactPath;
            OriginPath = originPath;
            OriginSha256 = originSha256;
        }

        public AccountRecheckSelection Finding { get; private set; }
        public string ArtifactPath { get; private set; }
        public string OriginPath { get; private set; }
        public string OriginSha256 { get; private set; }

        internal bool Matches(AccountOriginSelection other)
        {
            return other != null && ArtifactPath == other.ArtifactPath && OriginPath == other.OriginPath &&
                StringComparer.OrdinalIgnoreCase.Equals(OriginSha256, other.OriginSha256) && Finding.Matches(other.Finding);
        }
    }

    public sealed class AccountOriginPlan
    {
        internal AccountOriginPlan(AccountRecheckPlan recheck, AccountOriginSelection selection)
        {
            Recheck = recheck;
            Selection = selection;
        }

        internal AccountRecheckPlan Recheck { get; private set; }
        internal AccountOriginSelection Selection { get; private set; }
        public Guid SubjectGuid { get { return Recheck.Selection.SubjectGuid; } }
        public string DirectoryAuthority { get { return Recheck.UserRequest.DirectoryAuthority; } }
        public string SourceId { get { return Recheck.UserRequest.SourceId; } }
        public string ScopeId { get { return Recheck.UserRequest.ScopeId; } }
        public string SearchBase { get { return Recheck.UserRequest.SearchBase; } }
        public string SearchScope { get { return Recheck.UserRequest.SearchScope; } }
        public string PopulationFilter { get { return Recheck.UserRequest.PopulationFilter; } }
        public int PageSize { get { return Recheck.UserRequest.PageSize; } }
    }

    internal sealed class OriginAdmission
    {
        internal OriginAdmission(SavedAccountEvidence original, string reason, AccountOriginSelection pinnedOrigin = null)
        {
            Original = original;
            Reason = reason;
            PinnedOrigin = pinnedOrigin;
        }

        internal SavedAccountEvidence Original { get; private set; }
        internal string Reason { get; private set; }
        internal AccountOriginSelection PinnedOrigin { get; private set; }
    }

    public sealed class AccountOriginRecheckResult
    {
        internal AccountOriginRecheckResult(OriginAdmission admission, AccountRecheckResult linked, string reason = null)
        {
            Original = admission.Original.Recorded;
            Linked = linked;
            Outcome = linked == null ? "Incomplete" : linked.Outcome;
            Reason = linked == null ? reason ?? admission.Reason : linked.Reason;
            if (admission.PinnedOrigin != null)
                OriginalOriginSha256 = admission.PinnedOrigin.OriginSha256;
            if (linked != null && linked.Collection != null)
            {
                FreshRunId = linked.Collection.RunId;
                FreshCollectionId = linked.Collection.Id;
                FreshCollectionVersion = CollectionExecution.Version;
                FreshEvaluationId = linked.EvaluationId;
            }
        }

        public SavedEvaluation Original { get; private set; }
        public string OriginalOriginSha256 { get; private set; }
        public AccountRecheckResult Linked { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public Guid? FreshRunId { get; private set; }
        public Guid? FreshCollectionId { get; private set; }
        public int? FreshCollectionVersion { get; private set; }
        public Guid? FreshEvaluationId { get; private set; }

        public FreshAccountObservation GetStandaloneObservation()
        {
            return Linked == null ? null : Linked.StandaloneObservation;
        }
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

        public DecisiveAccountObservation(DirectoryRequest request, Guid observationId,
            string readerViewId, ObservationWindow window, Guid subjectGuid)
            : this(request, observationId.ToString("D"), readerViewId, window)
        {
            if (observationId == Guid.Empty || subjectGuid == Guid.Empty)
                throw new ArgumentException("Original evidence requires opaque observation and subject identifiers.");

            SubjectGuid = subjectGuid;
        }

        internal DirectoryRequest Request { get; private set; }
        internal Guid? SubjectGuid { get; private set; }
        public string ObservationId { get; private set; }
        public string ReaderViewId { get; private set; }
        public ObservationWindow Window { get; private set; }

        internal QualifiedAccountObservation QualifyOriginal(DirectoryRequest dispatch, Guid subjectGuid,
            DateTimeOffset observedAt, DateTimeOffset startedAt, DateTimeOffset completedAt)
        {
            if (!ReferenceEquals(Request, dispatch) || SubjectGuid != subjectGuid ||
                ReaderViewId != dispatch.ReaderViewId || startedAt == DateTimeOffset.MinValue ||
                !Window.Contains(observedAt) || Window.Earliest < startedAt || Window.Latest > completedAt)
                return null;

            return new QualifiedAccountObservation(subjectGuid, ObservationId, Window);
        }
    }

    internal sealed class QualifiedAccountObservation
    {
        internal QualifiedAccountObservation(Guid subjectGuid, string observationId, ObservationWindow window)
        {
            SubjectGuid = subjectGuid;
            ObservationId = observationId;
            Window = window;
        }

        internal Guid SubjectGuid { get; private set; }
        internal string ObservationId { get; private set; }
        internal ObservationWindow Window { get; private set; }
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
        private AccountRecheckResult(AccountRecheckPlan plan, ScanResult scan, string outcome,
            string reason, DecisiveAccountObservation observation = null, FreshAccountObservation standalone = null)
        {
            Selection = plan.Selection;
            ObservedAccount = scan.Results[0];
            Outcome = outcome;
            Reason = reason;
            ObservedAt = scan.ObservedAt;
            FreshObservationId = observation == null ? null : observation.ObservationId;
            FreshWindow = observation == null ? null : observation.Window;
            Collection = scan.Collection;
            EvaluationId = scan.EvaluationId;
            StandaloneObservation = standalone;

            // Retain only the reportable scope of the bound scan, never its reader or request.
            if (ReferenceEquals(plan.CollectionPlan.Owner, scan.Plan.Owner) &&
                ReferenceEquals(plan.CollectionPlan.Profile, scan.Plan.Profile) &&
                scan.Plan.SubjectGuid == plan.Selection.SubjectGuid)
            {
                var request = scan.Plan.UserRequest;
                RuleId = scan.Plan.Profile.RuleId;
                DirectoryAuthority = request.DirectoryAuthority;
                SourceId = request.SourceId;
                ScopeId = request.ScopeId;
                SearchBase = request.SearchBase;
                SearchScope = request.SearchScope;
            }
        }

        public AccountRecheckSelection Selection { get; private set; }
        public AccountResult ObservedAccount { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }
        public string FreshObservationId { get; private set; }
        public ObservationWindow FreshWindow { get; private set; }

        internal string RuleId { get; private set; }
        internal string DirectoryAuthority { get; private set; }
        internal string SourceId { get; private set; }
        internal string ScopeId { get; private set; }
        internal string SearchBase { get; private set; }
        internal string SearchScope { get; private set; }
        internal CollectionExecution Collection { get; private set; }
        internal Guid EvaluationId { get; private set; }
        internal FreshAccountObservation StandaloneObservation { get; private set; }

        internal static AccountRecheckResult FromObservation(AccountRecheckPlan approved, DirectoryRequest actualRequest,
            UserPage page, ScanResult scan, DateTimeOffset startedAt, DateTimeOffset completedAt,
            TimeSpan maximumEvidenceAge, bool includeStandaloneObservation)
        {
            var account = scan.Results[0];
            var collection = scan.Collection;
            var observation = collection != null && scan.Status == "Complete" &&
                account.Enabled == true && account.PasswordNeverExpires.HasValue
                ? FindBoundObservation(approved, actualRequest, page, true)
                : null;
            bool userClockMovedBackward = collection != null && collection.UserReadStartedAt.HasValue &&
                (collection.UserReadStartedAt.Value < startedAt ||
                 collection.UserReadCompletedAt.Value < collection.UserReadStartedAt.Value ||
                 completedAt < collection.UserReadCompletedAt.Value);
            if (collection != null && collection.ReadRefusal != null)
                return new AccountRecheckResult(approved, scan, "Incomplete", collection.ReadRefusal);
            if (completedAt < startedAt || userClockMovedBackward)
                return new AccountRecheckResult(approved, scan, "Incomplete", "RecheckClockMovedBackward", observation);
            if (completedAt > approved.Selection.ValidThrough)
                return new AccountRecheckResult(approved, scan, "Incomplete", "RecheckApprovalExpiredDuringCollection", observation);
            var standalone = includeStandaloneObservation
                ? QualifyStandalone(approved, actualRequest, page, scan, completedAt, maximumEvidenceAge)
                : null;
            if (scan.Status != "Complete" && account.Outcome != "Unknown")
                return new AccountRecheckResult(approved, scan, "Incomplete", "FreshCoverageUnverified");
            if (scan.Status != "Complete" || account.Enabled != true || !account.PasswordNeverExpires.HasValue)
                return new AccountRecheckResult(approved, scan, "Incomplete", account.Reason, standalone: standalone);

            if (collection == null)
                observation = FindBoundObservation(approved, actualRequest, page, false);
            if (observation == null)
                return new AccountRecheckResult(approved, scan, "Incomplete", "FreshObservationUnverified");

            var window = observation.Window;
            if (window.Earliest <= approved.Selection.OriginalWindow.Latest || window.Latest > completedAt ||
                completedAt - window.Earliest > maximumEvidenceAge || !window.Contains(page.ObservedAt))
                return new AccountRecheckResult(approved, scan, "Incomplete", "FreshObservationNotComparable", observation);
            if (collection != null && (!collection.UserReadStartedAt.HasValue || !collection.UserReadCompletedAt.HasValue ||
                window.Earliest < collection.UserReadStartedAt.Value || window.Latest > collection.UserReadCompletedAt.Value))
                return new AccountRecheckResult(approved, scan, "Incomplete", "FreshObservationOutsideDispatch", observation);

            return new AccountRecheckResult(approved, scan,
                account.PasswordNeverExpires.Value ? "Persists" : "VerifiedAbsentWithinCheckedScope",
                account.Reason, observation, standalone);
        }

        private static FreshAccountObservation QualifyStandalone(AccountRecheckPlan approved, DirectoryRequest request,
            UserPage page, ScanResult scan, DateTimeOffset completedAt, TimeSpan maximumEvidenceAge)
        {
            var account = scan.Results[0];
            var collection = scan.Collection;
            if (collection == null || scan.Status != "Complete" || account.Eligible != true ||
                account.ObjectGuid != approved.Selection.SubjectGuid || !account.Enabled.HasValue ||
                !account.PasswordNeverExpires.HasValue)
                return null;

            var observation = FindBoundObservation(approved, request, page, true);
            if (observation == null || !collection.UserReadStartedAt.HasValue || !collection.UserReadCompletedAt.HasValue ||
                observation.Window.Earliest < collection.UserReadStartedAt.Value ||
                observation.Window.Latest > collection.UserReadCompletedAt.Value ||
                completedAt - observation.Window.Earliest > maximumEvidenceAge ||
                !observation.Window.Contains(page.ObservedAt))
                return null;

            return new FreshAccountObservation(request, observation, scan);
        }

        private static DecisiveAccountObservation FindBoundObservation(AccountRecheckPlan approved,
            DirectoryRequest actualRequest, UserPage page, bool requireBoundSubject)
        {
            var observation = page == null ? null : page.DecisiveObservation;
            if (observation == null || !ReferenceEquals(actualRequest, observation.Request) ||
                observation.ObservationId == approved.Selection.ObservationId ||
                observation.ReaderViewId != actualRequest.ReaderViewId)
                return null;

            // A legacy receipt can omit its subject, but an explicit subject must always match.
            if ((requireBoundSubject || observation.SubjectGuid.HasValue) &&
                observation.SubjectGuid != approved.Selection.SubjectGuid)
                return null;
            if (!requireBoundSubject && !observation.Window.Contains(page.ObservedAt))
                return null;

            return observation;
        }
    }

    public sealed class FreshAccountObservation
    {
        internal FreshAccountObservation(DirectoryRequest request, DecisiveAccountObservation observation, ScanResult scan)
        {
            var account = scan.Results[0];
            SubjectGuid = account.ObjectGuid.Value;
            Outcome = account.Outcome;
            Reason = account.Reason;
            Enabled = account.Enabled.Value;
            PasswordNeverExpires = account.PasswordNeverExpires.Value;
            ObservedAt = scan.ObservedAt.Value;
            ObservationId = observation.ObservationId;
            Window = observation.Window;
            RuleId = scan.Plan.Profile.RuleId;
            DirectoryAuthority = request.DirectoryAuthority;
            SourceId = request.SourceId;
            ScopeId = request.ScopeId;
            RunId = scan.Collection.RunId;
            CollectionId = scan.Collection.Id;
            CollectionVersion = CollectionExecution.Version;
            EvaluationId = scan.EvaluationId;
        }

        public Guid SubjectGuid { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public bool Enabled { get; private set; }
        public bool PasswordNeverExpires { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }
        public string ObservationId { get; private set; }
        public ObservationWindow Window { get; private set; }
        public string RuleId { get; private set; }
        public string DirectoryAuthority { get; private set; }
        public string SourceId { get; private set; }
        public string ScopeId { get; private set; }
        public Guid RunId { get; private set; }
        public Guid CollectionId { get; private set; }
        public int CollectionVersion { get; private set; }
        public Guid EvaluationId { get; private set; }
    }
}
