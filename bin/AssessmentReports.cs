using System;

namespace ADAnalyzer.Assessment
{
    public static class Reports
    {
        public static CatalogReport ForCatalogScan(CatalogResult result)
        {
            return new CatalogReport(result);
        }

        public static DomainReport ForDomainScan(ScanResult scan)
        {
            if (scan == null || scan.Domain == null)
                throw new ArgumentException("Select an issued Domain evaluation.", "scan");
            return new DomainReport(scan);
        }

        public static AccountEvidenceReport ForOpened(OpenedAccountEvidence opened)
        {
            if (opened == null)
                throw new ArgumentNullException("opened");

            return Generate(opened.Evidence, opened.Evaluation ?? opened.Evidence.Recorded);
        }

        public static AccountEvidenceReport Generate(SavedAccountEvidence evidence, SavedEvaluation selected)
        {
            if (evidence == null)
                throw new ArgumentNullException("evidence");
            if (selected == null ||
                selected.ArtifactId != evidence.ArtifactId ||
                selected.ArtifactVersion != evidence.ArtifactVersion ||
                selected.EvidenceSha256 != evidence.Sha256)
                throw new ArgumentException("Select a result bound to the admitted account evidence.", "selected");

            return new AccountEvidenceReport(evidence, selected);
        }

        public static AccountRecheckReport Generate(AccountRecheckResult selected)
        {
            if (selected == null)
                throw new ArgumentNullException("selected");
            return new AccountRecheckReport(selected);
        }

        public static PopulationRecheckReport ForPopulationRecheck(PopulationRecheckResult result)
        {
            if (result == null)
                throw new ArgumentNullException("result");
            result.Validity.RequireCurrent();
            return new PopulationRecheckReport(result);
        }

        public static AccountOriginRecheckReport ForOriginRecheck(AccountOriginRecheckResult selected)
        {
            if (selected == null)
                throw new ArgumentNullException("selected");
            return new AccountOriginRecheckReport(selected);
        }
    }

    public sealed class PopulationRecheckReport
    {
        private readonly AccountResult standalone;

        internal PopulationRecheckReport(PopulationRecheckResult result)
        {
            Original = result.Original;
            OriginalRunId = result.OriginalRun;
            OriginalCollectionId = result.OriginalCollection;
            OriginalCollectionVersion = result.OriginalVersion;
            SubjectGuid = result.Subject;
            OriginalOriginSha256 = result.OriginalOriginSha256;
            OriginalFindingId = result.OriginalFindingId;
            OriginalObservationId = result.OriginalObservationId;
            OriginalWindow = result.OriginalWindow;
            Outcome = result.Outcome;
            Reason = result.Reason;
            CheckId = result.CheckId;
            standalone = result.Standalone;
            if (result.Fresh == null)
                return;

            Fresh = Reports.ForDomainScan(result.Fresh);
            FreshRunId = Fresh.Evaluation.Collection.RunId;
            FreshCollectionId = Fresh.Evaluation.Collection.CollectionId;
            FreshCollectionVersion = CollectionExecution.Version;
            FreshEvaluationId = Fresh.Evaluation.EvaluationId;
            if (result.Selected != null)
            {
                FreshObservationId = result.Selected.GetObservationId();
                FreshWindow = result.Selected.GetObservationWindow();
            }
        }

        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public string CheckId { get; private set; }
        public SavedEvaluation Original { get; private set; }
        public Guid OriginalRunId { get; private set; }
        public Guid OriginalCollectionId { get; private set; }
        public int OriginalCollectionVersion { get; private set; }
        public Guid SubjectGuid { get; private set; }
        public string OriginalOriginSha256 { get; private set; }
        public string OriginalFindingId { get; private set; }
        public string OriginalObservationId { get; private set; }
        public ObservationWindow OriginalWindow { get; private set; }
        public DomainReport Fresh { get; private set; }
        public Guid? FreshRunId { get; private set; }
        public Guid? FreshCollectionId { get; private set; }
        public int? FreshCollectionVersion { get; private set; }
        public Guid? FreshEvaluationId { get; private set; }
        public Guid? FreshObservationId { get; private set; }
        public ObservationWindow FreshWindow { get; private set; }

        public AccountResult GetStandaloneObservation()
        {
            return standalone;
        }
    }

    public sealed class AccountOriginRecheckReport
    {
        private readonly FreshAccountObservation standaloneObservation;

        internal AccountOriginRecheckReport(AccountOriginRecheckResult selected)
        {
            Original = selected.Original;
            OriginalOriginSha256 = selected.OriginalOriginSha256;
            Outcome = selected.Outcome;
            Reason = selected.Reason;
            FreshRunId = selected.FreshRunId;
            FreshCollectionId = selected.FreshCollectionId;
            FreshCollectionVersion = selected.FreshCollectionVersion;
            FreshEvaluationId = selected.FreshEvaluationId;
            standaloneObservation = selected.GetStandaloneObservation();
            if (selected.Linked != null)
                Linked = new AccountRecheckReport(selected.Linked);
        }

        public SavedEvaluation Original { get; private set; }
        public string OriginalOriginSha256 { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public Guid? FreshRunId { get; private set; }
        public Guid? FreshCollectionId { get; private set; }
        public int? FreshCollectionVersion { get; private set; }
        public Guid? FreshEvaluationId { get; private set; }
        public AccountRecheckReport Linked { get; private set; }

        public FreshAccountObservation GetStandaloneObservation()
        {
            return standaloneObservation;
        }
    }

    public sealed class AccountEvidenceReport
    {
        internal AccountEvidenceReport(SavedAccountEvidence evidence, SavedEvaluation selected)
        {
            ArtifactId = evidence.ArtifactId;
            ArtifactVersion = evidence.ArtifactVersion;
            EvidenceSha256 = evidence.Sha256;
            EvaluationId = selected.EvaluationId;
            Execution = selected.Execution;
            Coverage = selected.Coverage;
            Outcome = selected.Outcome;
            RuleId = evidence.RuleId;
            DirectoryAuthority = evidence.DirectoryAuthority;
            SourceId = evidence.SourceId;
            ReaderViewId = evidence.ReaderViewId;
            ScopeId = evidence.ScopeId;
            SearchBase = evidence.SearchBase;
            ObjectGuid = evidence.ObjectGuid;
            ObservedAt = evidence.ObservedAt;
            if (Execution == "Recorded" || (Execution == "Reevaluated" && Outcome != "Unknown"))
            {
                Enabled = evidence.Enabled;
                if (evidence.RuleId == "ACCOUNT.PASSWORD_NEVER_EXPIRES")
                    PasswordNeverExpires = evidence.FlagSet;
            }

            if (Execution == "Recorded")
            {
                FactStatus = "Retained";
                Reason = "RecordedDecision";
                Uncertainty = "This is the decision preserved in the saved account evidence.";
                NextSafeObservation = "Explicitly reevaluate only with qualified retained facts and a trusted local rule.";
                if (evidence.IsRecordedNextLogon)
                {
                    NextSafeObservation = "If current state is needed, explicitly request a comparable next-logon observation.";
                    if (Outcome == "Unknown" && Coverage == "Limited")
                        Uncertainty = "The saved decision did not establish next-logon password-change status in the checked scope.";
                }
                else if (Outcome == "Unknown" && Coverage == "Limited")
                    ExplainRecordedEvidenceLimit(evidence, selected.Reason);
            }
            else if (Execution == "UnsupportedImplementation")
            {
                FactStatus = "Unqualified";
                Reason = selected.Reason;
                Uncertainty = "A compatible local rule was unavailable.";
                NextSafeObservation = "Select a compatible trusted local rule before reevaluating.";
            }
            else if (Outcome == "Unknown")
            {
                FactStatus = "Incomplete";
                Reason = selected.Reason;
                Uncertainty = "The retained facts cannot establish a qualified scoped decision.";
                NextSafeObservation = "Obtain the missing account facts with an independently verified reader view and coverage.";
            }
            else
            {
                FactStatus = "QualifiedWithinScope";
                Reason = selected.Reason;
                Uncertainty = Coverage == "Complete"
                    ? "This decision applies at the recorded observation time within the checked scope."
                    : "This decision applies to the observed account. Broader coverage is unverified.";
                NextSafeObservation = "If current state is needed, explicitly request a comparable account observation.";
            }
        }

        private void ExplainRecordedEvidenceLimit(SavedAccountEvidence evidence, string recordedReason)
        {
            if (SavedAccountEvidence.ColdRuleVersion(evidence.RuleId) != evidence.RuleVersion)
            {
                Uncertainty = "A compatible local rule version is unavailable for this saved decision.";
                NextSafeObservation = "Select a compatible trusted local rule before considering explicit reevaluation.";
                return;
            }

            // Explain only recognized causes supported by the retained facts.
            switch (recordedReason)
            {
                case "UserAccountControlMissing":
                case "UserAccountControlInvalid":
                    if (!evidence.Enabled.HasValue && !evidence.FlagSet.HasValue)
                    {
                        Uncertainty = "The saved evidence has no usable account-control fact for the selected account.";
                        NextSafeObservation = "Obtain an independently qualified observation of the selected account setting.";
                    }
                    break;
                case "ReaderViewUnverified":
                    if (!evidence.ReaderViewVerified && evidence.Enabled.HasValue)
                    {
                        Uncertainty = "The saved observation lacks a verified reader view.";
                        NextSafeObservation = "Verify the reader view before obtaining another observation of the selected account.";
                    }
                    break;
                case "PageIncomplete":
                    if (evidence.ReaderViewVerified && !evidence.TerminalCoverageVerified && evidence.Enabled.HasValue)
                    {
                        Uncertainty = "The saved capture did not establish complete coverage of the selected scope.";
                        NextSafeObservation = "Obtain a complete observation of the same scope before drawing an absence conclusion.";
                    }
                    break;
            }
        }

        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string EvidenceSha256 { get; private set; }
        public string EvaluationId { get; private set; }
        public string Execution { get; private set; }
        public string Coverage { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public string RuleId { get; private set; }
        public string DirectoryAuthority { get; private set; }
        public string SourceId { get; private set; }
        public string ReaderViewId { get; private set; }
        public string ScopeId { get; private set; }
        public string SearchBase { get; private set; }
        public Guid ObjectGuid { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }
        public bool? Enabled { get; private set; }
        public bool? PasswordNeverExpires { get; private set; }
        public string FactStatus { get; private set; }
        public string Uncertainty { get; private set; }
        public string NextSafeObservation { get; private set; }
    }

    public sealed class AccountRecheckReport
    {
        internal AccountRecheckReport(AccountRecheckResult selected)
        {
            var original = selected.Selection;
            ArtifactId = original.ArtifactId;
            ArtifactVersion = original.ArtifactVersion;
            OriginalEvidenceSha256 = original.Sha256;
            OriginalEvaluationId = original.EvaluationId;
            OriginalFindingId = original.FindingId;
            OriginalObservationId = original.ObservationId;
            RuleId = selected.RuleId;
            RuleVersion = original.RuleVersion;
            SubjectGuid = original.SubjectGuid;
            OriginalObservedAt = original.ObservedAt;
            OriginalWindow = original.OriginalWindow;
            FreshObservedAt = selected.ObservedAt;
            FreshObservationId = selected.FreshObservationId;
            FreshWindow = selected.FreshWindow;
            RequestedDirectoryAuthority = selected.DirectoryAuthority;
            RequestedSourceId = selected.SourceId;
            RequestedScopeId = selected.ScopeId;
            RequestedSearchBase = selected.SearchBase;
            RequestedSearchScope = selected.SearchScope;
            Outcome = selected.Outcome;
            Reason = selected.Reason;

            bool confirmed = selected.DirectoryAuthority != null &&
                (Outcome == "Persists" || Outcome == "VerifiedAbsentWithinCheckedScope");
            ScopeStatus = confirmed ? "Confirmed" : "Unconfirmed";
            Coverage = confirmed ? "Complete" : "Limited";
            if (confirmed)
            {
                Enabled = selected.ObservedAccount.Enabled;
                PasswordNeverExpires = selected.ObservedAccount.PasswordNeverExpires;
                Uncertainty = "The linked result applies to this account within the checked scope and observation window.";
                NextSafeObservation = "If current state is needed, explicitly request another comparable observation of this account.";
                return;
            }

            Uncertainty = "The fresh evidence does not establish comparable state for this account.";
            switch (Reason)
            {
                case "RecheckClockMovedBackward":
                    NextSafeObservation = "Establish trustworthy observation timing before explicitly rechecking.";
                    break;
                case "RecheckApprovalExpiredDuringCollection":
                case "OriginalApprovalUnavailableBeforeTargetedRead":
                    NextSafeObservation = "Obtain current approval for the original finding before explicitly rechecking.";
                    break;
                case "FreshObservationOutsideDispatch":
                    NextSafeObservation = "Verify when the provider observed this account within the requested read before explicitly rechecking.";
                    break;
                default:
                    NextSafeObservation = "Verify the selected account, directory source, reader visibility and observation timing before explicitly rechecking.";
                    break;
            }
        }

        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string OriginalEvidenceSha256 { get; private set; }
        public string OriginalEvaluationId { get; private set; }
        public string OriginalFindingId { get; private set; }
        public string OriginalObservationId { get; private set; }
        public string RuleId { get; private set; }
        public string RuleVersion { get; private set; }
        public Guid SubjectGuid { get; private set; }
        public DateTimeOffset OriginalObservedAt { get; private set; }
        public ObservationWindow OriginalWindow { get; private set; }
        public DateTimeOffset? FreshObservedAt { get; private set; }
        public string FreshObservationId { get; private set; }
        public ObservationWindow FreshWindow { get; private set; }
        public string RequestedDirectoryAuthority { get; private set; }
        public string RequestedSourceId { get; private set; }
        public string RequestedScopeId { get; private set; }
        public string RequestedSearchBase { get; private set; }
        public string RequestedSearchScope { get; private set; }
        public string ScopeStatus { get; private set; }
        public string Coverage { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public bool? Enabled { get; private set; }
        public bool? PasswordNeverExpires { get; private set; }
        public string Uncertainty { get; private set; }
        public string NextSafeObservation { get; private set; }
    }
}
