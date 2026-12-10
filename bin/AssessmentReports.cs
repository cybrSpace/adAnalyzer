using System;

namespace ADAnalyzer.Assessment
{
    public static class Reports
    {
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
}
