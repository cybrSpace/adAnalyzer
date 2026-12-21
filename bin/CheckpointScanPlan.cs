using System;
using System.Collections.ObjectModel;
using System.IO;

namespace ADAnalyzer.Assessment
{
    public sealed class CheckpointScanPlan
    {
        private readonly Plan[] subjects;
        private readonly DirectoryReadApproval[] approvals;

        public ReadOnlyCollection<DirectoryRequest> Requests { get; private set; }
        internal object Owner { get; private set; }
        internal Guid Cohort { get; private set; }
        internal bool IsExpiry { get { return Cohort != Guid.Empty; } }

        // The existing ordered subject fingerprints bind both exact selectors and their settings.
        internal void WriteEvidenceBinding(BinaryWriter output)
        {
            if (IsExpiry)
            {
                output.Write(SavedAccountEvidence.PasswordExpiryRuleVersion);
                output.Write(Cohort.ToByteArray());
            }
        }

        internal CheckpointScanPlan(object owner, Profile first, Profile second,
            DirectoryReadApproval firstApproval, DirectoryReadApproval secondApproval)
        {
            if (firstApproval != null)
                Cohort = firstApproval.Cohort;
            if (IsExpiry)
            {
                if (first == null || second == null || secondApproval == null ||
                    secondApproval.Cohort != Cohort || firstApproval.CheckpointSubject == secondApproval.CheckpointSubject ||
                    !first.Matches(second))
                    throw new ArgumentException("Select two distinct expiry subjects under one approved profile and cohort.");
            }
            else if (first == null || second == null ||
                !first.AccountRule.IsDisabledState || !second.AccountRule.IsDisabledState ||
                !first.SubjectGuid.HasValue || !second.SubjectGuid.HasValue ||
                first.SubjectGuid == second.SubjectGuid)
                throw new ArgumentException("Select two distinct named account subjects for the disabled-state checkpoint.");
            if (first.DirectoryAuthority != second.DirectoryAuthority || first.SourceId != second.SourceId ||
                first.Server != second.Server || first.NamingContext != second.NamingContext ||
                first.ScopeId != second.ScopeId || first.SearchBase != second.SearchBase ||
                first.ReaderViewId != second.ReaderViewId || first.ReaderIdentity != second.ReaderIdentity)
                throw new ArgumentException("Checkpoint subjects must use one exact source, scope and reader view.");
            if (firstApproval == null)
                throw new ArgumentNullException("firstApproval");
            if (secondApproval == null)
                throw new ArgumentNullException("secondApproval");

            Owner = owner;
            approvals = new[] { firstApproval, secondApproval };
            subjects = new[] { Select(first, firstApproval), Select(second, secondApproval) };
            Requests = Plan.Freeze(new[] { subjects[0].UserRequest, subjects[1].UserRequest });
        }

        private Plan Select(Profile profile, DirectoryReadApproval approval)
        {
            if (!IsExpiry)
            {
                approval.Validate(profile);
                return new Plan(profile, Owner, authorizedRead: true);
            }

            var plan = new Plan(profile, Owner, approval.CheckpointSubject, authorizedRead: true);
            if (!approval.MatchesCheckpoint(plan))
                throw new ArgumentException("The checkpoint approval does not match this expiry profile.", "approval");
            return plan;
        }

        internal Plan Subject(int index)
        {
            return subjects[index];
        }

        internal DirectoryReadApproval Approval(int index)
        {
            return approvals[index];
        }

        internal void RequireCurrentApproval(int index, DateTimeOffset now)
        {
            if (!approvals[index].Window.Contains(now))
                throw new InvalidOperationException("The checkpoint subject does not have a current read approval.");
        }
    }
}
