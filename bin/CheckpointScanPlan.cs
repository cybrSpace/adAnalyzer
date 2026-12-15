using System;
using System.Collections.ObjectModel;

namespace ADAnalyzer.Assessment
{
    public sealed class CheckpointScanPlan
    {
        private readonly Plan[] subjects;
        private readonly DirectoryReadApproval[] approvals;

        public ReadOnlyCollection<DirectoryRequest> Requests { get; private set; }
        internal object Owner { get; private set; }

        internal CheckpointScanPlan(object owner, Profile first, Profile second,
            DirectoryReadApproval firstApproval, DirectoryReadApproval secondApproval)
        {
            if (first == null || second == null ||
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

            firstApproval.Validate(first);
            secondApproval.Validate(second);
            Owner = owner;
            approvals = new[] { firstApproval, secondApproval };
            subjects = new[]
            {
                new Plan(first, owner, authorizedRead: true),
                new Plan(second, owner, authorizedRead: true)
            };
            Requests = Array.AsReadOnly(new[] { subjects[0].UserRequest, subjects[1].UserRequest });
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
