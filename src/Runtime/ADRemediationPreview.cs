using System;

namespace ADAnalyzer.Remediation
{
    public sealed class PreviewAction
    {
        public PreviewAction(Guid actionId, Guid objectGuid, string distinguishedName, string server,
            bool? reviewedEnabled)
        {
            ActionId = actionId;
            ObjectGuid = objectGuid;
            DistinguishedName = distinguishedName;
            Server = server;
            ReviewedEnabled = reviewedEnabled;
        }

        public Guid ActionId { get; private set; }
        public Guid ObjectGuid { get; private set; }
        public string DistinguishedName { get; private set; }
        public string Server { get; private set; }
        public string Action { get { return "DisableAccount"; } }
        public bool? ReviewedEnabled { get; private set; }
        public bool ProposedEnabled { get { return false; } }
        public bool CurrentStateVerified { get { return false; } }
        public bool PostconditionVerified { get { return false; } }
        public string NextVerification
        {
            get { return "Verify the account's current state independently before any separate approval."; }
        }
    }
}
