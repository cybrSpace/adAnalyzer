using System;
using System.Collections;
using System.Management.Automation;
using System.Threading;

namespace ADAnalyzer.Assessment
{
    public sealed class AccountReadPairApproval
    {
        private readonly Profile nextLogon;
        internal DirectoryReadApproval DirectoryApproval { get; private set; }

        public AccountReadPairApproval(object definition)
        {
            var fields = AssessmentInput.CaptureNativeMap(definition, 5, "account pair approval");
            if (fields.Count != 5)
                throw new ArgumentException("Select both exact profiles, approval window and duration.", "definition");
            var selectedNextLogon = Profile.CaptureBoundedProfile(fields["NextLogonProfile"], "approved next-logon profile");
            nextLogon = new Profile(selectedNextLogon);
            DirectoryApproval = new DirectoryReadApproval(new Hashtable {
                { "Profile", fields["DisabledProfile"] },
                { "ValidFrom", fields["ValidFrom"] },
                { "ValidThrough", fields["ValidThrough"] },
                { "MaximumDuration", fields["MaximumDuration"] }
            });
            RequirePair(DirectoryApproval.SelectedProfile, nextLogon);
        }

        internal void Validate(Profile disabled, Profile selectedNextLogon)
        {
            RequirePair(disabled, selectedNextLogon);
            DirectoryApproval.Validate(disabled);
            if (!nextLogon.Matches(selectedNextLogon) || nextLogon.SubjectGuid != selectedNextLogon.SubjectGuid)
                throw new ArgumentException("The approval must select this exact named next-logon profile.", "approval");
        }

        private static void RequirePair(Profile disabled, Profile nextLogon)
        {
            if (disabled == null || nextLogon == null || !disabled.AccountRule.IsDisabledState ||
                !nextLogon.AccountRule.ReadsPasswordLastSet || !disabled.SubjectGuid.HasValue ||
                disabled.SubjectGuid != nextLogon.SubjectGuid || !disabled.MatchesReadContext(nextLogon))
                throw new ArgumentException("Select disabled-state and next-logon profiles for the same approved user and read context.");
        }
    }

    public sealed class AccountReadPairPlan
    {
        internal Plan Disabled { get; private set; }
        internal Plan NextLogon { get; private set; }

        internal AccountReadPairPlan(Profile disabled, Profile nextLogon, object owner)
        {
            NextLogon = new Plan(nextLogon, owner, authorizedRead: true);
            Disabled = new Plan(disabled, owner, authorizedRead: true, approvedUserRequest: NextLogon.UserRequest);
        }

        public DirectoryRequest IdentityRequest { get { return NextLogon.IdentityRequest; } }
        public DirectoryRequest UserRequest { get { return NextLogon.UserRequest; } }
        public Profile DisabledProfile { get { return Disabled.Profile; } }
        public Profile NextLogonProfile { get { return NextLogon.Profile; } }
    }

    public sealed class AccountReadPairResult
    {
        internal AccountReadPairResult(ScanResult disabled, ScanResult nextLogon)
        {
            Disabled = disabled;
            NextLogon = nextLogon;
        }

        public ScanResult Disabled { get; private set; }
        public ScanResult NextLogon { get; private set; }
    }

    public sealed class AccountReadPair
    {
        private readonly Profile disabled;
        private readonly Profile nextLogon;
        private readonly Func<object, string> readerIdentity;
        private readonly AuthorizedDirectoryReader reader;
        private readonly AccountSettingEvaluator evaluator = new AccountSettingEvaluator();
        private readonly object owner = new object();

        public AccountReadPair(Profile disabled, Profile nextLogon, Func<object, string> readerIdentity,
            AccountReadPairApproval approval, Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            if (readerIdentity == null)
                throw new ArgumentNullException("readerIdentity");
            reader = new AuthorizedDirectoryReader(disabled, nextLogon, approval, dispatch);
            this.disabled = disabled;
            this.nextLogon = nextLogon;
            this.readerIdentity = readerIdentity;
        }

        public static AccountReadPair FromProfiles(object disabled, object nextLogon, Func<object, string> readerIdentity,
            AccountReadPairApproval approval, Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            return new AccountReadPair(
                new Profile(Profile.CaptureBoundedProfile(disabled, "selected disabled-state profile")),
                new Profile(Profile.CaptureBoundedProfile(nextLogon, "selected next-logon profile")),
                readerIdentity, approval, dispatch);
        }

        public AccountReadPairPlan Plan()
        {
            return new AccountReadPairPlan(disabled, nextLogon, owner);
        }

        public AccountReadPairResult Scan(AccountReadPairPlan plan, object credential)
        {
            return Scan(plan, credential, CancellationToken.None);
        }

        public AccountReadPairResult Scan(AccountReadPairPlan plan, object credential, CancellationToken cancellation)
        {
            if (plan == null || !ReferenceEquals(plan.NextLogon.Owner, owner))
                throw new ArgumentException("Scan requires a pair plan issued by this account assessment.", "plan");
            if (credential == null || !StringComparer.OrdinalIgnoreCase.Equals(disabled.ReaderIdentity, readerIdentity(credential)))
                throw new ArgumentException("Scan requires the explicit credential selected by the plan.", "credential");
            AuthorizedDirectoryReader.RequireUsableCredential(credential);
            using (cancellation.IsCancellationRequested ? null : ScanWorker.ReserveForegroundRead())
            {
                var evidence = reader.Collect(plan.NextLogon, credential, cancellation);
                return new AccountReadPairResult(
                    Operations.EvaluateCaptured(plan.Disabled, evidence, evaluator),
                    Operations.EvaluateCaptured(plan.NextLogon, evidence, evaluator));
            }
        }
    }
}
