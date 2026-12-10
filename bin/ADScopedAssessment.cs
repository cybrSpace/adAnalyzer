using System;
using System.Collections.Generic;

namespace ADAnalyzer.Assessment
{
    internal sealed class ScopedAccountRule
    {
        internal static readonly ScopedAccountRule PasswordNeverExpires =
            new ScopedAccountRule("ACCOUNT.PASSWORD_NEVER_EXPIRES", 0x00010000U,
                "PasswordNeverExpiresSet", "PasswordNeverExpiresClear");

        private static readonly ScopedAccountRule[] Supported = {
            PasswordNeverExpires,
            new ScopedAccountRule("A82.ACCOUNT.PASSWORD_NOT_REQUIRED", 0x00000020U,
                "PasswordNotRequiredSet", "PasswordNotRequiredClear"),
            new ScopedAccountRule("A82.ACCOUNT.REVERSIBLE_STORAGE_FLAG", 0x00000080U,
                "ReversibleStorageAccountFlagSet", "ReversibleStorageAccountFlagClear"),
            new ScopedAccountRule("A82.KERBEROS.DES_ONLY", 0x00200000U,
                "DesOnlySet", "DesOnlyClear"),
            new ScopedAccountRule("A82.KERBEROS.PREAUTH_NOT_REQUIRED", 0x00400000U,
                "PreauthenticationNotRequiredSet", "PreauthenticationNotRequiredClear")
        };

        private readonly uint mask;

        private ScopedAccountRule(string ruleId, uint mask, string setReason, string clearReason)
        {
            RuleId = ruleId;
            this.mask = mask;
            SetReason = setReason;
            ClearReason = clearReason;
        }

        internal string RuleId { get; private set; }
        internal string SetReason { get; private set; }
        internal string ClearReason { get; private set; }

        internal bool IsPasswordNeverExpires
        {
            get { return ReferenceEquals(this, PasswordNeverExpires); }
        }

        internal static ScopedAccountRule Select(string ruleId)
        {
            foreach (var rule in Supported)
            {
                if (StringComparer.Ordinal.Equals(ruleId, rule.RuleId))
                    return rule;
            }
            throw new ArgumentException("The profile selects an unsupported account setting.", "RuleId");
        }

        internal bool IsSet(uint accountControl)
        {
            return (accountControl & mask) != 0;
        }
    }

    public sealed class AccountSettingEvaluator
    {
        private const uint AccountDisabled = 0x00000002;

        public ScopedAccountResult Evaluate(ScopedAssessmentPlan plan, ScopedUserRecord row,
            bool readerViewVerified, bool terminalPage)
        {
            if (plan == null)
                throw new ArgumentNullException("plan");
            if (row == null || !row.ObjectGuid.HasValue)
                return new ScopedAccountResult("Unknown", "SubjectIdentityUnverified");

            var guid = row.ObjectGuid;
            if (!ScopedDirectoryName.IsImmediateChild(row.DistinguishedName, plan.Profile.SearchBase))
                return new ScopedAccountResult("Unknown", "SubjectOutOfScope", guid);
            if (row.ObjectClasses.Count == 0 || string.IsNullOrWhiteSpace(row.ObjectCategory))
                return new ScopedAccountResult("Unknown", "SubjectKindUnverified", guid);
            bool isUser = ContainsClass(row, "user");
            bool isPerson = ScopedDirectoryName.IsPersonCategory(row.ObjectCategory);
            bool isComputer = ContainsClass(row, "computer");
            bool isContact = ContainsClass(row, "contact");
            // Computer records can include the inherited user class. A partial class list proves neither kind.
            if ((isComputer && !isPerson && !isContact) || (isContact && !isUser && !isComputer))
                return new ScopedAccountResult("NotApplicable", "SubjectIsNotUser", guid);
            if (!isUser || !isPerson || isComputer || isContact)
                return new ScopedAccountResult("Unknown", "SubjectKindUnverified", guid);
            if (!row.UserAccountControl.HasValue)
            {
                var reason = row.HasAccountControl ? "UserAccountControlInvalid" : "UserAccountControlMissing";
                return new ScopedAccountResult("Unknown", reason, guid);
            }

            uint control = row.UserAccountControl.Value;
            bool enabled = (control & AccountDisabled) == 0;
            var rule = plan.Profile.AccountRule;
            bool flagSet = rule.IsSet(control);
            bool? neverExpires = rule.IsPasswordNeverExpires ? (bool?)flagSet : null;
            if (!readerViewVerified)
                return new ScopedAccountResult("Unknown", "ReaderViewUnverified", guid, enabled, neverExpires);
            if (!enabled)
                return new ScopedAccountResult("NotApplicable", "AccountDisabled", guid, enabled, neverExpires);
            bool allowedByProfile = rule.IsPasswordNeverExpires && plan.Profile.AllowPasswordNeverExpires;
            if (flagSet && !allowedByProfile)
                return new ScopedAccountResult("Finding", rule.SetReason, guid, enabled, neverExpires);
            if (!terminalPage)
                return new ScopedAccountResult("Unknown", "PageIncomplete", guid, enabled, neverExpires);
            return new ScopedAccountResult("ScopedNonfinding",
                flagSet ? "AllowedByProfile" : rule.ClearReason, guid, enabled, neverExpires);
        }

        private static bool ContainsClass(ScopedUserRecord row, string name)
        {
            foreach (string objectClass in row.ObjectClasses)
            {
                if (StringComparer.OrdinalIgnoreCase.Equals(objectClass, name))
                    return true;
            }
            return false;
        }
    }

    public sealed class Analyzer
    {
        public ScopedAssessment Assessment { get; private set; }

        public Analyzer(ScopedAssessmentProfile profile, Func<object, string> readerIdentity,
            Func<ScopedDirectoryRequest, object, ScopedDirectoryIdentity> readIdentity,
            Func<ScopedDirectoryRequest, object, ScopedUserPage> readUsers)
        {
            Assessment = new ScopedAssessment(profile, readerIdentity, readIdentity, readUsers);
        }
    }

    public sealed class ScopedAssessment
    {
        private readonly ScopedAssessmentProfile profile;
        private readonly Func<object, string> readerIdentity;
        private readonly Func<ScopedDirectoryRequest, object, ScopedDirectoryIdentity> readIdentity;
        private readonly Func<ScopedDirectoryRequest, object, ScopedUserPage> readUsers;
        private readonly object owner = new object();
        private readonly AccountSettingEvaluator evaluator = new AccountSettingEvaluator();

        internal ScopedAssessment(ScopedAssessmentProfile profile, Func<object, string> readerIdentity,
            Func<ScopedDirectoryRequest, object, ScopedDirectoryIdentity> readIdentity,
            Func<ScopedDirectoryRequest, object, ScopedUserPage> readUsers)
        {
            if (profile == null)
                throw new ArgumentNullException("profile");
            if (readerIdentity == null)
                throw new ArgumentNullException("readerIdentity");
            if (readIdentity == null)
                throw new ArgumentNullException("readIdentity");
            if (readUsers == null)
                throw new ArgumentNullException("readUsers");
            this.profile = profile;
            this.readerIdentity = readerIdentity;
            this.readIdentity = readIdentity;
            this.readUsers = readUsers;
        }

        public ScopedAssessmentPlan Plan()
        {
            return new ScopedAssessmentPlan(profile, owner);
        }

        public ScopedScanResult Scan(ScopedAssessmentPlan plan, object credential)
        {
            if (plan == null || !ReferenceEquals(plan.Owner, owner))
                throw new ArgumentException("Scan requires a plan issued by this assessment.", "plan");
            if (credential == null ||
                !StringComparer.OrdinalIgnoreCase.Equals(profile.ReaderIdentity, readerIdentity(credential)))
                throw new ArgumentException("Scan requires the explicit credential selected by the plan.", "credential");

            var identity = readIdentity(plan.IdentityRequest, credential);
            if (identity == null || !identity.Available)
                return Limited(plan, "DirectoryIdentityUnavailable", null);
            if (!StringComparer.OrdinalIgnoreCase.Equals(identity.Server, profile.Server) ||
                !StringComparer.OrdinalIgnoreCase.Equals(identity.NamingContext, profile.NamingContext))
                return Limited(plan, "DirectoryIdentityMismatch", null);

            var page = readUsers(plan.UserRequest, credential);
            if (page == null || !page.Available)
                return Limited(plan, page != null && page.Denied ? "DirectoryReadDenied" :
                    "DirectoryReadUnavailable", page == null ? null : (DateTimeOffset?)page.ObservedAt);
            if (page.ObservedAt == DateTimeOffset.MinValue)
                return Limited(plan, "ObservationTimeUnverified", null);
            if (page.Rows.Count > plan.UserRequest.PageSize)
                return Limited(plan, "PageLimitExceeded", page.ObservedAt);
            if (page.Rows.Count == 0)
                return Limited(plan, "NoSubjectsObserved", page.ObservedAt);

            var counts = new Dictionary<Guid, int>();
            foreach (var row in page.Rows)
            {
                if (row == null || !row.ObjectGuid.HasValue)
                    continue;
                var guid = row.ObjectGuid.Value;
                int count;
                counts.TryGetValue(guid, out count);
                counts[guid] = count + 1;
            }

            var results = new List<ScopedAccountResult>(page.Rows.Count);
            bool limited = !page.ReaderViewVerified || !page.Terminal;
            foreach (var row in page.Rows)
            {
                var result = row != null && row.ObjectGuid.HasValue && counts[row.ObjectGuid.Value] > 1
                    ? new ScopedAccountResult("Unknown", "SubjectIdentityAmbiguous", row.ObjectGuid)
                    : evaluator.Evaluate(plan, row, page.ReaderViewVerified, page.Terminal);
                limited = limited || result.Outcome == "Unknown";
                results.Add(result);
            }
            return new ScopedScanResult(plan, limited ? "Limited" : "Complete", results, page.ObservedAt);
        }

        private static ScopedScanResult Limited(ScopedAssessmentPlan plan, string reason, DateTimeOffset? observedAt)
        {
            return new ScopedScanResult(plan, "Limited",
                new[] { new ScopedAccountResult("Unknown", reason) }, observedAt);
        }
    }
}
