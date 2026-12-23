using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.Globalization;
using System.Management.Automation;
using System.Text;

namespace ADAnalyzer.Assessment
{
    internal static class AssessmentInput
    {
        internal static Hashtable CaptureNativeMap(object definition, int maximumFields, string description,
            Action<object> validateValue = null)
        {
            if (definition != null && definition.GetType() == typeof(PSObject))
                definition = ((PSObject)definition).ImmediateBaseObject;
            if (definition == null ||
                (definition.GetType() != typeof(Hashtable) && definition.GetType() != typeof(OrderedDictionary)))
                throw new ArgumentException("The " + description + " must be a native Hashtable or OrderedDictionary.", "definition");

            var source = (IDictionary)definition;
            if (source.Count > maximumFields)
                throw new ArgumentException("The " + description + " has too many fields.", "definition");

            // Copy stored entries without calling the caller's comparer or coercing values.
            var fields = new Hashtable(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry entry in source)
            {
                if (fields.Count >= maximumFields)
                    throw new ArgumentException("The " + description + " has too many fields.", "definition");
                var name = entry.Key as string;
                if (string.IsNullOrEmpty(name) || name.Length > 32 || fields.ContainsKey(name))
                    throw new ArgumentException("The " + description + " contains an invalid or duplicate field.", "definition");
                if (validateValue != null)
                    validateValue(entry.Value);
                fields.Add(name, entry.Value);
            }
            return fields;
        }
    }

    public sealed class Profile
    {
        private const int MaximumBoundedFields = 12;
        private const int MaximumBoundedTextLength = 4096;
        private readonly bool workerAdmitted;

        public string ProfileId { get; private set; }
        public string CheckId { get; private set; }
        public string RuleId { get { return Domain == null ? AccountRule.RuleId : null; } }
        public string DirectoryAuthority { get; private set; }
        public string NamingContext { get; private set; }
        public string SourceId { get; private set; }
        public string Server { get; private set; }
        public string ReaderViewId { get; private set; }
        public string ReaderIdentity { get; private set; }
        public string ScopeId { get; private set; }
        public string SearchBase { get; private set; }
        public bool AllowPasswordNeverExpires { get; private set; }
        internal DomainSettings Domain { get; private set; }

        internal AccountRule AccountRule { get; private set; }
        internal Guid? SubjectGuid { get; private set; }

        public Profile(IDictionary definition)
            : this(DomainSettings.IsRequested(definition) ? DomainSettings.Capture(definition) : definition, false)
        {
        }

        private Profile(IDictionary definition, bool workerAdmitted, object approvedInventory = null)
        {
            if (definition == null)
                throw new ArgumentNullException("definition");

            var fields = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry entry in definition)
            {
                var name = entry.Key as string;
                if (name == null || fields.ContainsKey(name))
                    throw new ArgumentException("The scoped profile contains an invalid or duplicate field.");
                fields.Add(name, entry.Value);
            }

            ProfileId = TakeText(fields, "ProfileId");
            object selectedScope;
            bool domainRequested = fields.TryGetValue("Scope", out selectedScope) &&
                "Domain".Equals(selectedScope as string, StringComparison.Ordinal);
            if (!domainRequested)
                CheckId = TakeText(fields, "CheckId");
            DirectoryAuthority = TakeText(fields, "DirectoryAuthority");
            NamingContext = TakeText(fields, "NamingContext");
            SourceId = TakeText(fields, "SourceId");
            Server = TakeText(fields, "Server");
            ReaderViewId = TakeText(fields, "ReaderViewId");
            ReaderIdentity = TakeText(fields, "ReaderIdentity");
            ScopeId = TakeText(fields, "ScopeId");
            SearchBase = TakeText(fields, "SearchBase");

            if (approvedInventory != null && !domainRequested)
                throw new ArgumentException("Approved inventory requires a Domain profile.");
            if (domainRequested)
            {
                if (!DomainSettings.IsRequested(definition))
                    throw new ArgumentException("The Domain profile requires a bounded native map.", "definition");
                fields.Remove("Scope");
                Domain = new DomainSettings(fields, this, approvedInventory);
                if (fields.Count != 0)
                    throw new ArgumentException("The Domain profile contains unsupported fields.");
                if (Uri.CheckHostName(Server) != UriHostNameType.Dns || Server.IndexOf('.') < 0)
                    throw new ArgumentException("Server must identify an explicit directory host by DNS name.");
                if (Domain.OneLevel)
                {
                    if (!DirectoryName.IsDomainContext(NamingContext) || !DirectoryName.IsOuInContext(SearchBase, NamingContext))
                        throw new ArgumentException("Select one bounded OU in the approved naming context.");
                }
                else if (!StringComparer.OrdinalIgnoreCase.Equals(SearchBase, NamingContext) ||
                    !DirectoryName.IsDomainContext(NamingContext))
                    throw new ArgumentException("The Domain search base must match the selected domain naming context.");
                AccountRule = AccountRule.PasswordNeverExpires;
                this.workerAdmitted = workerAdmitted;
                return;
            }

            object ruleId;
            AccountRule = fields.TryGetValue("RuleId", out ruleId)
                ? AccountRule.Select(ruleId as string)
                : AccountRule.PasswordNeverExpires;
            fields.Remove("RuleId");

            object subjectGuid;
            bool hasSubjectGuid = fields.TryGetValue("SubjectGuid", out subjectGuid);
            if (AccountRule.RequiresSubjectGuid)
            {
                SubjectGuid = ReadSubjectGuid(subjectGuid, AccountRule);
                fields.Remove("SubjectGuid");
            }
            else if (hasSubjectGuid)
                throw new ArgumentException("SubjectGuid applies only to a supported named-user rule.", "SubjectGuid");

            object allowed;
            if (fields.TryGetValue("AllowPasswordNeverExpires", out allowed))
            {
                if (!AccountRule.IsPasswordNeverExpires)
                    throw new ArgumentException("AllowPasswordNeverExpires applies only to the Password never expires rule.",
                        "AllowPasswordNeverExpires");
                if (!(allowed is bool))
                    throw new ArgumentException("AllowPasswordNeverExpires must be Boolean.");
                AllowPasswordNeverExpires = (bool)allowed;
                fields.Remove("AllowPasswordNeverExpires");
            }
            if (fields.Count != 0)
                throw new ArgumentException("The scoped profile contains unsupported fields.");
            if (Uri.CheckHostName(Server) != UriHostNameType.Dns || Server.IndexOf('.') < 0)
                throw new ArgumentException("Server must identify an explicit directory host by DNS name.");
            if (!DirectoryName.IsOuInContext(SearchBase, NamingContext))
                throw new ArgumentException("SearchBase must be a bounded OU in the named directory context.");
            this.workerAdmitted = workerAdmitted;
        }

        public static Profile FromDomainProfile(object definition, object approvedInventory)
        {
            return new Profile(DomainSettings.Capture(definition), false, approvedInventory);
        }

        public static Profile FromWorkerProfile(object definition, object approvedInventory)
        {
            return new Profile(DomainSettings.Capture(definition), true, approvedInventory);
        }

        public static Profile FromWorkerProfile(object definition)
        {
            var fields = DomainSettings.IsRequested(definition)
                ? DomainSettings.Capture(definition) : CaptureBoundedProfile(definition, "worker profile");
            return new Profile(fields, true);
        }

        internal static Hashtable CaptureBoundedProfile(object definition, string description)
        {
            return AssessmentInput.CaptureNativeMap(definition, MaximumBoundedFields, description, value =>
            {
                var text = value as string;
                if (text != null && text.Length > MaximumBoundedTextLength)
                    throw new ArgumentException("The " + description + " contains text beyond the allowed length.", "definition");
                if (text == null && !(value is Guid) && !(value is bool))
                    throw new ArgumentException("The " + description + " contains an unsupported field value.", "definition");
            });
        }

        internal void RequireWorkerProfile()
        {
            if (!workerAdmitted)
                throw new ArgumentException("The packaged scan worker requires a bounded worker profile.", "profile");
        }

        private static Guid ReadSubjectGuid(object value, AccountRule rule)
        {
            Guid guid;
            if (value is Guid)
                guid = (Guid)value;
            else
            {
                var text = value as string;
                if (text == null || text.Length != 36 || !Guid.TryParseExact(text, "D", out guid))
                    guid = Guid.Empty;
            }
            if (guid == Guid.Empty)
            {
                string ruleDescription = rule.IsDisabledState || rule.TargetsComputer ? "The named disabled-state rule" :
                    rule.ReadsPasswordLastSet ? "The next-logon password-change rule" : "The nondelegable-required rule";
                throw new ArgumentException(ruleDescription + " requires a nonempty SubjectGuid.", "SubjectGuid");
            }
            return guid;
        }

        internal static string TakeText(IDictionary fields, string name)
        {
            if (!fields.Contains(name))
                throw new ArgumentException("The scoped profile requires " + name + ".");
            var text = fields[name] as string;
            if (string.IsNullOrWhiteSpace(text) || text != text.Trim())
                throw new ArgumentException(name + " must be nonempty text without surrounding whitespace.");
            foreach (char character in text)
            {
                if (char.IsControl(character))
                    throw new ArgumentException(name + " must be text without control characters.");
            }
            fields.Remove(name);
            return text;
        }

        internal bool Matches(Profile candidate)
        {
            return ProfileId == candidate.ProfileId && CheckId == candidate.CheckId && RuleId == candidate.RuleId &&
                MatchesReadContext(candidate) && AllowPasswordNeverExpires == candidate.AllowPasswordNeverExpires &&
                (Domain == null ? candidate.Domain == null : Domain.Matches(candidate.Domain));
        }

        internal bool MatchesReadContext(Profile candidate)
        {
            return DirectoryAuthority == candidate.DirectoryAuthority && SourceId == candidate.SourceId &&
                Server == candidate.Server && NamingContext == candidate.NamingContext &&
                ReaderViewId == candidate.ReaderViewId &&
                StringComparer.OrdinalIgnoreCase.Equals(ReaderIdentity, candidate.ReaderIdentity) &&
                ScopeId == candidate.ScopeId && SearchBase == candidate.SearchBase;
        }
    }

    public sealed class Plan
    {
        public Profile Profile { get; private set; }
        public DirectoryRequest IdentityRequest { get; private set; }
        public DirectoryRequest UserRequest { get; private set; }
        public string EvidenceBoundary { get; private set; }
        internal DomainSettings Domain { get { return Profile.Domain; } }
        internal ReadOnlyCollection<DirectoryRequest> DomainRequests { get; private set; }

        // ReadOnlyCollection normally exposes the mutable backing list via ICollection.SyncRoot.
        internal sealed class IntentItems<T> : List<T>, ICollection
        {
            private readonly object sync = new object();

            internal IntentItems(IEnumerable<T> items) : base(items) { }
            internal IntentItems(int capacity) : base(capacity) { }

            object ICollection.SyncRoot { get { return sync; } }
        }

        internal static ReadOnlyCollection<T> Freeze<T>(IEnumerable<T> items)
        {
            return new IntentItems<T>(items).AsReadOnly();
        }

        public DomainSettings GetDomainSettings()
        {
            return Domain;
        }

        public ReadOnlyCollection<DirectoryRequest> GetDomainRequests()
        {
            return DomainRequests;
        }

        internal object Owner { get; private set; }
        internal Guid? SubjectGuid { get; private set; }
        internal Guid? OriginalSubjectGuid { get; private set; }
        internal bool AuthorizedRead { get; private set; }

        internal Plan(Profile profile, object owner, Guid? subjectGuid = null, Guid? originalSubjectGuid = null,
            bool authorizedRead = false, DirectoryRequest approvedUserRequest = null)
        {
            Profile = profile;
            Owner = owner;
            SubjectGuid = subjectGuid ?? profile.SubjectGuid;
            OriginalSubjectGuid = originalSubjectGuid;
            AuthorizedRead = authorizedRead;
            IdentityRequest = new DirectoryRequest(profile, false, null);
            UserRequest = approvedUserRequest ?? new DirectoryRequest(profile, true, SubjectGuid,
                Domain != null ? Domain.PageSize : authorizedRead || profile.AccountRule.TargetsComputer ? 1 : 4);
            if (Domain != null)
            {
                if (Domain.ExplicitFamilies != null)
                {
                    var requests = new List<DirectoryRequest>(Domain.ExplicitFamilies.Count);
                    foreach (string family in Domain.ExplicitFamilies)
                    {
                        requests.Add(family == "Users" ? UserRequest :
                            new DirectoryRequest(profile, true, null, Domain.PageSize, domainFamily: family));
                    }
                    DomainRequests = Freeze(requests);
                    UserRequest = DomainRequests[0];
                    EvidenceBoundary = "One selected domain and reader, with bounded pages for the selected object families. " +
                        "Population coverage is established separately for each family.";
                    return;
                }
                DomainRequests = Freeze(new[] { UserRequest });
                EvidenceBoundary = "One selected domain and reader, with bounded user pages. " +
                    "Decisions apply to observed users. Population coverage requires a verified view and a terminal page.";
                return;
            }
            EvidenceBoundary = profile.AccountRule.TargetsComputer
                ? "One selected source and reader, one OU level, one bounded computer page. "
                : "One selected source and reader, one OU level, one bounded user page. ";
            if (SubjectGuid.HasValue)
                EvidenceBoundary += "The selected subject is " + SubjectGuid.Value.ToString("D") + ". ";
            if (OriginalSubjectGuid.HasValue)
                EvidenceBoundary += "Origin preparation is scoped to " + OriginalSubjectGuid.Value.ToString("D") + ". ";
            EvidenceBoundary += "The observed account setting does not establish resultant policy or directory-wide visibility.";
        }

        internal Plan DetachDomainIntent()
        {
            var intent = (Plan)MemberwiseClone();
            intent.Owner = null;
            if (!HasConsistentDomainRequests())
            {
                // Preserve the mismatch for the worker's existing pre-dispatch refusal.
                intent.UserRequest = null;
                intent.DomainRequests = null;
                return intent;
            }
            intent.IdentityRequest = IdentityRequest.ForDispatch();
            var requests = new List<DirectoryRequest>(DomainRequests.Count);
            foreach (var request in DomainRequests)
                requests.Add(request.ForDispatch());
            intent.DomainRequests = Freeze(requests);
            intent.UserRequest = intent.DomainRequests[0];
            return intent;
        }

        internal bool MatchesDomainIntent(Plan candidate)
        {
            if (candidate == null || Domain == null || !Profile.Matches(candidate.Profile) ||
                !HasConsistentDomainRequests() || !candidate.HasConsistentDomainRequests() ||
                SubjectGuid != candidate.SubjectGuid || OriginalSubjectGuid != candidate.OriginalSubjectGuid ||
                AuthorizedRead != candidate.AuthorizedRead || EvidenceBoundary != candidate.EvidenceBoundary ||
                !IdentityRequest.Matches(candidate.IdentityRequest) || DomainRequests.Count != candidate.DomainRequests.Count)
                return false;
            for (int index = 0; index < DomainRequests.Count; index++)
            {
                if (!DomainRequests[index].Matches(candidate.DomainRequests[index]))
                    return false;
            }
            return true;
        }

        private bool HasConsistentDomainRequests()
        {
            return UserRequest != null && DomainRequests != null && DomainRequests.Count != 0 &&
                ReferenceEquals(UserRequest, DomainRequests[0]);
        }
    }

    public sealed class DirectoryRequest
    {
        public string Operation { get; private set; }
        public string DirectoryAuthority { get; private set; }
        public string SourceId { get; private set; }
        public string Server { get; private set; }
        public string ReaderViewId { get; private set; }
        public string ReaderIdentity { get; private set; }
        public string ScopeId { get; private set; }
        public string SearchBase { get; private set; }
        public string SearchScope { get; private set; }
        public string PopulationFilter { get; private set; }
        public ReadOnlyCollection<string> Properties { get; private set; }
        public int PageSize { get; private set; }
        private string continuationToken;
        public string ContinuationToken { get { return continuationToken; } }

        internal DirectoryRequest(Profile profile, bool users, Guid? subjectGuid, int pageSize = 4,
            string domainFamily = null)
        {
            DirectoryAuthority = profile.DirectoryAuthority;
            SourceId = profile.SourceId;
            Server = profile.Server;
            ReaderViewId = profile.ReaderViewId;
            ReaderIdentity = profile.ReaderIdentity;
            DomainContext = profile.NamingContext;
            if (domainFamily == "GPOs")
            {
                Operation = "ReadDomainGpoPage";
                ScopeId = profile.ScopeId;
                SearchBase = "CN=Policies,CN=System," + profile.SearchBase;
                SearchScope = "OneLevel";
                PopulationFilter = "(objectClass=groupPolicyContainer)";
                Properties = Plan.Freeze(new[] { "objectGUID", "name", "objectClass", "distinguishedName" });
                PageSize = pageSize;
            }
            else if (domainFamily == "Groups")
            {
                Operation = "ReadDomainGroupPage";
                ScopeId = profile.ScopeId;
                SearchBase = profile.SearchBase;
                SearchScope = "Subtree";
                PopulationFilter = "(&(objectClass=group)(objectCategory=group))";
                Properties = profile.Domain.GroupProperties(false);
                PageSize = pageSize;
            }
            else if (users)
            {
                bool computer = domainFamily == "Computers" || profile.AccountRule.TargetsComputer;
                Operation = profile.Domain != null ? (computer ? "ReadDomainComputerPage" : "ReadDomainUserPage") :
                    computer ? "ReadScopedComputerPage" : "ReadScopedUserPage";
                ScopeId = profile.ScopeId;
                SearchBase = profile.SearchBase;
                SearchScope = profile.Domain == null || profile.Domain.OneLevel ? "OneLevel" : "Subtree";
                var classClauses = computer
                    ? "(objectClass=computer)(objectCategory=computer)"
                    : "(objectClass=user)(objectCategory=person)";
                var guidClause = subjectGuid.HasValue ? FormatGuidClause(subjectGuid.Value) : string.Empty;
                PopulationFilter = "(&" + classClauses + guidClause + ")";
                var properties = new List<string> {
                    "objectGUID", "userAccountControl", "objectClass", "objectCategory", "distinguishedName"
                };
                if (profile.AccountRule.ReadsPasswordLastSet ||
                    (!computer && profile.Domain != null &&
                     System.Linq.Enumerable.Any(profile.Domain.Checks, check => check.Rule != null && check.Rule.ReadsPasswordLastSet)))
                {
                    properties.Add("pwdLastSet");
                }
                if (!computer && profile.Domain != null && profile.Domain.ReadsMembership)
                {
                    if (!System.Linq.Enumerable.Any(profile.Domain.Checks,
                        check => check.ObjectFamily == "Users" && check.Rule != null))
                        properties.Remove("userAccountControl");
                    properties.AddRange(new[] { "objectSid", "primaryGroupID", "memberOf" });
                }
                Properties = Plan.Freeze(properties);
                PageSize = pageSize;
            }
            else
            {
                Operation = profile.Domain == null ? "ReadBoundDirectoryIdentity" : "ReadDomainDirectoryIdentity";
                Properties = Plan.Freeze(new[] { "dnsHostName", "defaultNamingContext" });
            }
        }

        internal string DomainContext { get; private set; }

        private object membershipDispatch;
        private int issuedMemberships;

        public MembershipLinks CaptureMembershipLinks(Guid subjectGuid, string objectSid,
            Guid[] parentGroupGuids, bool complete)
        {
            if (membershipDispatch == null)
                throw new InvalidOperationException("Select an active Domain membership page request.");
            lock (membershipDispatch)
            {
                if (issuedMemberships >= PageSize)
                    throw new InvalidOperationException("The membership receipt count exceeds the approved page size.");
                issuedMemberships++;
            }
            return new MembershipLinks(membershipDispatch, subjectGuid, objectSid, parentGroupGuids, complete);
        }

        internal bool OwnsLinks(Guid? subject, MembershipLinks links)
        {
            return links != null && ReferenceEquals(membershipDispatch, links.Dispatch) && subject == links.Subject;
        }

        internal object PopulationDispatch { get; private set; }

        // A provider can identify known members omitted from this response. This evidence
        // narrows population coverage only and never supplies a reader or terminal receipt.
        public UserPage CaptureScopedPage(UserRecord[] rows, bool terminal, bool readerViewVerified,
            DateTimeOffset observedAt, Guid[] knownSubjects)
        {
            if (PopulationDispatch == null)
                throw new InvalidOperationException("Select a dispatched scoped Password never expires request.");
            if (rows == null || rows.Length > PageSize)
                throw new ArgumentException("Return at most one bounded account page.", "rows");
            if (knownSubjects == null || knownSubjects.Length == 0 || knownSubjects.Length > PageSize)
                throw new ArgumentException("Supply a bounded set of known subjects.", "knownSubjects");
            return UserPage.CaptureScoped(PopulationDispatch, rows, terminal, readerViewVerified, observedAt, knownSubjects);
        }

        public UserPage CaptureDomainPage(UserRecord[] rows, bool terminal, bool readerViewVerified,
            DateTimeOffset observedAt, string nextToken)
        {
            RequireDomainPageRequest();
            return UserPage.Capture(this, rows, terminal, readerViewVerified, observedAt, nextToken);
        }

        public UserPage CaptureDomainPage(UserRecord[] rows, bool terminal, bool readerViewVerified,
            DateTimeOffset observedAt, string nextToken, string sourceId, string cohortId)
        {
            var page = CaptureDomainPage(rows, terminal, readerViewVerified, observedAt, nextToken);
            page.BindSource(sourceId, cohortId);
            return page;
        }

        public UserPage RefuseDomainPage(bool denied)
        {
            RequireDomainPageRequest();
            return UserPage.Refuse(this, denied);
        }

        public GroupPage CaptureGroupPage(GroupRecord[] rows, bool terminal, bool readerViewVerified,
            DateTimeOffset observedAt, string nextToken)
        {
            RequireGroupPageRequest();
            return GroupPage.Capture(this, rows, terminal, readerViewVerified, observedAt, nextToken);
        }

        public GroupPage CaptureGroupPage(GroupRecord[] rows, bool terminal, bool readerViewVerified,
            DateTimeOffset observedAt, string nextToken, string sourceId, string cohortId)
        {
            var page = CaptureGroupPage(rows, terminal, readerViewVerified, observedAt, nextToken);
            page.Evidence.BindSource(sourceId, cohortId);
            return page;
        }

        public GroupPage RefuseGroupPage(bool denied)
        {
            RequireGroupPageRequest();
            return GroupPage.Refuse(this, denied);
        }

        public GpoPage CaptureGpoPage(GpoRecord[] rows, bool terminal, bool readerViewVerified,
            DateTimeOffset observedAt, string nextToken)
        {
            RequireGpoPageRequest();
            return GpoPage.Capture(this, rows, terminal, readerViewVerified, observedAt, nextToken);
        }

        public GpoPage RefuseGpoPage(bool denied)
        {
            RequireGpoPageRequest();
            return GpoPage.Refuse(this, denied);
        }

        private void RequireGpoPageRequest()
        {
            if (Operation != "ReadDomainGpoPage")
                throw new InvalidOperationException("Select a Domain GPO page request.");
        }

        private void RequireGroupPageRequest()
        {
            if (Operation != "ReadDomainGroupPage")
                throw new InvalidOperationException("Select a Domain group page request.");
        }

        private void RequireDomainPageRequest()
        {
            if (Operation != "ReadDomainUserPage" && Operation != "ReadDomainComputerPage")
                throw new InvalidOperationException("Select a Domain user page request.");
        }

        internal DirectoryRequest ForDispatch()
        {
            return (DirectoryRequest)MemberwiseClone();
        }

        internal DirectoryRequest ForPopulationDispatch()
        {
            var request = ForDispatch();
            request.PopulationDispatch = new object();
            return request;
        }

        internal DirectoryRequest ForContinuation(string token, DomainSettings expiredGroups = null)
        {
            var request = ForDispatch();
            request.continuationToken = token;
            if (expiredGroups != null)
                request.Properties = expiredGroups.GroupProperties(true);
            if (request.Properties.Contains("memberOf"))
                request.membershipDispatch = new object();
            return request;
        }

        internal bool Matches(DirectoryRequest candidate)
        {
            return Operation == candidate.Operation && DirectoryAuthority == candidate.DirectoryAuthority &&
                DomainContext == candidate.DomainContext &&
                SourceId == candidate.SourceId && Server == candidate.Server &&
                ReaderViewId == candidate.ReaderViewId && ReaderIdentity == candidate.ReaderIdentity &&
                ScopeId == candidate.ScopeId && SearchBase == candidate.SearchBase &&
                SearchScope == candidate.SearchScope && PopulationFilter == candidate.PopulationFilter &&
                PageSize == candidate.PageSize && ContinuationToken == candidate.ContinuationToken &&
                System.Linq.Enumerable.SequenceEqual(Properties, candidate.Properties, StringComparer.Ordinal);
        }

        private static string FormatGuidClause(Guid guid)
        {
            // LDAP compares the directory GUID as escaped octets in its binary order.
            var clause = new StringBuilder("(objectGUID=");
            foreach (byte part in guid.ToByteArray())
                clause.Append('\\').Append(part.ToString("X2", CultureInfo.InvariantCulture));
            return clause.Append(')').ToString();
        }
    }

    public sealed class DirectoryIdentity
    {
        public string Server { get; private set; }
        public string NamingContext { get; private set; }
        public bool Available { get; private set; }

        public DirectoryIdentity(string server, string namingContext, bool available)
        {
            Server = server;
            NamingContext = namingContext;
            Available = available;
        }
    }

    internal enum PasswordLastSetState
    {
        Missing,
        Invalid,
        Zero,
        Dated,
        Unavailable
    }

    public sealed class UserRecord
    {
        private static readonly long LatestFileTime = DateTimeOffset.MaxValue.ToFileTime();

        public Guid? ObjectGuid { get; private set; }
        public string DistinguishedName { get; private set; }
        public ReadOnlyCollection<string> ObjectClasses { get; private set; }
        public string ObjectCategory { get; private set; }
        public uint? UserAccountControl { get; private set; }
        internal bool HasAccountControl { get; private set; }
        internal PasswordLastSetState PasswordLastSet { get; private set; }

        internal MembershipLinks Membership { get; private set; }
        internal int? PrimaryGroupId { get; private set; }

        public UserRecord(object guid, string dn, string[] classes, string category, object uac, object passwordLastSet,
            MembershipLinks membership, int? primaryGroupId)
            : this(guid, dn, classes, category, uac, passwordLastSet)
        {
            Membership = membership;
            PrimaryGroupId = primaryGroupId;
        }

        public UserRecord(object guid, string dn, string[] classes, string category, object uac)
            : this(guid, dn, classes, category, uac, null)
        {
        }

        public UserRecord(object guid, string dn, string[] classes, string category, object uac, object passwordLastSet)
            : this(guid, dn, classes, category, uac, ClassifyPasswordLastSet(passwordLastSet))
        {
        }

        internal UserRecord(object guid, string dn, string[] classes, string category, object uac,
            PasswordLastSetState passwordLastSet)
        {
            Guid identity;
            if (guid is Guid)
                identity = (Guid)guid;
            else if (!Guid.TryParse(guid as string, out identity))
                identity = Guid.Empty;
            if (identity != Guid.Empty)
                ObjectGuid = identity;
            DistinguishedName = dn;
            ObjectClasses = Plan.Freeze(classes ?? new string[0]);
            ObjectCategory = category;
            HasAccountControl = uac != null;

            if (uac is uint)
                UserAccountControl = (uint)uac;
            else if (uac is int && (int)uac >= 0)
                UserAccountControl = (uint)(int)uac;
            else if (uac is long && (long)uac >= 0 && (long)uac <= uint.MaxValue)
                UserAccountControl = (uint)(long)uac;

            PasswordLastSet = passwordLastSet;
        }

        internal static PasswordLastSetState ClassifyPasswordLastSet(object value)
        {
            if (value == null)
                return PasswordLastSetState.Missing;

            long ticks;
            if (value is ulong && (ulong)value <= (ulong)long.MaxValue)
                ticks = (long)(ulong)value;
            else if (value is long || value is int || value is uint ||
                value is short || value is ushort || value is byte || value is sbyte)
                ticks = Convert.ToInt64(value);
            else
                return PasswordLastSetState.Invalid;

            if (ticks == 0)
                return PasswordLastSetState.Zero;
            return ticks > 0 && ticks <= LatestFileTime ? PasswordLastSetState.Dated : PasswordLastSetState.Invalid;
        }
    }

    public sealed class UserPage
    {
        public ReadOnlyCollection<UserRecord> Rows { get; private set; }
        public bool Available { get; private set; }
        public bool Terminal { get; private set; }
        public bool ReaderViewVerified { get; private set; }
        public bool Denied { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }

        internal DecisiveAccountObservation DecisiveObservation { get; private set; }
        internal string NextToken { get; private set; }
        internal DirectoryRequest DomainRequest { get; private set; }
        internal string DomainPageRefusal { get; private set; }

        internal PopulationEvidence Population { get; private set; }

        internal PopulationRoster Roster { get; private set; }

        internal string SourceId { get; private set; }
        internal string CohortId { get; private set; }

        internal void BindSource(string sourceId, string cohortId)
        {
            SourceId = CatalogInput.Name(sourceId);
            CohortId = CatalogInput.Name(cohortId);
        }

        internal void BindPopulation(bool verified, PopulationEvidence evidence, PopulationRoster roster)
        {
            Roster = roster;
            Population = evidence;
            ReaderViewVerified = verified;
        }

        internal object PopulationDispatch { get; private set; }
        internal bool KnownSubjectMissing { get; private set; }

        internal static UserPage CaptureScoped(object dispatch, UserRecord[] rows, bool terminal,
            bool readerViewVerified, DateTimeOffset observedAt, Guid[] knownSubjects)
        {
            var missing = new HashSet<Guid>();
            foreach (var subject in knownSubjects)
            {
                if (subject == Guid.Empty || !missing.Add(subject))
                    throw new ArgumentException("Known subjects require distinct nonempty GUIDs.", "knownSubjects");
            }

            var page = new UserPage(rows, true, terminal, readerViewVerified, observedAt);
            page.Rows = Plan.Freeze(page.Rows);
            foreach (var row in page.Rows)
            {
                if (row != null && row.ObjectGuid.HasValue)
                    missing.Remove(row.ObjectGuid.Value);
            }
            page.KnownSubjectMissing = missing.Count != 0;
            page.PopulationDispatch = dispatch;
            return page;
        }

        internal static UserPage Capture(DirectoryRequest request, UserRecord[] rows, bool terminal,
            bool readerViewVerified, DateTimeOffset observedAt, string nextToken)
        {
            string refusal = DomainPage.ObserveCapture(request, rows == null ? 0 : rows.Length,
                terminal, ref nextToken);
            if (refusal != null)
            {
                return new UserPage(null, false, false, false, observedAt) {
                    DomainRequest = request,
                    DomainPageRefusal = refusal
                };
            }
            return new UserPage(rows, true, terminal, readerViewVerified, observedAt) {
                DomainRequest = request,
                NextToken = nextToken
            };
        }

        internal static UserPage Refuse(DirectoryRequest request, bool denied)
        {
            return new UserPage(null, false, false, false, DateTimeOffset.MinValue,
                denied ? "DirectoryReadDenied" : null) {
                DomainRequest = request
            };
        }

        public UserPage(UserRecord[] rows, bool available, bool terminal,
            bool readerViewVerified, DateTimeOffset observedAt)
            : this(rows, available, terminal, readerViewVerified, observedAt, null)
        {
        }

        public UserPage(UserRecord[] rows, bool available, bool terminal,
            bool readerViewVerified, DateTimeOffset observedAt, string reason)
            : this(rows, available, terminal, readerViewVerified, observedAt, reason, null)
        {
        }

        public UserPage(UserRecord[] rows, bool available, bool terminal,
            bool readerViewVerified, DateTimeOffset observedAt, string reason, DecisiveAccountObservation decisiveObservation)
        {
            Rows = Plan.Freeze(rows ?? new UserRecord[0]);
            Available = available;
            Denied = !available && reason == "DirectoryReadDenied";
            Terminal = terminal;
            ReaderViewVerified = readerViewVerified;
            ObservedAt = observedAt;
            DecisiveObservation = decisiveObservation;
        }
    }

    internal sealed class CollectionExecution
    {
        internal const int Version = 1;

        internal CollectionExecution(Guid runId, Guid id, DateTimeOffset? userReadStartedAt,
            DateTimeOffset? userReadCompletedAt, string readRefusal)
        {
            RunId = runId;
            Id = id;
            UserReadStartedAt = userReadStartedAt;
            UserReadCompletedAt = userReadCompletedAt;
            ReadRefusal = readRefusal;
        }

        internal Guid RunId { get; private set; }
        internal Guid Id { get; private set; }
        internal DateTimeOffset? UserReadStartedAt { get; private set; }
        internal DateTimeOffset? UserReadCompletedAt { get; private set; }
        internal string ReadRefusal { get; private set; }
    }

    // Captured inputs remain immutable and carry no credential or plan owner.
    public sealed class DirectoryEvidence
    {
        internal Profile Profile { get; private set; }
        internal Guid? SubjectGuid { get; private set; }
        internal DirectoryIdentity Identity { get; private set; }
        internal bool SourceMatches { get; private set; }
        internal bool PageLimitExceeded { get; private set; }
        internal UserPage Page { get; private set; }
        internal Guid CaptureId { get; private set; }
        internal Guid? OriginalSubjectGuid { get; private set; }
        internal QualifiedAccountObservation OriginalObservation { get; private set; }
        internal CollectionExecution Collection { get; private set; }
        internal bool AuthorizedRead { get; private set; }
        internal string ReadRefusal { get; private set; }
        internal DomainCollection Domain { get; private set; }

        public DomainCollection GetDomainCollection()
        {
            return Domain;
        }

        private readonly object issuer;

        internal DirectoryEvidence(Plan plan, DomainCollection domain)
        {
            Profile = plan.Profile;
            if (plan.Domain.Population != null)
                issuer = plan.Owner;
            Domain = domain;
        }

        public DateTimeOffset? ObservedAt
        {
            get
            {
                if (Domain != null)
                    return Domain.ObservedAt;
                return Page == null || Page.ObservedAt == DateTimeOffset.MinValue ? null : (DateTimeOffset?)Page.ObservedAt;
            }
        }

        public bool ReaderViewVerified
        {
            get
            {
                // This qualifies admitted batches even if a later page was refused.
                if (Domain != null)
                    return Domain.ReaderViewVerified;
                return Page != null && Page.Available && !PageLimitExceeded && Page.ReaderViewVerified;
            }
        }

        public bool TerminalPage
        {
            get
            {
                if (Domain != null)
                    return Domain.TerminalPage;
                return Page != null && Page.Available && !PageLimitExceeded && Page.Terminal;
            }
        }

        internal DirectoryEvidence(Plan plan, DirectoryIdentity identity, bool sourceMatches, UserPage page,
            QualifiedAccountObservation originalObservation, CollectionExecution collection, string readRefusal = null)
        {
            Profile = plan.Profile;
            SubjectGuid = plan.SubjectGuid;
            AuthorizedRead = plan.AuthorizedRead;
            ReadRefusal = readRefusal;
            OriginalSubjectGuid = plan.OriginalSubjectGuid;
            Identity = identity;
            SourceMatches = sourceMatches;
            PageLimitExceeded = page != null && page.Rows.Count > plan.UserRequest.PageSize;
            // Keep the diagnostic metadata without retaining an out-of-budget reply.
            Page = PageLimitExceeded
                ? new UserPage(null, page.Available, page.Terminal, page.ReaderViewVerified, page.ObservedAt,
                    page.Denied ? "DirectoryReadDenied" : null)
                : page;
            // A local reference identifies this capture, independently of any provider receipt.
            if (SourceMatches && !PageLimitExceeded && Page != null && Page.Available && ObservedAt.HasValue)
                CaptureId = Guid.NewGuid();
            OriginalObservation = originalObservation;
            Collection = collection;
        }

        internal bool Matches(Plan plan)
        {
            return (issuer == null || ReferenceEquals(issuer, plan.Owner)) &&
                AuthorizedRead == plan.AuthorizedRead && SubjectGuid == plan.SubjectGuid &&
                OriginalSubjectGuid == plan.OriginalSubjectGuid && Profile.Matches(plan.Profile);
        }
    }

    public sealed class AccountResult
    {
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public Guid? ObjectGuid { get; private set; }
        public bool? Enabled { get; private set; }
        public bool? PasswordNeverExpires { get; private set; }
        internal bool? Eligible { get; private set; }

        internal SubjectObservation Observation { get; private set; }

        private Guid? findingId;

        public Guid? GetFindingId()
        {
            return findingId;
        }

        public Guid? GetObservationId()
        {
            return Observation == null ? (Guid?)null : Observation.Id;
        }

        public ObservationWindow GetObservationWindow()
        {
            return Observation == null ? null : Observation.Window;
        }

        internal void AttachObservation(SubjectObservation observation)
        {
            if (Observation != null || observation == null || observation.Subject != ObjectGuid || Outcome == "Unknown")
                throw new InvalidOperationException("The observation does not identify this decision.");
            Observation = observation;
            if (Outcome == "Finding")
                findingId = Guid.NewGuid();
        }

        internal AccountResult(string outcome, string reason, Guid? guid = null,
            bool? enabled = null, bool? neverExpires = null, bool? eligible = null)
        {
            Outcome = outcome;
            Reason = reason;
            ObjectGuid = guid;
            Enabled = enabled;
            PasswordNeverExpires = neverExpires;
            Eligible = eligible;
        }
    }

    public sealed class ScanResult
    {
        public Plan Plan { get; private set; }
        public string Status { get; private set; }
        public ReadOnlyCollection<AccountResult> Results { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }
        internal DomainEvaluation Domain { get; private set; }

        public DomainEvaluation GetDomainEvaluation()
        {
            return Domain;
        }

        internal ScanResult(Plan plan, DomainEvaluation domain)
            : this(plan, domain.Status, new AccountResult[0], domain.Collection.ObservedAt)
        {
            Domain = domain;
            EvaluationId = domain.EvaluationId;
        }

        internal Guid CaptureId { get; private set; }
        internal Guid EvaluationId { get; private set; }
        internal bool ReaderViewVerified { get; private set; }
        internal bool TerminalPage { get; private set; }
        internal Guid OriginalFindingId { get; private set; }
        internal QualifiedAccountObservation OriginalObservation { get; private set; }
        internal CollectionExecution Collection { get; private set; }

        private bool knownSubjectMissing;

        public string GetPopulationGuidance()
        {
            return knownSubjectMissing
                ? "A known account was not returned. Verify visibility for the same OU and reader before relying on population coverage."
                : null;
        }

        internal ScanResult WithPlan(Plan callerPlan)
        {
            var result = (ScanResult)MemberwiseClone();
            result.Plan = callerPlan;
            return result;
        }

        internal ScanResult(Plan plan, string status,
            IList<AccountResult> results, DateTimeOffset? observedAt, DirectoryEvidence evidence = null,
            CollectionExecution collection = null)
        {
            Plan = plan;
            Status = status;
            Results = Plan.Freeze(results);
            ObservedAt = observedAt;
            Collection = evidence == null ? collection : evidence.Collection;
            if (evidence != null || Collection != null)
                EvaluationId = Guid.NewGuid();
            if (evidence != null)
            {
                CaptureId = evidence.CaptureId;
                ReaderViewVerified = evidence.ReaderViewVerified;
                TerminalPage = evidence.TerminalPage;
                knownSubjectMissing = evidence.Page != null && evidence.Page.KnownSubjectMissing;
                var observation = evidence.OriginalObservation;
                if (observation != null)
                {
                    foreach (var result in Results)
                    {
                        if (result.ObjectGuid == observation.SubjectGuid && result.Eligible == true &&
                            result.Enabled == true && result.PasswordNeverExpires == true &&
                            result.Outcome == "Finding")
                        {
                            OriginalObservation = observation;
                            OriginalFindingId = Guid.NewGuid();
                            break;
                        }
                    }
                }
            }
        }
    }

    internal static class DirectoryName
    {
        internal static bool IsOuInContext(string ou, string namingContext)
        {
            var scope = Split(ou);
            var context = Split(namingContext);
            if (scope == null || context == null || scope.Count <= context.Count)
                return false;
            for (int i = 0; i < context.Count; i++)
            {
                if (!context[i].StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            for (int i = 0; i < scope.Count - context.Count; i++)
            {
                if (!scope[i].StartsWith("OU=", StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            return EndsWith(scope, context);
        }

        internal static bool IsDomainContext(string context)
        {
            var parts = Split(context);
            if (parts == null)
                return false;
            foreach (var part in parts)
            {
                if (!part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            return true;
        }

        internal static bool IsDomainObject(string dn, string context)
        {
            var child = Split(dn);
            var domain = Split(context);
            if (child == null || domain == null || child.Count <= domain.Count ||
                !child[0].StartsWith("CN=", StringComparison.OrdinalIgnoreCase) || !EndsWith(child, domain))
                return false;

            // A child domain shares the selected suffix but is a different naming context.
            int containers = child.Count - domain.Count;
            for (int i = 1; i < containers; i++)
            {
                if (!child[i].StartsWith("OU=", StringComparison.OrdinalIgnoreCase) &&
                    !child[i].StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            return true;
        }

        internal static string GroupContainer(string dn)
        {
            var parts = Split(dn);
            if (parts == null || parts.Count < 2) return null;
            // orgUnit.L0 is the immediate parent. Never infer it from an ancestor.
            string parent = parts[1];
            if (parent.IndexOf('\\') >= 0 ||
                (!parent.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) &&
                 !parent.StartsWith("OU=", StringComparison.OrdinalIgnoreCase))) return null;
            var label = parent.Substring(3);
            return label.Length == 0 || label[0] == '#' || label != label.Trim() ? null : label;
        }

        internal static bool IsImmediateChild(string dn, string scope)
        {
            var child = Split(dn);
            var parent = Split(scope);
            return child != null && parent != null && child.Count == parent.Count + 1 &&
                child[0].StartsWith("CN=", StringComparison.OrdinalIgnoreCase) &&
                EndsWith(child, parent);
        }

        internal static bool IsPolicyObject(string dn, string container, Guid policyGuid)
        {
            var child = Split(dn);
            var parent = Split(container);
            return child != null && parent != null && child.Count == parent.Count + 1 &&
                StringComparer.OrdinalIgnoreCase.Equals(child[0], "CN=" + policyGuid.ToString("B")) &&
                EndsWith(child, parent);
        }

        internal static bool IsPersonCategory(string category)
        {
            return IsSchemaCategory(category, "Person", "CN=Person");
        }

        internal static bool IsComputerCategory(string category)
        {
            return IsSchemaCategory(category, "Computer", "CN=Computer");
        }

        internal static bool IsGroupCategory(string category)
        {
            return IsSchemaCategory(category, "Group", "CN=Group");
        }

        private static bool IsSchemaCategory(string category, string schemaClass, string schemaRdn)
        {
            if (StringComparer.OrdinalIgnoreCase.Equals(category, schemaClass))
                return true;
            var name = Split(category);
            if (name == null || name.Count < 4 ||
                !StringComparer.OrdinalIgnoreCase.Equals(name[0], schemaRdn) ||
                !StringComparer.OrdinalIgnoreCase.Equals(name[1], "CN=Schema") ||
                !StringComparer.OrdinalIgnoreCase.Equals(name[2], "CN=Configuration"))
                return false;
            for (int i = 3; i < name.Count; i++)
            {
                if (!name[i].StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            return true;
        }

        private static bool EndsWith(IList<string> name, IList<string> suffix)
        {
            int offset = name.Count - suffix.Count;
            for (int i = 0; i < suffix.Count; i++)
            {
                if (!StringComparer.OrdinalIgnoreCase.Equals(name[offset + i], suffix[i]))
                    return false;
            }
            return true;
        }

        private static List<string> Split(string name)
        {
            if (string.IsNullOrWhiteSpace(name))
                return null;

            var parts = new List<string>();
            int start = 0;
            for (int i = 0; i < name.Length; i++)
            {
                char c = name[i];
                if (c == '\\')
                {
                    // Consume one escaped literal or a full hex pair before looking for separators.
                    if (++i == name.Length)
                        return null;
                    if (Uri.IsHexDigit(name[i]))
                    {
                        if (++i == name.Length || !Uri.IsHexDigit(name[i]))
                            return null;
                    }
                    else if (" ,=+<>#;\"\\/".IndexOf(name[i]) < 0)
                        return null;
                    continue;
                }
                if (char.IsControl(c) || c == '"' || c == '+' || c == ';' || c == '<' || c == '>')
                    return null;
                if (c == ',')
                {
                    if (!AddRdn(parts, name.Substring(start, i - start)))
                        return null;
                    start = i + 1;
                }
            }
            return AddRdn(parts, name.Substring(start)) ? parts : null;
        }

        private static bool AddRdn(ICollection<string> parts, string rdn)
        {
            int equals = rdn.IndexOf('=');
            if (equals <= 0 || equals == rdn.Length - 1 || rdn != rdn.Trim())
                return false;
            parts.Add(rdn);
            return true;
        }
    }
}
