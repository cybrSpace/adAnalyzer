using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Security;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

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

    internal sealed class AccountRule
    {
        internal const uint AccountDisabled = 0x00000002U;

        internal static readonly AccountRule PasswordNeverExpires =
            new AccountRule("ACCOUNT.PASSWORD_NEVER_EXPIRES", 0x00010000U,
                "PasswordNeverExpiresSet", "PasswordNeverExpiresClear");

        private static readonly AccountRule DisabledState =
            new AccountRule("ACCOUNT.DISABLED_STATE", AccountDisabled,
                "AccountDisabledSet", "AccountDisabledClear", requiresSubjectGuid: true, includeDisabledAccounts: true);

        private static readonly AccountRule ComputerDisabledState =
            new AccountRule("COMPUTER.DISABLED_STATE", AccountDisabled,
                "ComputerDisabledSet", "ComputerDisabledClear", requiresSubjectGuid: true, includeDisabledAccounts: true);

        private static readonly AccountRule NextLogonPasswordChange =
            new AccountRule("ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING", 0x00010000U,
                "PasswordChangePendingAtNextLogon", "PasswordLastSetDated", requiresSubjectGuid: true);

        private static readonly AccountRule[] Supported = {
            PasswordNeverExpires,
            DisabledState,
            ComputerDisabledState,
            NextLogonPasswordChange,
            new AccountRule("ACCOUNT.NONDELEGABLE_REQUIRED", 0x00100000U,
                "NondelegableFlagSet", "NondelegableFlagClear", requiresSubjectGuid: true,
                includeDisabledAccounts: true, findingWhenSet: false),
            new AccountRule("ACCOUNT.PASSWORD_NOT_REQUIRED", 0x00000020U,
                "PasswordNotRequiredSet", "PasswordNotRequiredClear"),
            new AccountRule("ACCOUNT.REVERSIBLE_STORAGE_FLAG", 0x00000080U,
                "ReversibleStorageAccountFlagSet", "ReversibleStorageAccountFlagClear"),
            new AccountRule("KERBEROS.DES_ONLY", 0x00200000U,
                "DesOnlySet", "DesOnlyClear"),
            new AccountRule("KERBEROS.PREAUTH_NOT_REQUIRED", 0x00400000U,
                "PreauthenticationNotRequiredSet", "PreauthenticationNotRequiredClear")
        };

        private readonly uint mask;
        private readonly bool includeDisabledAccounts;
        private readonly bool findingWhenSet;

        private AccountRule(string ruleId, uint mask, string setReason, string clearReason,
            bool requiresSubjectGuid = false, bool includeDisabledAccounts = false, bool findingWhenSet = true)
        {
            RuleId = ruleId;
            this.mask = mask;
            SetReason = setReason;
            ClearReason = clearReason;
            RequiresSubjectGuid = requiresSubjectGuid;
            this.includeDisabledAccounts = includeDisabledAccounts;
            this.findingWhenSet = findingWhenSet;
        }

        internal string RuleId { get; private set; }
        internal string SetReason { get; private set; }
        internal string ClearReason { get; private set; }
        internal bool RequiresSubjectGuid { get; private set; }

        internal bool IsPasswordNeverExpires
        {
            get { return ReferenceEquals(this, PasswordNeverExpires); }
        }

        internal bool IsDisabledState
        {
            get { return ReferenceEquals(this, DisabledState); }
        }

        internal bool TargetsComputer
        {
            get { return ReferenceEquals(this, ComputerDisabledState); }
        }

        internal bool ReadsPasswordLastSet
        {
            get { return ReferenceEquals(this, NextLogonPasswordChange); }
        }

        internal static AccountRule Select(string ruleId)
        {
            foreach (var rule in Supported)
            {
                if (StringComparer.Ordinal.Equals(ruleId, rule.RuleId))
                    return rule;
            }
            throw new ArgumentException("The profile selects an unsupported account setting.", "RuleId");
        }

        internal bool AppliesTo(bool enabled)
        {
            return enabled || includeDisabledAccounts;
        }

        internal bool IsFinding(bool flagSet)
        {
            return flagSet == findingWhenSet;
        }

        internal bool IsSet(uint accountControl)
        {
            return (accountControl & mask) != 0;
        }
    }

    internal enum AccountKind
    {
        Unverified,
        User,
        Computer,
        Contact
    }

    // Only project the approved rule's scalar inputs across the decision boundary.
    internal static class AccountProjection
    {
        internal static AccountResult Decide(AccountSettingEvaluator evaluator, string searchBase,
            bool domain, Guid? subjectGuid, AccountRule rule, bool allowPasswordNeverExpires,
            UserRecord row, bool readerViewVerified, bool terminalPage, bool subjectObserved = false)
        {
            if (row == null || !row.ObjectGuid.HasValue)
                return new AccountResult("Unknown", "SubjectIdentityUnverified");

            var guid = row.ObjectGuid;
            if (subjectGuid.HasValue && guid != subjectGuid)
                return new AccountResult("Unknown", "SubjectIdentityMismatch");
            bool inScope = !domain
                ? DirectoryName.IsImmediateChild(row.DistinguishedName, searchBase)
                : DirectoryName.IsDomainObject(row.DistinguishedName, searchBase);
            if (!inScope)
                return new AccountResult("Unknown", "SubjectOutOfScope", guid);
            var kind = AccountSettingEvaluator.ClassifyAccount(row);
            if (rule.TargetsComputer)
            {
                if (kind == AccountKind.User && readerViewVerified && terminalPage)
                    return new AccountResult("NotApplicable", "SubjectIsNotComputer", guid, eligible: false);
                if (kind != AccountKind.Computer)
                    return new AccountResult("Unknown", "SubjectKindUnverified", guid);
            }
            else if (kind != AccountKind.User)
            {
                if (kind == AccountKind.Unverified)
                    return new AccountResult("Unknown", "SubjectKindUnverified", guid);
                if (domain)
                    return new AccountResult("Unknown", "SubjectOutOfSelector", guid);
                if (!readerViewVerified || !terminalPage)
                    return new AccountResult("Unknown", "SubjectKindUnverified", guid);
                return new AccountResult("NotApplicable", "SubjectIsNotUser", guid, eligible: false);
            }
            if (!row.UserAccountControl.HasValue)
            {
                var reason = row.HasAccountControl ? "UserAccountControlInvalid" : "UserAccountControlMissing";
                return new AccountResult("Unknown", reason, guid, eligible: true);
            }

            uint control = row.UserAccountControl.Value;
            bool enabled = (control & AccountRule.AccountDisabled) == 0;
            bool flagSet = rule.IsSet(control);
            if (rule.ReadsPasswordLastSet)
                return evaluator.EvaluateNextLogonPasswordChange(rule, guid.Value, row.PasswordLastSet,
                    enabled, flagSet, readerViewVerified, terminalPage);
            // A visible clear bit is a fact about this user, even if the next page failed.
            bool covered = terminalPage ||
                (rule.IsPasswordNeverExpires && subjectObserved && enabled && !flagSet);
            return evaluator.EvaluateSetting(rule, allowPasswordNeverExpires, guid.Value, enabled, flagSet,
                readerViewVerified, covered);
        }
    }

    public sealed class AccountSettingEvaluator
    {
        public AccountResult Evaluate(Plan plan, UserRecord row,
            bool readerViewVerified, bool terminalPage)
        {
            if (plan == null)
                throw new ArgumentNullException("plan");
            if (plan.Domain != null)
                throw new ArgumentException("Evaluate the issued Domain collection with its configured checks.", "plan");
            return EvaluateAccount(plan.Profile, row, readerViewVerified, terminalPage, plan.SubjectGuid);
        }

        internal AccountResult EvaluateAccount(Profile profile, UserRecord row,
            bool readerViewVerified, bool terminalPage, Guid? subjectGuid)
        {
            return AccountProjection.Decide(this, profile.SearchBase, false, subjectGuid,
                profile.AccountRule, profile.AllowPasswordNeverExpires, row, readerViewVerified, terminalPage);
        }

        internal AccountResult EvaluateNextLogonPasswordChange(AccountRule rule, Guid guid,
            PasswordLastSetState lastSet, bool enabled, bool neverExpires, bool readerViewVerified, bool terminalPage)
        {
            if (lastSet == PasswordLastSetState.Missing)
                return new AccountResult("Unknown", "PasswordLastSetMissing", guid, enabled, eligible: true);
            if (lastSet == PasswordLastSetState.Invalid)
                return new AccountResult("Unknown", "PasswordLastSetInvalid", guid, enabled, eligible: true);
            if (lastSet == PasswordLastSetState.Unavailable)
                return new AccountResult("Unknown", "PasswordLastSetUnavailable", guid, enabled, eligible: true);
            if (!readerViewVerified)
                return new AccountResult("Unknown", "ReaderViewUnverified", guid, enabled, eligible: true);
            if (!terminalPage)
                return new AccountResult("Unknown", "PageIncomplete", guid, enabled, eligible: true);
            if (!enabled)
                return new AccountResult("NotApplicable", "AccountDisabled", guid, enabled, eligible: true);
            if (lastSet == PasswordLastSetState.Dated)
                return new AccountResult("ScopedNonfinding", rule.ClearReason, guid, enabled, eligible: true);
            if (neverExpires)
                return new AccountResult("ScopedNonfinding", "PasswordNeverExpiresOverridesNextLogonChange", guid, enabled, eligible: true);
            return new AccountResult("Finding", rule.SetReason, guid, enabled, eligible: true);
        }

        internal AccountResult EvaluateSetting(Profile profile, Guid guid, bool enabled, bool flagSet,
            bool readerViewVerified, bool terminalPage)
        {
            return EvaluateSetting(profile.AccountRule, profile.AllowPasswordNeverExpires, guid, enabled, flagSet,
                readerViewVerified, terminalPage);
        }

        internal AccountResult EvaluateSetting(AccountRule rule, bool allowPasswordNeverExpires, Guid guid,
            bool enabled, bool flagSet, bool readerViewVerified, bool decisionCovered)
        {
            bool? neverExpires = rule.IsPasswordNeverExpires ? (bool?)flagSet : null;
            if (!readerViewVerified)
                return new AccountResult("Unknown", "ReaderViewUnverified", guid, enabled, neverExpires, eligible: true);
            if (rule.TargetsComputer && !decisionCovered)
                return new AccountResult("Unknown", "PageIncomplete", guid, enabled, eligible: true);
            if (!rule.AppliesTo(enabled))
                return new AccountResult("NotApplicable", "AccountDisabled", guid, enabled, neverExpires, eligible: true);
            bool isFinding = rule.IsFinding(flagSet);
            var observedReason = flagSet ? rule.SetReason : rule.ClearReason;
            bool allowedByProfile = rule.IsPasswordNeverExpires && allowPasswordNeverExpires;
            if (isFinding && !allowedByProfile)
                return new AccountResult("Finding", observedReason, guid, enabled, neverExpires, eligible: true);
            if (!decisionCovered)
                return new AccountResult("Unknown", "PageIncomplete", guid, enabled, neverExpires, eligible: true);
            return new AccountResult("ScopedNonfinding",
                isFinding ? "AllowedByProfile" : observedReason, guid, enabled, neverExpires, eligible: true);
        }

        internal static AccountKind ClassifyAccount(UserRecord row)
        {
            bool user = false;
            bool computer = false;
            bool contact = false;
            var comparer = StringComparer.OrdinalIgnoreCase;
            foreach (string name in row.ObjectClasses)
            {
                if (string.IsNullOrWhiteSpace(name) || comparer.Equals(name, "group") ||
                    comparer.Equals(name, "groupPolicyContainer"))
                    return AccountKind.Unverified;
                if (comparer.Equals(name, "user"))
                    user = true;
                else if (comparer.Equals(name, "computer"))
                    computer = true;
                else if (comparer.Equals(name, "contact"))
                    contact = true;
            }

            // A provider may return just the leaf class or include the inherited user class of a computer.
            if (contact)
                return !user && !computer && DirectoryName.IsPersonCategory(row.ObjectCategory)
                    ? AccountKind.Contact : AccountKind.Unverified;
            if (computer)
                return DirectoryName.IsComputerCategory(row.ObjectCategory) ? AccountKind.Computer : AccountKind.Unverified;
            return user && DirectoryName.IsPersonCategory(row.ObjectCategory) ? AccountKind.User : AccountKind.Unverified;
        }
    }

    internal sealed class DirectoryCollector
    {
        private readonly Func<DirectoryRequest, object, DirectoryIdentity> readIdentity;
        private readonly Func<DirectoryRequest, object, UserPage> readUsers;
        private readonly Func<DirectoryRequest, object, GroupPage> readGroups;
        private readonly Func<DirectoryRequest, object, GpoPage> readGpos;
        private readonly Func<DateTimeOffset> readTime;

        private readonly Func<CatalogPopulationRequest, CatalogPopulation> population;

        internal DirectoryCollector(Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DateTimeOffset> readTime,
            Func<DirectoryRequest, object, GroupPage> readGroups, Func<DirectoryRequest, object, GpoPage> readGpos,
            Func<CatalogPopulationRequest, CatalogPopulation> population = null)
        {
            this.population = population;
            if (readIdentity == null)
                throw new ArgumentNullException("readIdentity");
            if (readUsers == null)
                throw new ArgumentNullException("readUsers");
            this.readIdentity = readIdentity;
            this.readUsers = readUsers;
            this.readGroups = readGroups;
            this.readGpos = readGpos;
            this.readTime = readTime;
        }

        internal DirectoryEvidence Collect(Plan plan, object credential, Guid? recheckRunId = null,
            ObservationWindow approvedDispatch = null, ScanOperation execution = null, DomainBudget budget = null)
        {
            var profile = plan.Profile;
            var collectionId = recheckRunId.HasValue ? Guid.NewGuid() : Guid.Empty;
            if (budget == null)
                budget = execution == null ? DomainBudget.Start(plan.Domain) : execution.Budget;
            DirectoryIdentity identity = null;
            if (DomainBudget.TryDispatch(execution, budget, 0))
            {
                try
                {
                    identity = readIdentity(plan.IdentityRequest, credential);
                }
                finally
                {
                    if (execution != null)
                        execution.EndRead();
                }
            }
            if (budget != null && !budget.CheckDeadline())
                identity = null;
            bool sourceMatches = identity != null && identity.Available &&
                StringComparer.OrdinalIgnoreCase.Equals(identity.Server, profile.Server) &&
                StringComparer.OrdinalIgnoreCase.Equals(identity.NamingContext, profile.NamingContext);
            if (plan.Domain != null)
                return new DirectoryEvidence(plan, DomainCollection.Capture(plan, credential, readUsers, readGroups,
                    readGpos, identity, sourceMatches, execution, budget, population));

            UserPage page = null;
            QualifiedAccountObservation original = null;
            DateTimeOffset? userReadStartedAt = null;
            DateTimeOffset? userReadCompletedAt = null;
            string readRefusal = null;
            if (sourceMatches)
            {
                bool captureOriginal = plan.OriginalSubjectGuid.HasValue;
                bool recordUserInterval = captureOriginal || recheckRunId.HasValue;
                // Keep ordinary foreground request identity. Scoped worker and original
                // receipts must never qualify a second dispatch of the same Plan.
                bool scopedDispatch = captureOriginal || (execution != null && profile.AccountRule.IsPasswordNeverExpires);
                var request = scopedDispatch ? plan.UserRequest.ForPopulationDispatch() : plan.UserRequest;
                DateTimeOffset? readTimeBeforeDispatch = recordUserInterval ? (DateTimeOffset?)readTime() : null;
                if (approvedDispatch != null && !approvedDispatch.Contains(readTimeBeforeDispatch.Value))
                {
                    readRefusal = readTimeBeforeDispatch.Value < approvedDispatch.Earliest
                        ? "RecheckClockMovedBackward" : "OriginalApprovalUnavailableBeforeTargetedRead";
                }
                else
                {
                    userReadStartedAt = readTimeBeforeDispatch;
                    if (execution != null)
                        execution.BeforeDirectoryRead();
                    try
                    {
                        page = readUsers(request, credential);
                    }
                    finally
                    {
                        if (execution != null)
                            execution.EndRead();
                    }
                    if (recordUserInterval)
                        userReadCompletedAt = readTime();
                    if (page != null && page.PopulationDispatch != null &&
                        !ReferenceEquals(page.PopulationDispatch, request.PopulationDispatch))
                    {
                        readRefusal = "ScopedResponseUnverified";
                        page = null;
                    }
                    if (captureOriginal && page != null && page.Available && page.Terminal && page.ReaderViewVerified &&
                        page.Rows.Count <= request.PageSize && page.DecisiveObservation != null)
                    {
                        original = page.DecisiveObservation.QualifyOriginal(request, plan.OriginalSubjectGuid.Value,
                            page.ObservedAt, userReadStartedAt.Value, userReadCompletedAt.Value);
                    }
                }
            }
            var collection = recheckRunId.HasValue
                ? new CollectionExecution(recheckRunId.Value, collectionId, userReadStartedAt, userReadCompletedAt, readRefusal)
                : null;
            return new DirectoryEvidence(plan, identity, sourceMatches, page, original, collection,
                collection == null ? readRefusal : null);
        }
    }

    public sealed class Analyzer
    {
        public Operations Assessment { get; private set; }

        public Analyzer(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers)
            : this(profile, readerIdentity, readIdentity, readUsers, () => DateTimeOffset.UtcNow)
        {
        }

        public Analyzer(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DateTimeOffset> readTime)
        {
            Assessment = new Operations(profile, readerIdentity, readIdentity, readUsers, readTime);
        }

        public static Analyzer CreateWithGroupReader(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups)
        {
            return CreateWithInventoryReaders(profile, readerIdentity, readIdentity, readUsers, readGroups, null);
        }

        public static Analyzer CreateWithInventoryReaders(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos)
        {
            return new Analyzer(profile, readerIdentity, readIdentity, readUsers, readGroups, readGpos);
        }

        public static Analyzer CreateWithInventoryReaders(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos,
            Func<CatalogPopulationRequest, CatalogPopulation> population)
        {
            return new Analyzer(profile, readerIdentity, readIdentity, readUsers, readGroups, readGpos, population);
        }

        private Analyzer(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos,
            Func<CatalogPopulationRequest, CatalogPopulation> population = null)
        {
            Assessment = new Operations(profile, readerIdentity, readIdentity, readUsers, () => DateTimeOffset.UtcNow,
                readGroups: readGroups, readGpos: readGpos, population: population);
        }

        public static Analyzer CreateAuthorizedReader(Profile profile, Func<object, string> readerIdentity,
            DirectoryReadApproval approval, Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            return new Analyzer(profile, readerIdentity, approval, dispatch);
        }

        private Analyzer(Profile profile, Func<object, string> readerIdentity, DirectoryReadApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            Assessment = new Operations(profile, readerIdentity, approval, dispatch);
        }

        public static Analyzer CreatePackagedWorker(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, string manifest,
            Action observeCaller, Action<string, string> emit)
        {
            return CreatePackagedWorker(profile, readerIdentity, readIdentity, readUsers, manifest, observeCaller, emit, null);
        }

        public static Analyzer CreatePackagedWorker(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, string manifest,
            Action observeCaller, Action<string, string> emit, Action<InformationRecord> emitInformation)
        {
            return CreatePackagedWorker(profile, readerIdentity, readIdentity, readUsers, null, manifest,
                observeCaller, emit, emitInformation);
        }

        public static Analyzer CreatePackagedWorker(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            string manifest, Action observeCaller, Action<string, string> emit, Action<InformationRecord> emitInformation)
        {
            return CreatePackagedWorker(profile, readerIdentity, readIdentity, readUsers, readGroups, null, manifest,
                observeCaller, emit, emitInformation);
        }

        public static Analyzer CreatePackagedWorker(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos, string manifest,
            Action observeCaller, Action<string, string> emit, Action<InformationRecord> emitInformation)
        {
            if (profile == null)
                throw new ArgumentNullException("profile");
            profile.RequireWorkerProfile();
            return new Analyzer(profile, readerIdentity, readIdentity, readUsers, readGroups, readGpos, manifest,
                observeCaller, emit, emitInformation);
        }

        private Analyzer(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos, string manifest,
            Action observeCaller, Action<string, string> emit, Action<InformationRecord> emitInformation)
        {
            Assessment = new Operations(profile, readerIdentity, readIdentity, readUsers, () => DateTimeOffset.UtcNow,
                new ScanWorker(manifest, observeCaller, emit, emitInformation), readGroups, readGpos);
        }
    }

    public sealed class Operations
    {
        private readonly Profile profile;
        private readonly Func<object, string> readerIdentity;
        private readonly DirectoryCollector collector;
        private readonly AuthorizedDirectoryReader authorizedReader;
        private readonly Func<DateTimeOffset> readTime;
        private readonly object owner = new object();
        private readonly AccountSettingEvaluator evaluator = new AccountSettingEvaluator();
        private readonly ScanWorker worker;

        internal Operations(Profile profile, Func<object, string> readerIdentity,
            Func<DirectoryRequest, object, DirectoryIdentity> readIdentity,
            Func<DirectoryRequest, object, UserPage> readUsers, Func<DateTimeOffset> readTime, ScanWorker worker = null,
            Func<DirectoryRequest, object, GroupPage> readGroups = null, Func<DirectoryRequest, object, GpoPage> readGpos = null,
            Func<CatalogPopulationRequest, CatalogPopulation> population = null)
            : this(profile, readerIdentity)
        {
            if (profile.AccountRule.TargetsComputer)
                throw new ArgumentException("The selected computer requires a foreground authorized directory reader.", "profile");
            if (profile.Domain != null && profile.Domain.IncludesGroups && readGroups == null)
                throw new ArgumentException("The selected Group inventory requires a bounded Group reader.", "readGroups");
            if (profile.Domain != null && profile.Domain.IncludesGpos && readGpos == null)
                throw new ArgumentException("The selected GPO inventory requires a bounded GPO reader.", "readGpos");
            collector = new DirectoryCollector(readIdentity, readUsers, readTime, readGroups, readGpos, population);
            if (readTime == null)
                throw new ArgumentNullException("readTime");
            this.readTime = readTime;
            this.worker = worker;
        }

        internal Operations(Profile profile, Func<object, string> readerIdentity, DirectoryReadApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
            : this(profile, readerIdentity)
        {
            RequireSingleCheck("The exact directory reader approval");
            readTime = () => DateTimeOffset.UtcNow;
            authorizedReader = new AuthorizedDirectoryReader(profile, approval, dispatch);
        }

        private Operations(Profile profile, Func<object, string> readerIdentity)
        {
            if (profile == null)
                throw new ArgumentNullException("profile");
            if (readerIdentity == null)
                throw new ArgumentNullException("readerIdentity");
            this.profile = profile;
            this.readerIdentity = readerIdentity;
        }

        public Plan Plan()
        {
            return new Plan(profile, owner, authorizedRead: authorizedReader != null);
        }

        public PopulationRecheckPlan PlanPopulationRecheck(PopulationApproval approval)
        {
            if (worker == null)
                throw new InvalidOperationException("Population recheck requires the packaged worker.");
            return new PopulationRecheckPlan(Plan(), approval);
        }

        public PopulationRecheckResult ScanPopulationRecheck(PopulationRecheckPlan plan,
            PopulationApproval currentApproval, byte[] readerBindingKey, PSCredential credential,
            TimeSpan maximumEvidenceAge, bool requestStandalone)
        {
            if (plan == null || !ReferenceEquals(plan.Approval, currentApproval) ||
                !currentApproval.Current(DateTimeOffset.UtcNow) || (requestStandalone && !currentApproval.Standalone))
                throw new ArgumentException("Select the current approval for this population recheck.", "currentApproval");
            if (maximumEvidenceAge <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException("maximumEvidenceAge");

            var selected = RequireWorkerCredential(plan.Population, credential, "Population recheck");
            var binding = readerBindingKey == null ? null : ReaderBinding.Compute(profile, readerBindingKey);
            OriginAdmission admission;
            try
            {
                admission = Documents.AdmitOrigin(currentApproval.Selection, profile, binding, plan.Check);
            }
            catch (UnauthorizedAccessException)
            {
                throw new UnauthorizedAccessException("Access to the approved population original was denied.");
            }
            catch (IOException)
            {
                throw new IOException("The exact approved population original could not be captured.");
            }
            ScanResult fresh = null;
            if (admission.Reason == null)
            {
                var pin = new PopulationPin(currentApproval, admission);
                pin.RequireCurrent();
                var operation = worker.Start(plan.Population, selected, owner, populationPin: pin);
                fresh = worker.GetResult(operation);
            }
            return new PopulationRecheckResult(plan, admission, fresh, maximumEvidenceAge, requestStandalone);
        }

        public Plan PlanForOriginal(Guid subjectGuid)
        {
            RequireSingleCheck("Original evidence preparation");
            if (subjectGuid == Guid.Empty)
                throw new ArgumentException("Select one nonempty account subject GUID.", "subjectGuid");
            if (!profile.AccountRule.IsPasswordNeverExpires)
                throw new InvalidOperationException("Original evidence preparation requires the Password never expires rule.");

            return new Plan(profile, owner, originalSubjectGuid: subjectGuid);
        }

        public ScanResult Scan(Plan plan, object credential)
        {
            if (authorizedReader != null)
                return Scan(plan, credential, CancellationToken.None);
            if (worker == null)
                return EvaluateEvidence(plan, CollectEvidence(plan, credential, "Scan"));
            return worker.GetResult(StartScan(plan, credential, "Scan"));
        }

        public ScanResult Scan(Plan plan, object credential, CancellationToken cancellation)
        {
            if (authorizedReader == null)
                throw new InvalidOperationException("The cancellation-token Scan requires a foreground authorized reader.");
            ValidatePlan(plan, "Scan");
            ValidateCredential(credential);
            AuthorizedDirectoryReader.RequireUsableCredential(credential);
            return EvaluateEvidence(plan, authorizedReader.Collect(plan, credential, cancellation));
        }

        internal static ScanResult ScanCheckpointSubject(Plan selected, DirectoryReadApproval approval,
            PSCredential credential, Action<DirectoryRequest, object, DirectoryReadResponse> dispatch,
            ScanOperation execution)
        {
            if (approval.Cohort != Guid.Empty)
            {
                if (credential == null || !StringComparer.OrdinalIgnoreCase.Equals(
                    selected.Profile.ReaderIdentity, credential.UserName))
                    throw new ArgumentException("The checkpoint requires the approved reader.", "credential");
                var reader = new AuthorizedDirectoryReader(selected, approval, dispatch);
                var captured = reader.Collect(selected, credential, CancellationToken.None, execution);
                return EvaluateCaptured(selected, captured, new AccountSettingEvaluator());
            }
            var assessment = new Operations(selected.Profile,
                input =>
                {
                    var supplied = input as PSCredential;
                    return supplied == null ? null : supplied.UserName;
                }, approval, dispatch);
            var plan = assessment.Plan();
            assessment.ValidateCredential(credential);
            var evidence = assessment.authorizedReader.Collect(plan, credential, CancellationToken.None, execution);
            return assessment.EvaluateEvidence(plan, evidence);
        }

        public CheckpointScanPlan PlanCheckpoint(DirectoryReadApproval firstApproval,
            object secondProfile, DirectoryReadApproval secondApproval)
        {
            RequireCheckpointWorker();
            var second = Profile.FromWorkerProfile(secondProfile);
            if (second.Domain != null)
                throw new ArgumentException("Checkpoint requires exact single-check profiles.", "secondProfile");
            return new CheckpointScanPlan(owner, profile, second, firstApproval, secondApproval);
        }

        public CheckpointScanOperation StartCheckpoint(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile storage, object credential)
        {
            return RunCheckpointStep(plan, requestId, storage, credential, false);
        }

        public CheckpointScanOperation Resume(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile storage, object credential)
        {
            return RunCheckpointStep(plan, requestId, storage, credential, true);
        }

        public CheckpointScanProgress ReadCheckpoint(CheckpointScanPlan plan, Guid requestId, CheckpointProfile storage)
        {
            ValidateCheckpoint(plan, requestId, storage);
            return CheckpointSession.Read(plan, requestId, storage);
        }

        public PreparedAccountEvidence PrepareCheckpointEvidence(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile storage, Guid runId, Guid subject, Guid evaluationId,
            string artifactId, string artifactVersion)
        {
            ValidateCheckpoint(plan, requestId, storage);
            if (runId == Guid.Empty || subject == Guid.Empty || evaluationId == Guid.Empty)
                throw new ArgumentException("Select the exact checkpoint run, subject and recorded evaluation.");
            if (plan.Subject(0).SubjectGuid != subject && plan.Subject(1).SubjectGuid != subject)
                throw new ArgumentException("Select a subject in the approved checkpoint plan.", "subject");
            if (!SavedFields.IsText(artifactId) || !SavedFields.IsText(artifactVersion))
                throw new ArgumentException("Select an artifact ID and version.");

            return CheckpointSession.PrepareEvidence(plan, requestId, storage, runId, subject, evaluationId,
                artifactId, artifactVersion);
        }

        public ScanProgress CheckpointStatus(CheckpointScanOperation operation)
        {
            return Status(RequireCheckpointOperation(operation));
        }

        public bool CancelCheckpoint(CheckpointScanOperation operation)
        {
            return Cancel(RequireCheckpointOperation(operation));
        }

        public ScanProgress ShutdownCheckpoint(CheckpointScanOperation operation, TimeSpan timeout)
        {
            return Shutdown(RequireCheckpointOperation(operation), timeout);
        }

        public CheckpointScanProgress GetCheckpointResult(CheckpointScanOperation operation)
        {
            GetResult(RequireCheckpointOperation(operation));
            return operation.LastCommittedProgress;
        }

        private ScanOperation RequireCheckpointOperation(CheckpointScanOperation operation)
        {
            if (operation == null)
                throw new ArgumentNullException("operation");
            return RequireOperation(operation.Operation);
        }

        internal CheckpointScanOperation RunCheckpointStep(CheckpointScanPlan plan, Guid requestId,
            CheckpointProfile storage, object credential, bool resume, Action beforeDispatch = null)
        {
            ValidateCheckpoint(plan, requestId, storage);
            var selected = credential as PSCredential;
            if (selected == null || !StringComparer.OrdinalIgnoreCase.Equals(profile.ReaderIdentity, selected.UserName))
                throw new ArgumentException("The checkpoint requires the exact approved reader credential.", "credential");
            if (!resume)
            {
                var now = DateTimeOffset.UtcNow;
                plan.RequireCurrentApproval(0, now);
                plan.RequireCurrentApproval(1, now);
            }
            var step = new CheckpointStep(plan, requestId, storage, resume);
            return new CheckpointScanOperation(worker.Start(plan.Subject(0), selected, owner, step, beforeDispatch), step);
        }

        internal void ValidateCheckpoint(CheckpointScanPlan plan, Guid requestId, CheckpointProfile storage)
        {
            RequireCheckpointWorker();
            if (plan == null || !ReferenceEquals(owner, plan.Owner))
                throw new ArgumentException("Select a checkpoint plan issued by this assessment.", "plan");
            if (requestId == Guid.Empty)
                throw new ArgumentException("Select a nonempty logical request ID.", "requestId");
            if (storage == null)
                throw new ArgumentNullException("storage");
        }

        private void RequireCheckpointWorker()
        {
            RequireSingleCheck("Checkpoint");
            if (worker == null)
                throw new InvalidOperationException("Checkpoint requires the packaged scan worker.");
        }

        public CheckpointReceipt Checkpoint(Plan plan, Guid requestId, CheckpointProfile storage)
        {
            if (worker == null)
                throw new InvalidOperationException("Checkpoint requires the packaged scan worker.");
            ValidatePlan(plan, "Checkpoint");
            RequireSingleCheck("Checkpoint");
            if (plan.OriginalSubjectGuid.HasValue || plan.AuthorizedRead)
                throw new ArgumentException("Checkpoint requires an ordinary packaged worker plan.", "plan");
            if (requestId == Guid.Empty)
                throw new ArgumentException("Select a nonempty logical request ID.", "requestId");
            if (storage == null)
                throw new ArgumentNullException("storage");

            return CheckpointStore.Admit(storage, plan, requestId);
        }

        public ScanOperation Start(Plan plan, object credential)
        {
            return StartScan(plan, credential, "Start");
        }

        public ScanOperation StartDomainCheckpoint(Plan plan, Guid requestId, CheckpointProfile storage,
            PSCredential credential)
        {
            return RunDomainCheckpoint(plan, requestId, storage, credential, false);
        }

        public ScanOperation ResumeDomainCheckpoint(Plan plan, Guid requestId, CheckpointProfile storage,
            PSCredential credential)
        {
            return RunDomainCheckpoint(plan, requestId, storage, credential, true);
        }

        public ScanOperation ResumeDomainCheckpoint(Plan plan, Guid requestId, CheckpointProfile storage,
            PSCredential credential, DomainCheckpointRead next)
        {
            if (next != DomainCheckpointRead.FirstComputerPage && next != DomainCheckpointRead.RestartComputers)
                throw new ArgumentOutOfRangeException("next");
            return RunDomainCheckpoint(plan, requestId, storage, credential, true, next);
        }

        private ScanOperation RunDomainCheckpoint(Plan plan, Guid requestId, CheckpointProfile storage,
            PSCredential credential, bool resume, DomainCheckpointRead? next = null)
        {
            var selected = RequireWorkerCredential(plan, credential, resume ? "ResumeDomainCheckpoint" : "StartDomainCheckpoint");
            CommittedUsers.RequirePlan(plan);
            if (storage == null || requestId == Guid.Empty)
                throw new ArgumentException("Select an approved checkpoint store and request ID.");
            var step = new DomainCheckpointStep(storage, requestId, resume, next);
            return worker.Start(plan, selected, owner, domainStep: step);
        }

        public ScanProgress Status(ScanOperation operation)
        {
            return RequireOperation(operation).Snapshot();
        }

        public bool Cancel(ScanOperation operation)
        {
            return RequireOperation(operation).RequestCancellation();
        }

        public ScanResult GetResult(ScanOperation operation)
        {
            RequireOperation(operation);
            return worker.GetResult(operation);
        }

        public ScanResult GetAvailableResult(ScanOperation operation)
        {
            return RequireOperation(operation).GetAvailableResult();
        }

        public ScanProgress Shutdown(ScanOperation operation, TimeSpan timeout)
        {
            return RequireOperation(operation).Shutdown(timeout);
        }

        private ScanOperation RequireOperation(ScanOperation operation)
        {
            if (operation == null || !ReferenceEquals(operation.Owner, owner))
                throw new ArgumentException("Select a scan operation issued by this assessment.", "operation");
            return operation;
        }

        internal ScanOperation StartScan(Plan plan, object credential, string operation, Action beforeDispatch = null,
            Action beforeExecution = null)
        {
            var selected = RequireWorkerCredential(plan, credential, operation);
            return worker.Start(plan, selected, owner, beforeDispatch: beforeDispatch, beforeExecution: beforeExecution);
        }

        internal PSCredential RequireWorkerCredential(Plan plan, object credential, string operation)
        {
            if (worker == null)
                throw new InvalidOperationException("Start requires an assessment configured for the packaged scan worker.");

            ValidatePlan(plan, operation);
            var selected = credential as PSCredential;
            if (selected == null || !StringComparer.OrdinalIgnoreCase.Equals(profile.ReaderIdentity, selected.UserName))
                throw new ArgumentException(operation + " requires the explicit credential selected by the plan.", "credential");
            return selected;
        }

        internal ScanResult ScanInWorker(Profile expected, Guid? subject, Guid? originalSubject,
            PSCredential credential, ScanOperation execution, Plan domainIntent = null,
            Func<PSCredential, object> openPopulation = null)
        {
            if (!ReferenceEquals(expected, profile))
                throw new ArgumentException("The worker assessment must use the approved profile.", "expected");
            var plan = new Plan(profile, owner, subject, originalSubject);
            if ((plan.Domain == null) != (domainIntent == null) ||
                (domainIntent != null && !domainIntent.MatchesDomainIntent(plan)))
                throw new ArgumentException("The worker could not rebind the exact Domain plan.", "expected");
            ValidateCredential(credential);
            if (execution.DomainStep != null)
            {
                execution.RequireActive();
                execution.DomainStep.Open(plan, execution);
            }
            DirectoryEvidence evidence;
            if (plan.Domain != null && plan.Domain.OneLevel)
            {
                // PowerShell can wrap the returned session. Keep the original owner and its cleanup.
                var opened = openPopulation == null ? null : openPopulation(credential);
                var wrapper = opened as PSObject;
                var source = (wrapper == null ? opened : wrapper.ImmediateBaseObject) as PopulationReader;
                if (source == null)
                    throw new InvalidOperationException("The approved bounded population provider is unavailable.");
                evidence = source.Read(plan, execution);
            }
            else
                evidence = collector.Collect(plan, credential, execution: execution);
            execution.BeforeEvaluation();
            return EvaluateEvidence(plan, evidence);
        }

        public DirectoryEvidence Collect(Plan plan, object credential)
        {
            RequireExistingCollectionRoute();
            return CollectEvidence(plan, credential, "Collect");
        }

        private void ValidatePlan(Plan plan, string operation)
        {
            if (plan == null || !ReferenceEquals(plan.Owner, owner))
                throw new ArgumentException(operation + " requires a plan issued by this assessment.", "plan");
        }

        private DirectoryEvidence CollectEvidence(Plan plan, object credential, string operation)
        {
            var budget = DomainBudget.Start(profile.Domain);
            ValidatePlan(plan, operation);
            ValidateCredential(credential, operation);
            return collector.Collect(plan, credential, budget: budget);
        }

        private void RequireExistingCollectionRoute()
        {
            if (authorizedReader != null)
                throw new InvalidOperationException("This directory approval applies only to its exact Scan.");
        }

        public ScanResult Evaluate(Plan plan, DirectoryEvidence evidence)
        {
            if (plan == null || !ReferenceEquals(plan.Owner, owner))
                throw new ArgumentException("Evaluate requires a plan issued by this assessment.", "plan");
            if (evidence == null)
                throw new ArgumentNullException("evidence");
            if (!evidence.Matches(plan))
                throw new ArgumentException("The collected evidence does not match the selected assessment plan.", "evidence");
            return EvaluateEvidence(plan, evidence);
        }

        private void RequireSingleCheck(string operation)
        {
            if (profile.Domain != null)
                throw new InvalidOperationException(operation + " requires an exact single-check profile.");
        }

        public AccountRecheckPlan PlanRecheck(SavedAccountEvidence original, AccountRecheckSelection selection)
        {
            return SelectRecheck(original, selection, null);
        }

        public AccountOriginPlan PlanRecheck(SavedAccountEvidence original, AccountRecheckSelection selection,
            AccountOriginSelection approvedOrigin)
        {
            if (approvedOrigin == null)
                throw new ArgumentNullException("approvedOrigin");
            return new AccountOriginPlan(SelectRecheck(original, selection, approvedOrigin), approvedOrigin);
        }

        private AccountRecheckPlan SelectRecheck(SavedAccountEvidence original, AccountRecheckSelection selection,
            AccountOriginSelection approvedOrigin)
        {
            RequireSingleCheck("Recheck");
            RequireExistingCollectionRoute();
            if (original == null)
                throw new ArgumentNullException("original");
            if (selection == null)
                throw new ArgumentNullException("selection");
            if (!original.MatchesRecheckSelection(profile, selection, approvedOrigin))
                throw new ArgumentException("The admitted record does not establish the approved original finding.", "selection");

            return new AccountRecheckPlan(new Plan(profile, owner, selection.SubjectGuid), selection);
        }

        public AccountOriginPlan PlanOriginRecheck(AccountOriginSelection selection)
        {
            RequireSingleCheck("Original recheck");
            if (selection == null)
                throw new ArgumentNullException("selection");
            if (!profile.AccountRule.IsPasswordNeverExpires ||
                selection.Finding.RuleVersion != SavedAccountEvidence.PasswordExpiryRuleVersion)
                throw new ArgumentException("Select the supported Password never expires original rule.", "selection");

            var recheck = new AccountRecheckPlan(new Plan(profile, owner, selection.Finding.SubjectGuid), selection.Finding);
            return new AccountOriginPlan(recheck, selection);
        }

        public AccountOriginRecheckResult ScanOriginRecheck(AccountOriginPlan plan, AccountOriginSelection currentApproval,
            byte[] readerBindingKey, object credential, TimeSpan maximumEvidenceAge)
        {
            return ScanOriginRecheck(plan, currentApproval, readerBindingKey, credential, maximumEvidenceAge, false);
        }

        public AccountOriginRecheckResult ScanOriginRecheck(AccountOriginPlan plan, AccountOriginSelection currentApproval,
            byte[] readerBindingKey, object credential, TimeSpan maximumEvidenceAge, bool includeStandaloneObservation)
        {
            if (plan == null || !ReferenceEquals(plan.Recheck.CollectionPlan.Owner, owner))
                throw new ArgumentException("Select an original plan issued by this assessment.", "plan");
            if (!plan.Selection.Matches(currentApproval))
                throw new ArgumentException("The current approval must match both selections exactly.", "currentApproval");
            if (maximumEvidenceAge <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException("maximumEvidenceAge");

            var beforeAdmission = readTime();
            var selected = plan.Recheck.Selection;
            if (beforeAdmission <= selected.OriginalWindow.Latest || beforeAdmission > selected.ValidThrough)
                throw new ArgumentException("The approved original selection is unavailable at admission.", "currentApproval");
            ValidateCredential(credential);
            OriginAdmission admission;
            try
            {
                var binding = readerBindingKey == null ? null : ReaderBinding.Compute(profile, readerBindingKey);
                admission = Documents.AdmitOrigin(currentApproval, profile, binding);
            }
            catch (UnauthorizedAccessException)
            {
                throw new UnauthorizedAccessException("Access to the exact approved original was denied.");
            }
            catch (IOException)
            {
                throw new IOException("The exact approved original could not be captured.");
            }
            if (admission.PinnedOrigin == null)
                return new AccountOriginRecheckResult(admission, null);

            // The immutable pair remains available after the underlying reads have been released.
            var dispatchTime = readTime();
            if (dispatchTime < beforeAdmission || dispatchTime > selected.ValidThrough)
                return new AccountOriginRecheckResult(admission, null, "OriginalApprovalUnavailableBeforeDispatch");

            var runId = Guid.NewGuid();
            var linked = CollectRecheck(plan.Recheck, credential, maximumEvidenceAge, readTime, dispatchTime, runId,
                includeStandaloneObservation);
            return new AccountOriginRecheckResult(admission, linked);
        }

        public AccountRecheckResult ScanRecheck(AccountRecheckPlan recheck, object credential, TimeSpan maximumEvidenceAge)
        {
            return ScanRecheck(recheck, credential, maximumEvidenceAge, readTime);
        }

        public AccountRecheckResult ScanRecheck(AccountRecheckPlan recheck, object credential,
            DateTimeOffset comparisonTime, TimeSpan maximumEvidenceAge)
        {
            return ScanRecheck(recheck, credential, maximumEvidenceAge, () => comparisonTime);
        }

        private AccountRecheckResult ScanRecheck(AccountRecheckPlan recheck, object credential,
            TimeSpan maximumEvidenceAge, Func<DateTimeOffset> clock)
        {
            if (recheck == null || !ReferenceEquals(recheck.CollectionPlan.Owner, owner))
                throw new ArgumentException("Scan requires a recheck plan issued by this assessment.", "recheck");
            if (maximumEvidenceAge <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException("maximumEvidenceAge");
            var startedAt = clock();
            if (startedAt <= recheck.Selection.OriginalWindow.Latest || startedAt > recheck.Selection.ValidThrough)
                throw new ArgumentException("The approved original selection is unavailable at the comparison time.",
                    "comparisonTime");

            ValidateCredential(credential);
            return CollectRecheck(recheck, credential, maximumEvidenceAge, clock, startedAt);
        }

        private AccountRecheckResult CollectRecheck(AccountRecheckPlan recheck, object credential,
            TimeSpan maximumEvidenceAge, Func<DateTimeOffset> clock, DateTimeOffset startedAt, Guid? recheckRunId = null,
            bool includeStandaloneObservation = false)
        {
            // A decisive receipt belongs to this execution's request, even when reusing a recheck plan.
            var plan = new Plan(profile, owner, recheck.Selection.SubjectGuid);
            var approvedDispatch = recheckRunId.HasValue
                ? new ObservationWindow(startedAt, recheck.Selection.ValidThrough) : null;
            var evidence = collector.Collect(plan, credential, recheckRunId, approvedDispatch);
            var completedAt = clock();
            var scan = EvaluateEvidence(plan, evidence);
            return AccountRecheckResult.FromObservation(recheck, plan.UserRequest, evidence.Page, scan,
                startedAt, completedAt, maximumEvidenceAge, includeStandaloneObservation);
        }

        private void ValidateCredential(object credential, string operation = "Scan")
        {
            if (credential == null ||
                !StringComparer.OrdinalIgnoreCase.Equals(profile.ReaderIdentity, readerIdentity(credential)))
                throw new ArgumentException(operation + " requires the explicit credential selected by the plan.", "credential");
        }

        private ScanResult EvaluateEvidence(Plan plan, DirectoryEvidence evidence)
        {
            return EvaluateCaptured(plan, evidence, evaluator);
        }

        internal static ScanResult EvaluateCaptured(Plan plan, DirectoryEvidence evidence, AccountSettingEvaluator evaluator)
        {
            if (evidence.Domain != null)
                return DomainEvaluation.Evaluate(plan, evidence.Domain, evaluator);
            if (evidence.ReadRefusal != null)
                return Limited(plan, evidence.ReadRefusal, null, evidence.Collection);
            if (!evidence.SourceMatches)
            {
                var reason = evidence.Identity == null || !evidence.Identity.Available
                    ? "DirectoryIdentityUnavailable"
                    : "DirectoryIdentityMismatch";
                return Limited(plan, reason, null, evidence.Collection);
            }

            var page = evidence.Page;
            if (evidence.Collection != null && evidence.Collection.ReadRefusal != null)
                return Limited(plan, evidence.Collection.ReadRefusal, null, evidence.Collection);
            if (page == null || !page.Available)
                return Limited(plan, page != null && page.Denied ? "DirectoryReadDenied" :
                    "DirectoryReadUnavailable", page == null ? null : (DateTimeOffset?)page.ObservedAt, evidence.Collection);
            if (page.ObservedAt == DateTimeOffset.MinValue)
                return Limited(plan, "ObservationTimeUnverified", null, evidence.Collection);
            if (evidence.PageLimitExceeded)
                return Limited(plan, "PageLimitExceeded", page.ObservedAt, evidence.Collection);
            if (page.Rows.Count == 0)
                return Limited(plan, "NoSubjectsObserved", page.ObservedAt, evidence.Collection);
            if (plan.SubjectGuid.HasValue && page.Rows.Count > 1)
                return Limited(plan, "SubjectIdentityAmbiguous", page.ObservedAt, evidence.Collection);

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

            var results = new List<AccountResult>(page.Rows.Count);
            bool limited = !page.ReaderViewVerified || !page.Terminal || page.KnownSubjectMissing;
            foreach (var row in page.Rows)
            {
                var result = row != null && row.ObjectGuid.HasValue && counts[row.ObjectGuid.Value] > 1
                    ? new AccountResult("Unknown", "SubjectIdentityAmbiguous", row.ObjectGuid)
                    : evaluator.EvaluateAccount(plan.Profile, row, page.ReaderViewVerified, page.Terminal, plan.SubjectGuid);
                limited = limited || result.Outcome == "Unknown";
                results.Add(result);
            }
            return new ScanResult(plan, limited ? "Limited" : "Complete", results, page.ObservedAt, evidence);
        }

        private static ScanResult Limited(Plan plan, string reason, DateTimeOffset? observedAt, CollectionExecution collection)
        {
            return new ScanResult(plan, "Limited",
                new[] { new AccountResult("Unknown", reason) }, observedAt, collection: collection);
        }
    }

    public sealed class ScanProgress
    {
        public string Phase { get; private set; }
        public int DirectoryReadAttempts { get; private set; }
        public int CatalogPopulationAttempts { get; private set; }
        public int CatalogApprovalAttempts { get; private set; }
        public int CatalogRecordAttempts { get; private set; }
        public int CatalogPageAttempts { get; private set; }
        public bool CancellationRequested { get; private set; }
        public bool Settled { get; private set; }
        public bool ResultAvailable { get; private set; }
        public string CleanupState { get; private set; }
        public int Admissions { get { return 1; } }

        internal bool ReadOutstanding { get; private set; }

        internal ScanProgress(string phase, int attempts, bool cancelled, bool settled,
            bool resultAvailable, string cleanupState, bool readOutstanding, int populationAttempts, int pageAttempts,
            int approvalAttempts, int recordAttempts)
        {
            Phase = phase;
            DirectoryReadAttempts = attempts;
            CatalogPopulationAttempts = populationAttempts;
            CatalogApprovalAttempts = approvalAttempts;
            CatalogRecordAttempts = recordAttempts;
            CatalogPageAttempts = pageAttempts;
            CancellationRequested = cancelled;
            Settled = settled;
            ResultAvailable = resultAvailable;
            CleanupState = cleanupState;
            ReadOutstanding = readOutstanding;
        }
    }

    public sealed class ScanOperation : IDisposable
    {
        private readonly object gate = new object();
        private readonly Plan callerPlan;
        private readonly TaskCompletionSource<WorkerCompletion> completion = new TaskCompletionSource<WorkerCompletion>();
        private readonly List<KeyValuePair<string, object>> diagnostics = new List<KeyValuePair<string, object>>();
        private string phase = "Preparing";
        private string cleanupState = "NotStarted";
        private Guid workerRunspace;
        private ScanResult result;
        private CatalogResult catalogResult;
        private int approvalAttempts, recordAttempts;
        private int populationAttempts;
        private int pageAttempts;
        private readonly CancellationTokenSource catalogCancellation;
        private Task notification;
        private bool notificationFailed;
        // Child tasks keep the guard without retaining the operation or any catalog evidence.
        private static readonly AsyncLocal<Guid> currentCatalog = new AsyncLocal<Guid>();
        private int attempts;
        private int outstandingReads;
        private bool cancelled;
        private bool settled;

        public Guid Id { get; private set; }
        internal DateTimeOffset CatalogCompletedAt { get; private set; }
        internal object Owner { get; private set; }
        internal DomainBudget Budget { get; private set; }
        internal DomainCheckpointStep DomainStep { get; private set; }
        internal Task Completion { get { return completion.Task; } }

        private readonly PopulationPin populationPin;

        internal void RequirePopulationAuthority()
        {
            if (populationPin != null)
                populationPin.RequireCurrent();
        }

        internal ScanOperation(object owner, Plan plan, PopulationPin populationPin = null,
            DomainCheckpointStep domainStep = null)
        {
            this.populationPin = populationPin;
            Owner = owner;
            callerPlan = plan;
            Budget = DomainBudget.Start(plan.Domain);
            DomainStep = domainStep;
            Id = Guid.NewGuid();
        }

        internal ScanOperation(CatalogProfile owner, CancellationTokenSource source)
        {
            Owner = owner;
            Id = Guid.NewGuid();
            catalogCancellation = source;
        }

        private bool ResultAvailable { get { return result != null || catalogResult != null; } }

        internal ScanProgress Snapshot()
        {
            lock (gate)
                return new ScanProgress(phase, attempts, cancelled, settled, ResultAvailable, cleanupState,
                    outstandingReads != 0, populationAttempts, pageAttempts, approvalAttempts, recordAttempts);
        }

        internal void BindRunspace(Runspace runspace)
        {
            lock (gate)
                workerRunspace = runspace.InstanceId;
        }

        private void RequireIndependentCaller()
        {
            var caller = Runspace.DefaultRunspace;
            lock (gate)
            {
                if ((!settled && currentCatalog.Value == Id) || (caller != null && caller.InstanceId == workerRunspace))
                    throw new InvalidOperationException("The scan worker cannot wait for or dispose of its own operation.");
            }
        }

        public void Dispose()
        {
            RequireIndependentCaller();
            lock (gate)
            {
                if (!settled)
                    throw new InvalidOperationException("The scan operation still owns unsettled work.");
            }
        }

        internal ScanProgress Shutdown(TimeSpan timeout)
        {
            RequireIndependentCaller();
            if (timeout < TimeSpan.Zero || timeout > TimeSpan.FromSeconds(30))
                throw new ArgumentOutOfRangeException("timeout", "Select a shutdown timeout of zero to 30 seconds.");
            RequestCancellation();
            completion.Task.Wait(timeout);
            return Snapshot();
        }

        internal ScanResult GetAvailableResult()
        {
            lock (gate)
                return result;
        }

        internal CatalogResult GetAvailableCatalogResult()
        {
            lock (gate)
                return catalogResult;
        }

        internal bool RequestCancellation()
        {
            lock (gate)
            {
                if (settled || cancelled || ResultAvailable || cleanupState == "Pending" ||
                    (catalogCancellation != null && cleanupState == "Running"))
                    return false;
                // Token registrations can block. Notify outside the caller and retain capacity until they return.
                if (catalogCancellation != null)
                    notification = Task.Run((Action)NotifyCatalogCancellation);
                cancelled = true;
                phase = "Cancelling";
                return true;
            }
        }

        private void NotifyCatalogCancellation()
        {
            var previous = currentCatalog.Value;
            currentCatalog.Value = Id;
            try { catalogCancellation.Cancel(); }
            catch (AggregateException)
            {
                // Cancel has invoked every registration. Surface the fault without retaining a settled slot.
                notificationFailed = true;
            }
            finally { currentCatalog.Value = previous; }
        }

        internal object ReadInventory(Func<InventoryRequest, object> reader, InventoryRequest request, bool approval)
        {
            lock (gate)
            {
                RequireActive();
                if (approval)
                    approvalAttempts++;
                else
                    recordAttempts++;
                outstandingReads++;
            }
            try { return reader(request); }
            finally { EndRead(); }
        }

        internal TReply ReadCatalog<TRequest, TReply>(Func<TRequest, TReply> reader,
            TRequest request, bool population)
        {
            lock (gate)
            {
                RequireActive();
                phase = "Collecting";
                if (population)
                    populationAttempts++;
                else
                    pageAttempts++;
                outstandingReads++;
            }
            try { return reader(request); }
            finally { EndRead(); }
        }

        internal WorkerCompletion ExecuteCatalog(CatalogProfile profile, bool overlap, Action beforeExecution, Action prepare)
        {
            var outcome = new WorkerCompletion();
            var previous = currentCatalog.Value;
            currentCatalog.Value = Id;
            try
            {
                ScanWorker.RequireStartupPolicy();
                // Persist explicit recording intent even when collection makes no provider calls.
                if (prepare != null)
                    prepare();
                var evaluation = profile.Execute(this, catalogCancellation.Token, overlap, beforeExecution);
                lock (gate)
                {
                    RequireActive();
                    catalogResult = evaluation;
                }
            }
            catch (Exception)
            {
                // A provider's exception can carry opaque evidence and does not prove user cancellation.
                outcome.Error = new InvalidOperationException("The packaged catalog worker failed.");
            }
            finally
            {
                BeginCleanup();
                try
                {
                    if (notification != null)
                        notification.GetAwaiter().GetResult();
                }
                finally
                {
                    currentCatalog.Value = previous;
                    catalogCancellation.Dispose();
                }
            }
            return outcome;
        }

        internal CatalogResult GetCatalogResult()
        {
            WaitForResult(null, null, null);
            return catalogResult;
        }

        internal bool CancellationRequested
        {
            get
            {
                lock (gate)
                    return cancelled;
            }
        }

        internal void RequireActive()
        {
            lock (gate)
            {
                if (cancelled)
                    throw new OperationCanceledException("The assessment scan was cancelled.");
            }
        }

        internal void BeforeDirectoryRead()
        {
            TryBeginRead(null, 0, 0);
        }

        internal bool TryBeginRead(DomainBudget budget, int pageSize, int checks)
        {
            lock (gate)
            {
                // The committed handoff may finish after cancellation. No later handoff can win.
                RequireActive();
                RequirePopulationAuthority();
                if (budget != null && !budget.TryBeginRead(pageSize, checks))
                    return false;
                phase = "Collecting";
                attempts++;
                outstandingReads++;
                return true;
            }
        }

        // A cancelled handoff still owns its synchronous read until the provider returns or throws.
        internal void EndRead()
        {
            lock (gate)
                outstandingReads--;
        }

        internal void BeforeEvaluation()
        {
            lock (gate)
            {
                RequireActive();
                phase = "Evaluating";
            }
        }

        internal void BeginCleanup()
        {
            lock (gate)
            {
                cleanupState = "Running";
                if (!cancelled)
                    phase = "Settling";
            }
        }

        internal ScanResult PublishResult(ScanResult evaluation, bool preserveWorkerPlan = false)
        {
            lock (gate)
            {
                RequireActive();
                result = preserveWorkerPlan ? evaluation : evaluation.WithPlan(callerPlan);
                return result;
            }
        }

        internal void RecordDiagnostic(string stream, object message)
        {
            lock (gate)
                diagnostics.Add(new KeyValuePair<string, object>(stream, message));
        }

        internal void RecordInformation(InformationRecord information)
        {
            RecordDiagnostic("Information", CopyInformation(information));
        }

        private static InformationRecord CopyInformation(InformationRecord information)
        {
            // Keep the producer's message and tags without evaluating lazy host metadata.
            object message = information.MessageData;
            if (message != null && message.GetType() == typeof(HostInformationMessage))
            {
                var hostMessage = (HostInformationMessage)message;
                message = new HostInformationMessage
                {
                    Message = hostMessage.Message,
                    ForegroundColor = hostMessage.ForegroundColor,
                    BackgroundColor = hostMessage.BackgroundColor,
                    NoNewLine = hostMessage.NoNewLine
                };
            }
            var detached = new InformationRecord(message, information.Source)
            {
                TimeGenerated = information.TimeGenerated
            };
            detached.Tags.AddRange(information.Tags);
            return detached;
        }

        private bool ReadDiagnostic(int position, out KeyValuePair<string, object> diagnostic)
        {
            lock (gate)
            {
                if (position < diagnostics.Count)
                {
                    diagnostic = diagnostics[position];
                    return true;
                }
            }
            diagnostic = default(KeyValuePair<string, object>);
            return false;
        }

        private void EmitDiagnostics(Action<string, string> emit,
            Action<InformationRecord> emitInformation, ref int position)
        {
            if (emit == null && emitInformation == null)
                return;
            KeyValuePair<string, object> diagnostic;
            while (ReadDiagnostic(position, out diagnostic))
            {
                var information = diagnostic.Value as InformationRecord;
                if (information != null)
                {
                    if (emitInformation != null)
                        emitInformation(CopyInformation(information));
                }
                else if (emit != null)
                    emit(diagnostic.Key, (string)diagnostic.Value);
                position++;
            }
        }

        internal void Complete(WorkerCompletion outcome, Action release)
        {
            lock (gate)
            {
                if (outcome.CleanupPending)
                {
                    phase = "CleanupPending";
                    cleanupState = "Pending";
                }
                else
                {
                    settled = true;
                    cleanupState = notificationFailed ? "NotificationFailed" : "Complete";
                    if (cancelled)
                    {
                        outcome.Result = null;
                        outcome.Error = new OperationCanceledException("The assessment scan was cancelled.");
                    }
                    phase = cancelled ? "Cancelled" : outcome.Error == null ? "Completed" : "Failed";
                    if (phase == "Completed" && catalogResult != null)
                        CatalogCompletedAt = DateTimeOffset.UtcNow;
                    release();
                }
                completion.SetResult(outcome);
            }
        }

        internal ScanResult GetResult(Action observeCaller, Action<string, string> emit,
            Action<InformationRecord> emitInformation)
        {
            return WaitForResult(observeCaller, emit, emitInformation).Result;
        }

        private WorkerCompletion WaitForResult(Action observeCaller, Action<string, string> emit,
            Action<InformationRecord> emitInformation)
        {
            RequireIndependentCaller();
            WorkerCompletion outcome;
            int position = 0;
            try
            {
                if (observeCaller != null)
                {
                    do
                    {
                        observeCaller();
                        EmitDiagnostics(emit, emitInformation, ref position);
                    }
                    while (!completion.Task.Wait(50));
                    observeCaller();
                }
                outcome = completion.Task.GetAwaiter().GetResult();
                EmitDiagnostics(emit, emitInformation, ref position);
            }
            catch
            {
                RequestCancellation();
                throw;
            }

            if (outcome.Error != null)
                throw outcome.Error;
            return outcome;
        }
    }

    // The envelope crosses the runspace boundary with immutable inputs.
    public sealed class ScanWork
    {
        private readonly Guid? subject;
        private readonly Guid? originalSubject;
        private readonly Plan domainIntent;
        private readonly ScanOperation operation;
        private readonly CheckpointStep checkpoint;
        private readonly Action beforeExecution;
        private int executed;

        public Profile Profile { get; private set; }
        internal bool ModuleCleanupPending { get; private set; }

        public bool UsesCheckpoint { get { return checkpoint != null; } }
        internal CheckpointStep CheckpointOwnership { get { return checkpoint; } }

        internal ScanWork(Plan plan, ScanOperation operation, CheckpointStep checkpoint = null, Action beforeExecution = null)
        {
            this.beforeExecution = beforeExecution;
            Profile = plan.Profile;
            subject = plan.SubjectGuid;
            originalSubject = plan.OriginalSubjectGuid;
            if (plan.Domain != null)
                domainIntent = plan.DetachDomainIntent();
            this.operation = operation;
            this.checkpoint = checkpoint;
        }

        public bool UsesPopulation { get { return Profile.Domain != null && Profile.Domain.OneLevel; } }

        public ScanResult Execute(Operations assessment, PSCredential credential)
        {
            return Execute(assessment, credential, null);
        }

        public ScanResult Execute(Operations assessment, PSCredential credential, Func<PSCredential, object> openPopulation)
        {
            if (checkpoint != null || assessment == null || Interlocked.Exchange(ref executed, 1) != 0)
                throw new InvalidOperationException("The worker requires one new assessment execution.");

            operation.RequireActive();
            if (beforeExecution != null)
            {
                beforeExecution();
                operation.RequireActive();
            }
            var result = assessment.ScanInWorker(Profile, subject, originalSubject, credential, operation, domainIntent, openPopulation);
            return operation.PublishResult(result);
        }

        public ScanResult ExecuteCheckpoint(PSCredential credential,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            if (checkpoint == null || dispatch == null || Interlocked.Exchange(ref executed, 1) != 0)
                throw new InvalidOperationException("The worker requires one new checkpoint step.");
            operation.RequireActive();
            var result = checkpoint.Execute(operation, credential, dispatch);
            return operation.PublishResult(result, preserveWorkerPlan: true);
        }

        internal void CompleteCheckpoint()
        {
            if (checkpoint != null)
                checkpoint.Complete();
        }

        public void BeginCleanup()
        {
            ModuleCleanupPending = true;
            operation.BeginCleanup();
        }

        public void CompleteModuleCleanup()
        {
            ModuleCleanupPending = false;
        }
    }

    internal sealed class WorkerCompletion
    {
        internal ScanResult Result;
        internal Exception Error;
        internal bool CleanupPending;
        internal void Capture(PSObject item, ScanOperation operation, bool captureInformation)
        {
            var value = item.BaseObject;
            var verbose = value as VerboseRecord;
            var warning = value as WarningRecord;
            var debug = value as DebugRecord;
            var information = value as InformationRecord;
            if (verbose != null)
                operation.RecordDiagnostic("Verbose", verbose.Message);
            else if (warning != null)
                operation.RecordDiagnostic("Warning", warning.Message);
            else if (debug != null)
                operation.RecordDiagnostic("Debug", debug.Message);
            else if (information != null)
            {
                if (captureInformation)
                    operation.RecordInformation(information);
            }
            else if (Result == null && value is ScanResult)
                Result = (ScanResult)value;
            else
                throw new InvalidOperationException("The scan worker did not return exactly one assessment result.");
        }
    }

    internal sealed class ScanWorker
    {
        private static readonly SemaphoreSlim Capacity = new SemaphoreSlim(1, 1);
        private static object retainedCleanup;
        private readonly string manifest;
        private readonly Action observeCaller;
        private readonly Action<string, string> emit;
        private readonly Action<InformationRecord> emitInformation;

        internal ScanWorker(string manifest, Action observeCaller, Action<string, string> emit,
            Action<InformationRecord> emitInformation)
        {
            if (string.IsNullOrEmpty(manifest) || !Path.IsPathRooted(manifest) ||
                Path.GetFileName(manifest) != "ADEnvironment.psd1")
                throw new ArgumentException("The worker requires the owning package manifest.", "manifest");

            this.manifest = manifest;
            this.observeCaller = observeCaller;
            this.emit = emit;
            this.emitInformation = emitInformation;
        }

        internal static IDisposable ReserveForegroundRead()
        {
            if (Volatile.Read(ref retainedCleanup) != null || !Capacity.Wait(0))
                throw new InvalidOperationException("The packaged scan worker is at capacity.");
            return new ForegroundReadReservation();
        }

        private sealed class ForegroundReadReservation : IDisposable
        {
            private int released;

            public void Dispose()
            {
                if (Interlocked.Exchange(ref released, 1) == 0)
                    Capacity.Release();
            }
        }

        internal static void RequireStartupPolicy()
        {
            if (Environment.GetEnvironmentVariable("ADPS_LoadDefaultDrive") != "0")
                throw new InvalidOperationException("Set ADPS_LoadDefaultDrive to 0 before using the packaged scan worker.");
        }

        internal static ScanOperation StartCatalog(CatalogProfile profile, bool overlap, Action beforeDispatch = null,
            Action beforeExecution = null, Action prepare = null)
        {
            RequireStartupPolicy();
            var reservation = ReserveForegroundRead();
            CancellationTokenSource source = null;
            try
            {
                source = new CancellationTokenSource();
                var operation = new ScanOperation(profile, source);
                Queue(operation, () => operation.ExecuteCatalog(profile, overlap, beforeExecution, prepare),
                    reservation.Dispose, beforeDispatch);
                return operation;
            }
            catch
            {
                if (source != null)
                    source.Dispose();
                reservation.Dispose();
                throw;
            }
        }

        private static void Queue(ScanOperation operation, Func<WorkerCompletion> execute, Action release,
            Action beforeDispatch)
        {
            var task = new Task<WorkerCompletion>(execute);
            task.ContinueWith(ended =>
            {
                var outcome = ended.Status == TaskStatus.RanToCompletion ? ended.Result : new WorkerCompletion
                {
                    Error = new InvalidOperationException("The scan worker ended without confirming cleanup.",
                        operation.Owner is CatalogProfile ? null : ended.Exception),
                    CleanupPending = true
                };
                operation.Complete(outcome, release);
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            if (beforeDispatch != null)
                beforeDispatch();
            task.Start(TaskScheduler.Default);
        }

        internal ScanOperation Start(Plan plan, PSCredential credential, object owner, CheckpointStep checkpoint = null,
            Action beforeDispatch = null, PopulationPin populationPin = null, DomainCheckpointStep domainStep = null,
            Action beforeExecution = null)
        {
            RequireStartupPolicy();
            SecureString password = null;
            bool ownsCapacity = false;
            try
            {
                try
                {
                    password = credential.Password.Copy();
                }
                catch (ObjectDisposedException error)
                {
                    throw new ArgumentException("The worker requires a usable PowerShell credential.", "credential", error);
                }
                password.MakeReadOnly();
                if (Volatile.Read(ref retainedCleanup) != null)
                    throw new InvalidOperationException("A packaged scan worker is holding capacity for pending cleanup.");
                ownsCapacity = Capacity.Wait(0);
                if (!ownsCapacity)
                    throw new InvalidOperationException("The packaged scan worker is at capacity.");

                var workerCredential = new PSCredential(credential.UserName, password);
                var operation = new ScanOperation(owner, plan, populationPin, domainStep);
                var work = new ScanWork(plan, operation, checkpoint, beforeExecution);
                Queue(operation, () => Execute(work, workerCredential, operation), () => Capacity.Release(), beforeDispatch);
                return operation;
            }
            catch
            {
                if (password != null)
                    password.Dispose();
                if (ownsCapacity)
                    Capacity.Release();
                throw;
            }
        }

        internal ScanResult GetResult(ScanOperation operation)
        {
            // Observe foreground Stop while leaving the worker in charge of settlement.
            bool hasCaller = Runspace.DefaultRunspace != null;
            return operation.GetResult(hasCaller ? observeCaller : null, hasCaller ? emit : null,
                hasCaller ? emitInformation : null);
        }

        private WorkerCompletion Execute(ScanWork work, PSCredential credential, ScanOperation operation)
        {
            var outcome = new WorkerCompletion();
            Runspace runspace = null;
            PowerShell shell = null;
            try
            {
                operation.RequireActive();
                RequireStartupPolicy();
                runspace = RunspaceFactory.CreateRunspace(InitialSessionState.CreateDefault2());
                runspace.ThreadOptions = PSThreadOptions.ReuseThread;
                operation.BindRunspace(runspace);
                runspace.Open();
                shell = PowerShell.Create();
                shell.Runspace = runspace;
                shell.AddScript(InvokeScan).AddArgument(manifest).AddArgument(work).AddArgument(credential);
                bool captureInformation = emitInformation != null;
                using (var output = new PSDataCollection<PSObject>())
                {
                    // Capture diagnostics while the provider and cleanup still belong to this operation.
                    output.DataAdded += (sender, added) => outcome.Capture(output[added.Index], operation, captureInformation);
                    shell.Invoke<PSObject, PSObject>(null, output, null);
                }
                if (shell.HadErrors || outcome.Result == null)
                    throw new InvalidOperationException("The scan worker did not return a successful assessment.");
            }
            catch (Exception error)
            {
                outcome.Error = new InvalidOperationException("The packaged scan worker failed.", error);
            }
            finally
            {
                operation.BeginCleanup();
                bool shellDisposed = TryDispose(ref shell);
                bool runspaceDisposed = TryDispose(ref runspace);
                var password = credential.Password;
                // Retire the credential once the engine is closed, even if module removal was not acknowledged.
                bool resourcesDisposed = shellDisposed && runspaceDisposed && TryDispose(ref password);
                bool cleanupPending = !resourcesDisposed || work.ModuleCleanupPending;
                if (!cleanupPending)
                {
                    try
                    {
                        work.CompleteCheckpoint();
                        if (operation.DomainStep != null)
                            operation.DomainStep.Close(operation.Snapshot().ReadOutstanding);
                    }
                    catch (Exception error)
                    {
                        outcome.Error = new InvalidOperationException("The checkpoint could not confirm terminal settlement.",
                            outcome.Error == null ? error : new AggregateException(outcome.Error, error));
                        cleanupPending = true;
                    }
                }
                if (cleanupPending)
                {
                    // Keep the charge and only the resources whose disposal is still uncertain.
                    Volatile.Write(ref retainedCleanup, work.UsesCheckpoint
                        ? new object[] { shell, runspace, password, work.CheckpointOwnership }
                        : new object[] { shell, runspace, password, operation });
                    outcome.CleanupPending = true;
                    if (outcome.Error == null)
                        outcome.Error = new InvalidOperationException("Packaged scan worker cleanup remains pending.");
                }
            }
            return outcome;
        }

        private static bool TryDispose<T>(ref T resource) where T : class, IDisposable
        {
            if (resource == null)
                return true;
            try
            {
                resource.Dispose();
                resource = null;
                return true;
            }
            catch
            {
                return false;
            }
        }

        private const string InvokeScan = @"
param($Manifest, $Work, $Credential)
$ErrorActionPreference = 'Stop'
$VerbosePreference = 'Continue'
$DebugPreference = 'Continue'
& {
    $module = Microsoft.PowerShell.Core\Import-Module -Name $Manifest -PassThru -DisableNameChecking -Verbose:$false -Debug:$false
    try {
        & $module {
            param($Work, $Credential)
            Initialize-ADAnalyzerAssessmentTypes

            if ($Work.UsesCheckpoint) {
                $dispatch = [Action[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryReadResponse]] {
                    param($Request, [pscredential]$SelectedCredential, $Response)

                    Invoke-ADAnalyzerAuthorizedDirectoryRead -Request $Request -Credential $SelectedCredential -Response $Response
                }
                $Work.ExecuteCheckpoint($Credential, $dispatch)
            }
            else {
                $analyzer = New-ADAnalyzerAssessmentInstance -Configuration $Work.Profile
                if ($Work.UsesPopulation) {
                    $open = [Func[pscredential, object]] {
                        param([pscredential]$Selected)
                        Open-ADAnalyzerPopulationSession -Credential $Selected
                    }
                    $Work.Execute($analyzer.Assessment, $Credential, $open)
                }
                else {
                    $Work.Execute($analyzer.Assessment, $Credential)
                }
            }
        } $Work $Credential
    }
    finally {
        $Work.BeginCleanup()
        Microsoft.PowerShell.Core\Remove-Module -ModuleInfo $module -ErrorAction Stop -Verbose:$false -Debug:$false
        $Work.CompleteModuleCleanup()
    }
} 3>&1 4>&1 5>&1 6>&1
";
    }
}
