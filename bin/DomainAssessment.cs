using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.Management.Automation;

namespace ADAnalyzer.Assessment
{
    public sealed class DomainCheck
    {
        public string CheckId { get; private set; }
        public string RuleId { get { return Rule.RuleId; } }
        public bool AllowPasswordNeverExpires { get; private set; }
        internal AccountRule Rule { get; private set; }

        internal string ObjectFamily { get { return Rule.TargetsComputer ? "Computers" : "Users"; } }

        internal DomainCheck(object definition, bool explicitFamilies)
        {
            var fields = AssessmentInput.CaptureNativeMap(definition, 3, "domain check");
            CheckId = Profile.TakeText(fields, "CheckId");
            if (CheckId.Length > 128)
                throw new ArgumentException("The Domain check ID exceeds its bound.", "Checks");
            Rule = AccountRule.Select(Profile.TakeText(fields, "RuleId"));

            if (!Rule.IsPasswordNeverExpires && Rule.RuleId != "ACCOUNT.PASSWORD_NOT_REQUIRED" &&
                !(explicitFamilies && Rule.TargetsComputer))
                throw new ArgumentException("The Domain profile selects an unsupported check.", "Checks");

            if (fields.ContainsKey("AllowPasswordNeverExpires"))
            {
                if (!Rule.IsPasswordNeverExpires || !(fields["AllowPasswordNeverExpires"] is bool))
                    throw new ArgumentException("AllowPasswordNeverExpires requires a Boolean and the Password never expires check.");
                AllowPasswordNeverExpires = (bool)fields["AllowPasswordNeverExpires"];
                fields.Remove("AllowPasswordNeverExpires");
            }
            if (fields.Count != 0)
                throw new ArgumentException("The Domain check contains unsupported fields.", "Checks");
        }

        internal bool Matches(DomainCheck other)
        {
            return CheckId == other.CheckId && Rule == other.Rule &&
                AllowPasswordNeverExpires == other.AllowPasswordNeverExpires;
        }
    }

    public sealed class DomainSettings
    {
        private const int MaximumPageSize = 128;
        private const int StandardPageLimit = 32;
        private const int ExpandedPageLimit = 1024;
        private const int ExpandedRowLimit = 100000;

        public ReadOnlyCollection<DomainCheck> Checks { get; private set; }
        public int PageSize { get; private set; }
        public int MaximumPages { get; private set; }
        internal int MaximumRows { get; private set; }
        internal ReadOnlyCollection<string> ExplicitFamilies { get; private set; }

        public ReadOnlyCollection<string> GetObjectFamilies()
        {
            return ExplicitFamilies ?? Array.AsReadOnly(new[] { "Users" });
        }

        internal DomainSettings(IDictionary fields)
        {
            PageSize = TakeLimit(fields, "PageSize", MaximumPageSize);
            bool usesExpandedBudget = fields.Contains("MaximumRows");
            MaximumPages = TakeLimit(fields, "MaximumPages", usesExpandedBudget ? ExpandedPageLimit : StandardPageLimit);
            MaximumRows = usesExpandedBudget
                ? TakeLimit(fields, "MaximumRows", ExpandedRowLimit) : PageSize * MaximumPages;
            if (fields.Contains("ObjectFamilies"))
            {
                ExplicitFamilies = TakeFamilies(fields);
                if (MaximumPages < ExplicitFamilies.Count)
                    throw new ArgumentException("MaximumPages must allow an initial request for every selected object family.");
            }

            object input = fields["Checks"];
            if (input == null || (input.GetType() != typeof(object[]) &&
                input.GetType() != typeof(Hashtable[]) && input.GetType() != typeof(OrderedDictionary[])))
                throw new ArgumentException(ExplicitFamilies == null
                    ? "The Domain checks require a native array of two check definitions."
                    : "The selected object families require a native array of check definitions.", "Checks");
            var definitions = (object[])input;
            if (ExplicitFamilies == null && definitions.Length != 2)
                throw new ArgumentException("Select two distinct supported Domain checks.", "Checks");
            if (ExplicitFamilies != null && (definitions.Length < 1 || definitions.Length > 3))
                throw new ArgumentException("Select one to three checks for the requested object families.", "Checks");

            var checks = new List<DomainCheck>(definitions.Length);
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rules = new HashSet<AccountRule>();
            var checkedFamilies = new HashSet<string>(StringComparer.Ordinal);
            foreach (object definition in definitions)
            {
                var check = new DomainCheck(definition, ExplicitFamilies != null);
                if (!ids.Add(check.CheckId) || !rules.Add(check.Rule))
                    throw new ArgumentException("The Domain checks must have distinct check and rule identities.", "Checks");
                checkedFamilies.Add(check.ObjectFamily);
                checks.Add(check);
            }
            if (ExplicitFamilies != null && !checkedFamilies.SetEquals(ExplicitFamilies))
                throw new ArgumentException("The Domain checks must match the selected object families.", "Checks");

            Checks = checks.AsReadOnly();
            fields.Remove("Checks");
        }

        public int GetMaximumRows()
        {
            return MaximumRows;
        }

        internal bool Matches(DomainSettings candidate)
        {
            if (candidate == null || PageSize != candidate.PageSize || MaximumPages != candidate.MaximumPages ||
                MaximumRows != candidate.MaximumRows || Checks.Count != candidate.Checks.Count ||
                (ExplicitFamilies == null) != (candidate.ExplicitFamilies == null))
                return false;
            if (ExplicitFamilies != null && !System.Linq.Enumerable.SequenceEqual(ExplicitFamilies, candidate.ExplicitFamilies))
                return false;
            for (int index = 0; index < Checks.Count; index++)
            {
                if (!Checks[index].Matches(candidate.Checks[index]))
                    return false;
            }
            return true;
        }

        internal static bool IsRequested(object definition)
        {
            if (definition != null && definition.GetType() == typeof(PSObject))
                definition = ((PSObject)definition).ImmediateBaseObject;
            if (definition == null || (definition.GetType() != typeof(Hashtable) &&
                definition.GetType() != typeof(OrderedDictionary)))
                return false;
            foreach (DictionaryEntry entry in (IDictionary)definition)
            {
                if (StringComparer.OrdinalIgnoreCase.Equals(entry.Key as string, "Scope"))
                    return StringComparer.Ordinal.Equals(entry.Value as string, "Domain");
            }
            return false;
        }

        internal static Hashtable Capture(object definition)
        {
            object value = definition != null && definition.GetType() == typeof(PSObject)
                ? ((PSObject)definition).ImmediateBaseObject : definition;
            int maximumFields = 14;
            if (value != null && (value.GetType() == typeof(Hashtable) ||
                value.GetType() == typeof(OrderedDictionary)))
            {
                var source = (IDictionary)value;
                if (source.Count == 15)
                {
                    foreach (DictionaryEntry entry in source)
                    {
                        if (StringComparer.OrdinalIgnoreCase.Equals(entry.Key as string, "ObjectFamilies"))
                            maximumFields = 15;
                    }
                }
            }
            var fields = AssessmentInput.CaptureNativeMap(definition, maximumFields, "Domain profile");
            if (fields.Contains("ObjectFamilies") && fields.Contains("SubjectGuid"))
                throw new ArgumentException("Explicit Domain profiles select object families without a subject GUID.", "SubjectGuid");
            int extraFields = (fields.Contains("MaximumRows") ? 1 : 0) + (fields.Contains("ObjectFamilies") ? 1 : 0);
            if (fields.Count > 13 + extraFields)
                throw new ArgumentException("The Domain profile has too many fields.", "definition");
            foreach (DictionaryEntry field in fields)
            {
                string name = (string)field.Key;
                if (StringComparer.OrdinalIgnoreCase.Equals(name, "Checks") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "PageSize") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "MaximumPages") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "ObjectFamilies") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "MaximumRows"))
                    continue;
                var text = field.Value as string;
                if (text == null || text.Length > 4096)
                    throw new ArgumentException("The Domain profile contains an unsupported field value.", "definition");
            }
            return fields;
        }

        private static ReadOnlyCollection<string> TakeFamilies(IDictionary fields)
        {
            object input = fields["ObjectFamilies"];
            if (input == null || (input.GetType() != typeof(object[]) && input.GetType() != typeof(string[])))
                throw new ArgumentException("ObjectFamilies requires a native array.", "ObjectFamilies");
            var selected = (object[])input;
            if (selected.Length < 1 || selected.Length > 2)
                throw new ArgumentException("Select Users, Computers, or both.", "ObjectFamilies");

            var families = new List<string>(selected.Length);
            foreach (object selection in selected)
            {
                var family = selection as string;
                if ((family != "Users" && family != "Computers") || families.Contains(family))
                    throw new ArgumentException("ObjectFamilies must contain distinct supported family names.", "ObjectFamilies");
                families.Add(family);
            }
            fields.Remove("ObjectFamilies");
            return families.AsReadOnly();
        }

        private static int TakeLimit(IDictionary fields, string name, int maximum)
        {
            object supplied = fields[name];
            if (!(supplied is int) || (int)supplied < 1 || (int)supplied > maximum)
                throw new ArgumentException("Select a positive Domain limit within the supported bound.", name);
            fields.Remove(name);
            return (int)supplied;
        }
    }

    public sealed class DomainBatch
    {
        public int Ordinal { get; private set; }
        public int FirstRowIndex { get; private set; }
        public int RowCount { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }
        public bool ReaderViewVerified { get; private set; }

        internal DomainBatch(int ordinal, int firstRowIndex, UserPage page)
        {
            Ordinal = ordinal;
            FirstRowIndex = firstRowIndex;
            RowCount = page.Rows.Count;
            ObservedAt = page.ObservedAt;
            ReaderViewVerified = page.ReaderViewVerified;
        }
    }

    public sealed class DomainFamilyEvidence
    {
        public string ObjectFamily { get; private set; }
        public int ProviderPageCalls { get; private set; }
        public int AcceptedBatchCount { get; private set; }
        public int ObservedRowCount { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }
        public bool ReaderViewVerified { get; private set; }
        public bool TerminalPage { get; private set; }
        public string Coverage { get { return Reason == null ? "Complete" : "Limited"; } }
        public string Reason { get; private set; }
        internal int FirstRowIndex { get; private set; }

        internal DomainFamilyEvidence(string family, int firstRowIndex, int rows, int calls, int batches,
            DateTimeOffset? observedAt, string reason, bool readerViewVerified, bool terminalPage)
        {
            ObjectFamily = family;
            FirstRowIndex = firstRowIndex;
            ObservedRowCount = rows;
            ProviderPageCalls = calls;
            AcceptedBatchCount = batches;
            ObservedAt = observedAt;
            Reason = reason;
            ReaderViewVerified = readerViewVerified;
            TerminalPage = terminalPage;
        }

        internal DomainFamilyEvidence WithIdentityConflict()
        {
            if (Reason != null)
                return this;
            return new DomainFamilyEvidence(ObjectFamily, FirstRowIndex, ObservedRowCount, ProviderPageCalls,
                AcceptedBatchCount, ObservedAt, "SubjectIdentityAmbiguous", ReaderViewVerified, TerminalPage);
        }
    }

    public sealed class DomainCollection
    {
        public Guid RunId { get; private set; }
        public Guid CollectionId { get; private set; }
        public int ProviderPageCalls { get; private set; }
        public ReadOnlyCollection<DomainBatch> Batches { get; private set; }
        public int AcceptedBatchCount { get { return Batches.Count; } }
        public int ObservedRowCount { get { return Rows.Count; } }
        public DateTimeOffset? ObservedAt { get; private set; }
        public string Coverage { get { return Reason == null ? "Complete" : "Limited"; } }
        public string Reason { get; private set; }

        internal ReadOnlyCollection<DomainRow> Rows { get; private set; }
        internal bool ReaderViewVerified { get; private set; }
        internal bool TerminalPage { get; private set; }
        internal HashSet<Guid> AmbiguousSubjects { get; private set; }
        private ReadOnlyCollection<DomainFamilyEvidence> Families { get; set; }

        public ReadOnlyCollection<DomainFamilyEvidence> GetFamilyEvidence()
        {
            return Families;
        }

        private DomainCollection(Guid runId, List<DomainRow> rows, List<DomainBatch> batches,
            List<DomainFamilyEvidence> families, HashSet<Guid> ambiguousSubjects = null)
        {
            RunId = runId;
            CollectionId = Guid.NewGuid();
            Batches = batches.AsReadOnly();
            Rows = rows.AsReadOnly();
            Families = families.AsReadOnly();
            AmbiguousSubjects = ambiguousSubjects;
            ReaderViewVerified = batches.Count != 0;
            TerminalPage = true;
            foreach (var family in families)
            {
                ProviderPageCalls += family.ProviderPageCalls;
                Reason = Reason ?? family.Reason;
                if (family.ObservedAt.HasValue && (!ObservedAt.HasValue || family.ObservedAt.Value > ObservedAt.Value))
                    ObservedAt = family.ObservedAt;
                if (family.AcceptedBatchCount != 0 && !family.ReaderViewVerified)
                    ReaderViewVerified = false;
                if (!family.TerminalPage)
                    TerminalPage = false;
            }
        }

        internal static DomainCollection Capture(Plan plan, object credential,
            Func<DirectoryRequest, object, UserPage> readPage, DirectoryIdentity identity,
            bool sourceMatches, ScanOperation execution)
        {
            var rows = new List<DomainRow>();
            var batches = new List<DomainBatch>();
            var families = new List<DomainFamilyEvidence>();
            var runId = execution == null ? Guid.NewGuid() : execution.Id;
            var requested = plan.Domain;
            var selectedFamilies = requested.GetObjectFamilies();
            if (!sourceMatches)
            {
                string reason = identity == null || !identity.Available
                    ? "DirectoryIdentityUnavailable" : "DirectoryIdentityMismatch";
                foreach (string family in selectedFamilies)
                    families.Add(new DomainFamilyEvidence(family, 0, 0, 0, 0, null, reason, false, false));
                return new DomainCollection(runId, rows, batches, families);
            }

            int pagesRemaining = requested.MaximumPages;
            var requests = plan.DomainRequests;
            for (int index = 0; index < requests.Count; index++)
            {
                // A populated first family cannot consume the remaining families' first request.
                int pageLimit = pagesRemaining - (requests.Count - index - 1);
                var family = CaptureFamily(selectedFamilies[index], requests[index], requested, pageLimit, credential,
                    readPage, rows, batches, execution);
                families.Add(family);
                pagesRemaining -= family.ProviderPageCalls;
            }
            var ambiguousSubjects = requested.ExplicitFamilies == null
                ? null : MarkAmbiguousFamilies(rows, families);
            return new DomainCollection(runId, rows, batches, families, ambiguousSubjects);
        }

        private static DomainFamilyEvidence CaptureFamily(string family, DirectoryRequest issuedRequest,
            DomainSettings requested, int pageLimit, object credential, Func<DirectoryRequest, object, UserPage> readPage,
            List<DomainRow> rows, List<DomainBatch> batches, ScanOperation execution)
        {
            int firstRow = rows.Count;
            int firstBatch = batches.Count;
            var seenTokens = new HashSet<string>(StringComparer.Ordinal);
            int calls = 0;
            DateTimeOffset? observedAt = null;
            bool readerViewVerified = false;
            bool terminalPage = false;
            string reason = "PageBudgetExhausted";
            string token = null;
            while (calls < pageLimit)
            {
                if (execution != null)
                    execution.BeforeDirectoryRead();

                var request = issuedRequest.ForContinuation(token);
                var page = readPage(request, credential);
                calls++;
                reason = ValidatePage(page, request, observedAt, seenTokens);
                if (reason != null)
                    break;

                // Accept a whole bound page or retain only the previously admitted batches.
                if (page.Rows.Count > requested.MaximumRows - rows.Count)
                {
                    reason = "RowBudgetExhausted";
                    break;
                }
                if (requested.ExplicitFamilies != null && !MatchesFamily(page, family, request.SearchBase))
                {
                    reason = "DomainFamilyEvidenceUnverified";
                    break;
                }

                readerViewVerified = page.ReaderViewVerified && (batches.Count == firstBatch || readerViewVerified);
                batches.Add(new DomainBatch(batches.Count + 1, rows.Count, page));
                foreach (var row in page.Rows)
                    rows.Add(new DomainRow(row, page.ReaderViewVerified));
                observedAt = page.ObservedAt;

                if (page.Terminal)
                {
                    terminalPage = true;
                    if (!readerViewVerified)
                        reason = "ReaderViewUnverified";
                    else if (rows.Count == firstRow)
                        reason = "NoSubjectsObserved";
                    break;
                }
                token = page.NextToken;
                reason = "PageBudgetExhausted";
            }
            return new DomainFamilyEvidence(family, firstRow, rows.Count - firstRow, calls,
                batches.Count - firstBatch, observedAt, reason, readerViewVerified, terminalPage);
        }

        private static bool MatchesFamily(UserPage page, string family, string namingContext)
        {
            foreach (var row in page.Rows)
            {
                if (row == null || !row.ObjectGuid.HasValue ||
                    !DirectoryName.IsDomainAccount(row.DistinguishedName, namingContext) ||
                    AccountSettingEvaluator.ContainsClass(row, "contact"))
                    return false;
                bool computer = AccountSettingEvaluator.ContainsClass(row, "computer");
                if (family == "Computers")
                {
                    if (!computer || !DirectoryName.IsComputerCategory(row.ObjectCategory))
                        return false;
                }
                else if (computer || !AccountSettingEvaluator.ContainsClass(row, "user") ||
                    !DirectoryName.IsPersonCategory(row.ObjectCategory))
                    return false;
            }
            return true;
        }

        private static HashSet<Guid> MarkAmbiguousFamilies(List<DomainRow> rows, List<DomainFamilyEvidence> families)
        {
            var seen = new Dictionary<Guid, int>();
            var ambiguousSubjects = new HashSet<Guid>();
            var ambiguousFamilies = new bool[families.Count];
            for (int index = 0; index < families.Count; index++)
            {
                var family = families[index];
                int end = family.FirstRowIndex + family.ObservedRowCount;
                for (int row = family.FirstRowIndex; row < end; row++)
                {
                    Guid subject = rows[row].Record.ObjectGuid.Value;
                    int previousFamily;
                    if (seen.TryGetValue(subject, out previousFamily))
                    {
                        ambiguousSubjects.Add(subject);
                        ambiguousFamilies[previousFamily] = true;
                        ambiguousFamilies[index] = true;
                    }
                    else
                        seen.Add(subject, index);
                }
            }
            for (int index = 0; index < families.Count; index++)
            {
                if (ambiguousFamilies[index])
                    families[index] = families[index].WithIdentityConflict();
            }
            return ambiguousSubjects;
        }

        private static string ValidatePage(UserPage page, DirectoryRequest request, DateTimeOffset? prior,
            HashSet<string> seenTokens)
        {
            if (page == null)
                return "DirectoryReadUnavailable";
            if (!ReferenceEquals(page.DomainRequest, request))
                return "DirectoryPageBindingMismatch";
            if (page.DomainPageRefusal != null)
                return page.DomainPageRefusal;
            if (!page.Available)
                return page.Denied ? "DirectoryReadDenied" : "DirectoryReadUnavailable";
            if (page.ObservedAt == DateTimeOffset.MinValue || (prior.HasValue && page.ObservedAt < prior.Value))
                return "ObservationTimeUnverified";
            if (page.Terminal)
                return null;
            if (!seenTokens.Add(page.NextToken))
                return "PageContinuationRepeated";
            return null;
        }
    }

    internal sealed class DomainRow
    {
        internal DomainRow(UserRecord row, bool readerViewVerified)
        {
            Record = row;
            ReaderViewVerified = readerViewVerified;
        }

        internal UserRecord Record { get; private set; }
        internal bool ReaderViewVerified { get; private set; }
    }

    public sealed class DomainCheckResult
    {
        public string CheckId { get; private set; }
        public string RuleId { get; private set; }
        public ReadOnlyCollection<AccountResult> Results { get; private set; }

        internal DomainCheckResult(DomainCheck check, List<AccountResult> results)
        {
            CheckId = check.CheckId;
            RuleId = check.RuleId;
            Results = results.AsReadOnly();
        }
    }

    public sealed class DomainEvaluation
    {
        public Guid EvaluationId { get; private set; }
        public DomainCollection Collection { get; private set; }
        public string Status { get; private set; }
        public ReadOnlyCollection<DomainCheckResult> Checks { get; private set; }
        internal ReadOnlyCollection<DomainGuidance> Guidance { get; private set; }

        private DomainEvaluation(DomainCollection collection, string status, List<DomainCheckResult> checks,
            List<DomainGuidance> guidance)
        {
            Collection = collection;
            Status = status;
            Checks = checks.AsReadOnly();
            Guidance = guidance.AsReadOnly();
            EvaluationId = Guid.NewGuid();
        }

        internal static ScanResult Evaluate(Plan plan, DomainCollection collection, AccountSettingEvaluator evaluator)
        {
            var duplicates = collection.AmbiguousSubjects;
            if (duplicates == null)
            {
                var seen = new HashSet<Guid>();
                duplicates = new HashSet<Guid>();
                foreach (var item in collection.Rows)
                {
                    Guid? subject = item.Record == null ? null : item.Record.ObjectGuid;
                    if (subject.HasValue && !seen.Add(subject.Value))
                        duplicates.Add(subject.Value);
                }
            }

            bool limited = collection.Coverage != "Complete";
            var checks = new List<DomainCheckResult>(plan.Domain.Checks.Count);
            var guidance = new List<DomainGuidance>();
            if (collection.Reason != null)
                guidance.Add(new DomainGuidance(collection.Reason));

            foreach (var check in plan.Domain.Checks)
            {
                var family = System.Linq.Enumerable.First(collection.GetFamilyEvidence(),
                    candidate => candidate.ObjectFamily == check.ObjectFamily);
                var decisions = new List<AccountResult>(family.ObservedRowCount);
                for (int index = family.FirstRowIndex; index < family.FirstRowIndex + family.ObservedRowCount; index++)
                {
                    var item = collection.Rows[index];
                    Guid? subject = item.Record == null ? null : item.Record.ObjectGuid;
                    var decision = subject.HasValue && duplicates.Contains(subject.Value)
                        ? new AccountResult("Unknown", "SubjectIdentityAmbiguous", subject)
                        : evaluator.EvaluateDomainAccount(plan.Profile, check, item.Record,
                            item.ReaderViewVerified, family.Coverage == "Complete");
                    decisions.Add(decision);
                    if (decision.Outcome == "Unknown")
                    {
                        limited = true;
                        guidance.Add(new DomainGuidance(decision.Reason, check.CheckId, decisions.Count, decision.ObjectGuid));
                    }
                }
                checks.Add(new DomainCheckResult(check, decisions));
            }
            return new ScanResult(plan, new DomainEvaluation(collection, limited ? "Limited" : "Complete", checks, guidance));
        }
    }

    public sealed class DomainReport
    {
        public string ScopeId { get; private set; }
        public string NamingContext { get; private set; }
        public DomainEvaluation Evaluation { get; private set; }

        internal DomainReport(ScanResult scan)
        {
            ScopeId = scan.Plan.Profile.ScopeId;
            NamingContext = scan.Plan.Profile.NamingContext;
            Evaluation = scan.Domain;
        }

        public ReadOnlyCollection<DomainGuidance> GetGuidance()
        {
            return Evaluation.Guidance;
        }
    }

    public sealed class DomainGuidance
    {
        public string Reason { get; private set; }
        public string CheckId { get; private set; }
        public int? RowOrdinal { get; private set; }
        public Guid? ObjectGuid { get; private set; }
        public string NextSafeObservation { get; private set; }

        internal DomainGuidance(string reason, string checkId = null, int? rowOrdinal = null, Guid? objectGuid = null)
        {
            // Show only recognized reasons. Future providers may supply details that do not belong in a report.
            var next = DescribeNextObservation(reason);
            Reason = next == null ? "EvidenceQualificationRequired" : reason;
            CheckId = checkId;
            RowOrdinal = rowOrdinal;
            ObjectGuid = objectGuid;
            NextSafeObservation = next ?? "Identify the missing evidence qualification within the approved scope.";
        }

        private static string DescribeNextObservation(string reason)
        {
            switch (reason)
            {
                case "DirectoryIdentityUnavailable":
                    return "Establish the identity of the approved directory source before requesting another observation.";
                case "DirectoryIdentityMismatch":
                    return "Confirm that the configured source is the approved directory before requesting another observation.";
                case "DirectoryReadDenied":
                    return "Confirm authorized read access for the existing scope and reader before requesting another observation.";
                case "DirectoryReadUnavailable":
                    return "Verify availability of the approved source and bounded page provider.";
                case "DirectoryPageBindingMismatch":
                    return "Verify that the provider binds each page to its active approved request.";
                case "DomainFamilyEvidenceUnverified":
                    return "Confirm the returned object family, identity and location before accepting this page.";
                case "ObservationTimeUnverified":
                    return "Verify the observation times and order of the directory pages.";
                case "PageBudgetExhausted":
                    return "Review whether an independently approved page budget can cover the same scope.";
                case "RowBudgetExhausted":
                    return "Review whether an independently approved row budget can cover the same scope.";
                case "PageLimitExceeded":
                    return "Qualify provider replies within the approved rows-per-page limit.";
                case "PageContinuationInvalid":
                case "PageContinuationRepeated":
                case "PageContinuationUnavailable":
                    return "Verify bounded page continuation with the approved provider.";
                case "ReaderViewUnverified":
                    return "Establish the approved reader's visibility before treating the observed scope as covered.";
                case "NoSubjectsObserved":
                    return "Confirm population coverage for the approved selector before concluding that no subjects match.";
                case "SubjectIdentityAmbiguous":
                case "SubjectIdentityUnverified":
                    return "Verify the subject's unique directory identity within the approved scope.";
                case "SubjectKindUnverified":
                case "SubjectOutOfScope":
                case "SubjectOutOfSelector":
                    return "Verify that the returned object matches the approved user scope and selector.";
                case "UserAccountControlInvalid":
                case "UserAccountControlMissing":
                    return "Obtain a usable account-control fact for the same subject and approved reader view.";
                case "PageIncomplete":
                    return "Establish terminal coverage for the same approved scope before drawing an absence conclusion.";
                default:
                    return null;
            }
        }
    }
}
