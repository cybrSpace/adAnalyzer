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

        internal DomainCheck(object definition)
        {
            var fields = AssessmentInput.CaptureNativeMap(definition, 3, "domain check");
            CheckId = Profile.TakeText(fields, "CheckId");
            if (CheckId.Length > 128)
                throw new ArgumentException("The Domain check ID exceeds its bound.", "Checks");
            Rule = AccountRule.Select(Profile.TakeText(fields, "RuleId"));

            if (!Rule.IsPasswordNeverExpires && Rule.RuleId != "ACCOUNT.PASSWORD_NOT_REQUIRED")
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

        internal DomainSettings(IDictionary fields)
        {
            PageSize = TakeLimit(fields, "PageSize", MaximumPageSize);
            bool usesExpandedBudget = fields.Contains("MaximumRows");
            MaximumPages = TakeLimit(fields, "MaximumPages", usesExpandedBudget ? ExpandedPageLimit : StandardPageLimit);
            MaximumRows = usesExpandedBudget
                ? TakeLimit(fields, "MaximumRows", ExpandedRowLimit) : PageSize * MaximumPages;

            object input = fields["Checks"];
            if (input == null || (input.GetType() != typeof(object[]) &&
                input.GetType() != typeof(Hashtable[]) && input.GetType() != typeof(OrderedDictionary[])))
                throw new ArgumentException("The Domain checks require a native array of two check definitions.", "Checks");
            var definitions = (object[])input;
            if (definitions.Length != 2)
                throw new ArgumentException("Select two distinct supported Domain checks.", "Checks");

            var first = new DomainCheck(definitions[0]);
            var second = new DomainCheck(definitions[1]);
            if (first.Rule == second.Rule || StringComparer.OrdinalIgnoreCase.Equals(first.CheckId, second.CheckId))
                throw new ArgumentException("The Domain checks must have distinct check and rule identities.", "Checks");

            Checks = Array.AsReadOnly(new[] { first, second });
            fields.Remove("Checks");
        }

        public int GetMaximumRows()
        {
            return MaximumRows;
        }

        internal bool Matches(DomainSettings candidate)
        {
            return candidate != null && PageSize == candidate.PageSize && MaximumPages == candidate.MaximumPages &&
                MaximumRows == candidate.MaximumRows && Checks[0].Matches(candidate.Checks[0]) &&
                Checks[1].Matches(candidate.Checks[1]);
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
            var fields = AssessmentInput.CaptureNativeMap(definition, 14, "Domain profile");
            if (fields.Count > 13 && !fields.Contains("MaximumRows"))
                throw new ArgumentException("The Domain profile has too many fields.", "definition");
            foreach (DictionaryEntry field in fields)
            {
                string name = (string)field.Key;
                if (StringComparer.OrdinalIgnoreCase.Equals(name, "Checks") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "PageSize") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "MaximumPages") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "MaximumRows"))
                    continue;
                var value = field.Value as string;
                if (value == null || value.Length > 4096)
                    throw new ArgumentException("The Domain profile contains an unsupported field value.", "definition");
            }
            return fields;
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

        private DomainCollection(Guid runId, List<DomainRow> rows, int calls, List<DomainBatch> batches, string reason,
            bool readerViewVerified = false, bool terminalPage = false)
        {
            RunId = runId;
            CollectionId = Guid.NewGuid();
            ProviderPageCalls = calls;
            Batches = batches.AsReadOnly();
            if (batches.Count != 0)
                ObservedAt = batches[batches.Count - 1].ObservedAt;
            Rows = rows.AsReadOnly();
            Reason = reason;
            ReaderViewVerified = readerViewVerified;
            TerminalPage = terminalPage;
        }

        internal static DomainCollection Capture(Plan plan, object credential,
            Func<DirectoryRequest, object, UserPage> readPage, DirectoryIdentity identity,
            bool sourceMatches, ScanOperation execution)
        {
            var rows = new List<DomainRow>();
            var batches = new List<DomainBatch>();
            var runId = execution == null ? Guid.NewGuid() : execution.Id;
            if (!sourceMatches)
            {
                string reason = identity == null || !identity.Available
                    ? "DirectoryIdentityUnavailable" : "DirectoryIdentityMismatch";
                return new DomainCollection(runId, rows, 0, batches, reason);
            }

            var requested = plan.Domain;
            var seenTokens = new HashSet<string>(StringComparer.Ordinal);
            int calls = 0;
            DateTimeOffset? observedAt = null;
            bool readerViewVerified = false;
            string token = null;
            while (calls < requested.MaximumPages)
            {
                if (execution != null)
                    execution.BeforeDirectoryRead();

                var request = plan.UserRequest.ForContinuation(token);
                var page = readPage(request, credential);
                calls++;
                string refusal = ValidatePage(page, request, observedAt, seenTokens);
                if (refusal != null)
                    return new DomainCollection(runId, rows, calls, batches, refusal, readerViewVerified);

                // Accept a whole bound page or retain only the previously admitted batches.
                if (page.Rows.Count > requested.MaximumRows - rows.Count)
                    return new DomainCollection(runId, rows, calls, batches, "RowBudgetExhausted", readerViewVerified);

                readerViewVerified = page.ReaderViewVerified && (batches.Count == 0 || readerViewVerified);
                batches.Add(new DomainBatch(batches.Count + 1, rows.Count, page));
                foreach (var row in page.Rows)
                    rows.Add(new DomainRow(row, page.ReaderViewVerified));
                observedAt = page.ObservedAt;

                if (page.Terminal)
                {
                    string limitation = null;
                    if (!readerViewVerified)
                        limitation = "ReaderViewUnverified";
                    else if (rows.Count == 0)
                        limitation = "NoSubjectsObserved";
                    return new DomainCollection(runId, rows, calls, batches, limitation,
                        readerViewVerified, terminalPage: true);
                }
                token = page.NextToken;
            }
            return new DomainCollection(runId, rows, calls, batches, "PageBudgetExhausted", readerViewVerified);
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
            var seen = new HashSet<Guid>();
            var duplicates = new HashSet<Guid>();
            foreach (var item in collection.Rows)
            {
                Guid? subject = item.Record == null ? null : item.Record.ObjectGuid;
                if (subject.HasValue && !seen.Add(subject.Value))
                    duplicates.Add(subject.Value);
            }

            bool limited = collection.Coverage != "Complete";
            var checks = new List<DomainCheckResult>(plan.Domain.Checks.Count);
            var guidance = new List<DomainGuidance>();
            if (collection.Reason != null)
                guidance.Add(new DomainGuidance(collection.Reason));

            foreach (var check in plan.Domain.Checks)
            {
                var decisions = new List<AccountResult>(collection.Rows.Count);
                foreach (var item in collection.Rows)
                {
                    Guid? subject = item.Record == null ? null : item.Record.ObjectGuid;
                    var decision = subject.HasValue && duplicates.Contains(subject.Value)
                        ? new AccountResult("Unknown", "SubjectIdentityAmbiguous", subject)
                        : evaluator.EvaluateDomainAccount(plan.Profile, check, item.Record,
                            item.ReaderViewVerified, collection.Reason == null);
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
