using System;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.IO;
using System.Linq;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Text;
using System.Threading;

namespace ADAnalyzer.Assessment
{
    // Only the package fixture compiles this source. No connection or directory credential is created.
    public static class DomainPagingCases
    {
        private const string Host = "dc.domain.fixture.invalid";
        private const string Context = "DC=domain,DC=fixture,DC=invalid";
        private const string Policies = "CN=Policies,CN=System," + Context;
        private const string Policy = "{492952b8-bf07-4fc5-a8ba-1f71b40e4281}";
        private const string AccountFields = "objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName";
        private const string Users = "(&(objectClass=user)(objectCategory=person))";
        private const string Groups = "(&(objectClass=group)(objectCategory=group))";
        private const string Computers = "(&(objectClass=computer)(objectCategory=computer))";
        private const string Gpos = "(objectClass=groupPolicyContainer)";
        private static readonly byte[] Empty = new byte[0];
        private static readonly byte[] Cookie = { 0, 128, 255, 1 };
        private static readonly Guid Subject = new Guid("12345678-4321-4321-9012-123456789abc");

        public static Assembly Protocols()
        {
            return typeof(PageResultRequestControl).Assembly;
        }

        private static void Require(bool condition, string reason)
        {
            if (!condition)
                throw new InvalidOperationException(reason);
        }

        private const string Reviewed = "OU=Reviewed," + Context;
        private const string Reader = "reader@domain.fixture.invalid";
        private static readonly Guid Peer = new Guid("22345678-4321-4321-9012-123456789abc");
        private static readonly Guid Substitute = new Guid("32345678-4321-4321-9012-123456789abc");
        private static ReviewedSession population;
        private static int otherAttempts;

        public static void RefuseAlternate()
        {
            Interlocked.Increment(ref otherAttempts);
            throw new InvalidOperationException("The population fixture refused an alternate provider.");
        }

        public static void ConfirmAlternateGuard()
        {
            Require(Interlocked.Exchange(ref otherAttempts, 0) == 1, "The alternate provider guard was not exercised.");
        }

        public static void PreparePopulation(string scenario)
        {
            Require(population == null && otherAttempts == 0, "A previous provider was not released.");
            population = new ReviewedSession(scenario);
        }

        public static void VerifyPopulationReads(bool worker)
        {
            population.Closed(worker);
            population = null;
        }

        public static void ConfigureOriginal(AccountOriginSelection original)
        {
            ConfigureOriginal(original, null);
        }

        public static void ConfigureOriginal(AccountOriginSelection original, PopulationApproval revoke)
        {
            population.Original = original;
            population.Revoke = revoke;
        }

        public static void AssertPopulationIdle()
        {
            population.AssertIdle();
            Require(otherAttempts == 0, "Linked Plan touched an unrelated provider.");
        }

        public static void VerifyRevokedWorker()
        {
            population.Revoked();
            population = null;
        }

        public static void VerifyNoPopulationReads()
        {
            population.AssertIdle();
            Require(otherAttempts == 0, "A refused request tried an alternate provider.");
            population = null;
        }

        public static object OpenPopulation(string identity)
        {
            if (population == null || identity != Reader)
            {
                Interlocked.Increment(ref otherAttempts);
                throw new InvalidOperationException("The worker did not select the approved reader.");
            }
            population.OpenWorker();
            if (population.Scenario == "AllowedDenied")
                return System.Management.Automation.PSObject.AsPSObject(population);
            return population;
        }

        public static void VerifyPopulationPlan(Plan plan)
        {
            population.AssertIdle();
            var settings = plan.GetDomainSettings();
            Require(plan.Profile.NamingContext == Context && plan.GetDomainRequests().Count == 1 &&
                plan.IdentityRequest.Operation == "ReadDomainDirectoryIdentity" &&
                string.Join("|", plan.IdentityRequest.Properties) == "dnsHostName|defaultNamingContext" &&
                settings.GetObjectFamilies().Single() == "Users" && settings.Checks.Single().CheckId == "expiry" &&
                settings.GetLimits().MaximumProviderAttempts == 3 && otherAttempts == 0,
                "Planning changed the approved population or contacted an unrelated provider.");
            RequirePopulationRequest(plan.UserRequest, null);
        }

        private static void RequirePopulationRequest(DirectoryRequest request, string continuation)
        {
            Require(request.Operation == "ReadDomainUserPage" && request.DirectoryAuthority == "approved-domain" &&
                request.SourceId == "directory" && request.Server == Host && request.ReaderIdentity == Reader &&
                request.ReaderViewId == "inventory" && request.ScopeId == "domain" && request.SearchBase == Reviewed &&
                request.SearchScope == "OneLevel" && request.PopulationFilter == Users && request.PageSize == 1 &&
                string.Join("|", request.Properties) == AccountFields && request.ContinuationToken == continuation,
                "The selected population request changed scope, context, fields or continuation.");
        }

        // This session supplies raw wire values. Visibility comes from an independent, pre-read grant.
        private sealed class ReviewedSession : PopulationSession
        {
            internal readonly string Scenario;
            internal AccountOriginSelection Original;
            internal PopulationApproval Revoke;
            private FileStream heldOriginal;
            private FileStream heldOrigin;
            private readonly Guid caller = Runspace.DefaultRunspace.InstanceId;
            private Guid worker;
            private int opens;
            private int searches;
            private int grants;
            private int closes;

            internal ReviewedSession(string scenario)
            {
                Scenario = scenario;
            }

            internal override string Server { get { return Host; } }
            internal override string ReaderIdentity { get { return Reader; } }

            internal void AssertIdle()
            {
                Require(opens == 0 && searches == 0 && grants == 0 && closes == 0, "Plan contacted the provider.");
            }

            internal void OpenWorker()
            {
                worker = Runspace.DefaultRunspace.InstanceId;
                Require(++opens == 1 && worker != caller && worker != Guid.Empty, "Expected one fresh scan worker.");
                if (Revoke != null && Scenario != "LinkedRevokeLate")
                    Revoke.Revoke();
                if (Scenario == "LinkedReplace")
                {
                    File.WriteAllText(Original.ArtifactPath, "replaced");
                    File.WriteAllText(Original.OriginPath, "replaced");
                    heldOriginal = File.Open(Original.ArtifactPath, FileMode.Open, FileAccess.Read, FileShare.None);
                    try
                    {
                        heldOrigin = File.Open(Original.OriginPath, FileMode.Open, FileAccess.Read, FileShare.None);
                    }
                    catch
                    {
                        heldOriginal.Dispose();
                        throw;
                    }
                }
            }

            internal void Revoked()
            {
                Require(opens == 1 && searches == 0 && grants == 0 && closes == 1 && otherAttempts == 0,
                    "The worker failed to revalidate after opening, before the first provider send.");
            }

            private void RequireOwner()
            {
                Require(closes == 0 && Runspace.DefaultRunspace.InstanceId == (opens == 0 ? caller : worker),
                    "A population request escaped its owning runspace.");
            }

            internal override PopulationVisibility Visibility(DirectoryRequest request)
            {
                RequireOwner();
                Require(++grants == searches && grants <= 2, "Visibility was not sampled before the page send.");
                RequirePopulationRequest(request, grants == 1 ? null : Convert.ToBase64String(Cookie));
                if (Scenario == "Blind")
                    return null;

                // All three identities are visible. Only two belong to the independently sealed population.
                var subjects = Scenario == "WrongSubject" || Scenario == "LinkedHidden"
                    ? new[] { Peer }
                    : new[] { Subject, Peer, Substitute };
                var expected = Scenario == "RosterDrift" && grants == 1
                    ? new[] { Subject, Substitute } : new[] { Subject, Peer };
                var cohort = Scenario == "CohortDrift" && grants == 2 ? "other" : "reviewed";
                var roster = Scenario == "MissingRoster" ? null : new PopulationRoster(cohort, expected);
                expected[0] = Guid.Empty;
                var fields = Scenario == "HiddenField"
                    ? "objectGUID|objectClass|objectCategory|distinguishedName"
                    : AccountFields;
                return new PopulationVisibility(Scenario == "WrongRequest" ? request.ForDispatch() : request,
                    "approved-domain", Host, Context, Scenario == "WrongSource" ? "unapproved" : "directory", "domain", Reviewed,
                    Scenario == "WrongReader" ? "other" : Reader, "inventory", subjects, fields.Split('|'),
                    Scenario != "UnverifiedPopulation" && Scenario != "LinkedOmitted", roster,
                    Scenario == "SelectedGap" ? null :
                    Scenario == "LinkedOtherView" || Scenario == "LinkedStandalone" ? "view-b" : "view-a");
            }

            internal override DomainSearchReply Search(SearchRequest request)
            {
                RequireOwner();
                searches++;
                var fields = string.Join("|", request.Attributes.Cast<string>());
                Require(!request.TypesOnly && request.Aliases == DereferenceAlias.Never, "Invalid LDAP read mode.");
                if (searches == 1)
                {
                    Require(grants == 0 && request.Scope == SearchScope.Base && request.DistinguishedName == "" &&
                        (string)request.Filter == "(objectClass=*)" && request.SizeLimit == 1 &&
                        request.Controls.Count == 0 && fields == "dnsHostName|defaultNamingContext",
                        "The raw bootstrap request changed.");
                    var entry = new[] { Text("dnsHostName", Host), Text("defaultNamingContext", Context) };
                    return Success(request, new[] { entry });
                }

                Require(searches <= 3 && grants == searches - 1 && request.DistinguishedName == Reviewed &&
                    request.Scope == SearchScope.OneLevel && (string)request.Filter == Users && fields == AccountFields &&
                    request.SizeLimit == 0 && request.Controls.Count == 1, "Unexpected page, retry or targeted read.");
                var page = request.Controls[0] as PageResultRequestControl;
                Require(page != null && page.PageSize == 1 && page.ServerSide && page.IsCritical &&
                    page.Type == "1.2.840.113556.1.4.319" && page.Cookie.SequenceEqual(searches == 2 ? Empty : Cookie),
                    "The provider lost the approved continuation.");
                if (Scenario.StartsWith("Linked", StringComparison.Ordinal))
                    return LinkedPage(request);
                if (searches == 2)
                {
                    var first = Row(Subject, "First", (Scenario == "SetDenied" || Scenario == "SelectedGap" || Scenario == "AllowedDenied") ? "66048" : "512");
                    if (Scenario == "MissingField")
                        first = first.Take(4).ToArray();
                    if (Scenario == "SelectedGap")
                    {
                        var timestamp = DateTimeOffset.UtcNow;
                        return new DomainSearchReply(request, ResultCode.Success, false, new[] { first },
                            new[] { (byte[])Cookie.Clone() }, new ObservationWindow(timestamp, timestamp));
                    }
                    return Success(request, new[] { first }, (byte[])Cookie.Clone());
                }
                if (Scenario == "Omitted" || Scenario == "UnverifiedPopulation")
                    return Success(request, new DirectoryAttribute[0][], Empty);
                if (Scenario == "Complete" || Scenario == "Conflict" || Scenario == "Substituted" ||
                    Scenario == "RosterDrift" || Scenario == "CohortDrift" || Scenario == "MissingRoster")
                {
                    var id = Scenario == "Conflict" ? Subject : Scenario == "Substituted" ? Substitute : Peer;
                    var second = Row(id, "Second", "66048");
                    return Success(request, new[] { second }, Empty);
                }
                return new DomainSearchReply(request, ResultCode.InsufficientAccessRights, false,
                    new DirectoryAttribute[0][], new byte[0][]);
            }

            private DomainSearchReply LinkedPage(SearchRequest request)
            {
                // The peer contradicts the selected flag so a first-row shortcut fails.
                if (searches == 2)
                {
                    var first = Scenario == "LinkedIncompletePeer"
                        ? Row(Subject, "First", "66048")
                        : Row(Peer, "Second", Scenario == "LinkedClear" ? "66048" : "512");
                    return Success(request, new[] { first }, (byte[])Cookie.Clone());
                }
                DirectoryAttribute[] second;
                switch (Scenario)
                {
                    case "LinkedEarlier":
                    case "LinkedOverlap":
                        var original = Original.Finding.OriginalWindow;
                        var start = original.Earliest.AddSeconds(-1);
                        var end = Scenario == "LinkedEarlier" ? start : original.Latest;
                        return new DomainSearchReply(request, ResultCode.Success, false,
                            new[] { Row(Subject, "First", "512") }, new[] { Empty },
                            new ObservationWindow(start, end));
                    case "LinkedDisabled":
                        second = Row(Subject, "First", "514");
                        break;
                    case "LinkedRevokeLate":
                        Revoke.Revoke();
                        second = Row(Subject, "First", "512");
                        break;
                    case "LinkedReplace":
                    case "LinkedOtherView":
                    case "LinkedStandalone":
                    case "LinkedClear":
                    case "LinkedHidden":
                        second = Row(Subject, "First", "512");
                        break;
                    case "LinkedSet":
                        second = Row(Subject, "First", "66048");
                        break;
                    case "LinkedMissing":
                        second = Row(Subject, "First", "512").Take(4).ToArray();
                        break;
                    case "LinkedIncompletePeer":
                        second = Row(Peer, "Second", "512").Take(4).ToArray();
                        break;
                    case "LinkedOmitted":
                    case "LinkedEmpty":
                        return Success(request, new DirectoryAttribute[0][], Empty);
                    case "LinkedDenied":
                        return new DomainSearchReply(request, ResultCode.InsufficientAccessRights, false,
                            new DirectoryAttribute[0][], new byte[0][]);
                    default:
                        throw new InvalidOperationException("Unknown linked raw fixture.");
                }
                return Success(request, new[] { second }, Empty);
            }

            private static DirectoryAttribute[] Row(Guid id, string name, string control)
            {
                return new[] {
                    new DirectoryAttribute("objectGUID", id.ToByteArray()),
                    Text("objectClass", "top", "person", "user"),
                    Text("objectCategory", "Person"),
                    Text("distinguishedName", "CN=" + name + "," + Reviewed),
                    Text("userAccountControl", control)
                };
            }

            public override void Dispose()
            {
                try
                {
                    if (heldOriginal != null)
                        heldOriginal.Dispose();
                }
                finally
                {
                    if (heldOrigin != null)
                        heldOrigin.Dispose();
                }
                closes++;
            }

            internal void Closed(bool usedWorker)
            {
                Require(opens == (usedWorker ? 1 : 0) && searches == 3 && grants == 2 && closes == 1 &&
                    otherAttempts == 0, "Expected one bootstrap, two approved page attempts, no retries and one close.");
            }
        }

        public static ScanResult EvaluatePopulation(Operations assessment, Plan plan, Profile approval)
        {
            var evidence = DomainPaging.Collect(plan, approval, population);
            return assessment.Evaluate(plan, evidence);
        }

        public static void VerifyPopulation(Plan plan, ScanResult scan, bool worker)
        {
            var scenario = population.Scenario;
            var report = Reports.ForDomainScan(scan);
            population.Closed(worker);
            var evaluation = report.Evaluation;
            var collection = evaluation.Collection;
            var family = collection.GetFamilyEvidence().Single();
            var check = evaluation.Checks.Single();
            bool unsealed = scenario == "CohortDrift" || scenario == "MissingRoster" || scenario == "RosterDrift";
            bool pair = scenario == "Complete" || scenario == "Conflict" || scenario == "Substituted" || unsealed;
            bool terminal = pair || scenario == "Omitted" || scenario == "UnverifiedPopulation";
            string limit = scenario == "Complete" ? null :
                scenario == "Conflict" ? "SubjectIdentityAmbiguous" :
                scenario == "Omitted" || scenario == "Substituted" ? "PopulationRosterMismatch" :
                terminal ? "PopulationCoverageUnverified" : "DirectoryReadDenied";
            var status = limit == null ? "Complete" : "Limited";
            Require(ReferenceEquals(scan.Plan, plan) && ReferenceEquals(evaluation, scan.GetDomainEvaluation()) &&
                report.NamingContext == Context && report.ScopeId == "domain" &&
                scan.Status == status && evaluation.Status == status && collection.Coverage == status &&
                collection.Reason == limit && family.Coverage == status && family.Reason == limit &&
                family.TerminalPage == terminal && family.ProviderPageCalls == 2 &&
                family.AcceptedBatchCount == (terminal ? 2 : 1) && family.ObservedRowCount == (pair ? 2 : 1) &&
                collection.GetBudgetUsage().ProviderAttempts == 3 && check.CheckId == "expiry" &&
                check.Results.Count == family.ObservedRowCount, "The report changed population evidence for " + scenario);

            var first = check.Results[0];
            bool set = scenario == "SetDenied" || scenario == "SelectedGap";
            bool qualified = scenario == "ClearDenied" || set || (terminal && scenario != "Conflict");
            string outcome = qualified ? (set ? "Finding" : "ScopedNonfinding") : "Unknown";
            string reason = qualified ? (set ? "PasswordNeverExpiresSet" : "PasswordNeverExpiresClear") :
                scenario == "MissingField" ? "UserAccountControlMissing" :
                scenario == "AllowedDenied" ? "PageIncomplete" :
                scenario == "Conflict" ? "SubjectIdentityAmbiguous" : "ReaderViewUnverified";
            Require(first.ObjectGuid == Subject && first.Outcome == outcome && first.Reason == reason &&
                first.GetObservationId().HasValue == qualified &&
                (qualified ? (scenario == "SelectedGap"
                    ? first.GetObservationWindow().Latest <= collection.Batches[0].ObservedAt
                    : first.GetObservationWindow().Contains(collection.Batches[0].ObservedAt))
                    : first.GetObservationWindow() == null) &&
                (!qualified || (first.Enabled == true && first.PasswordNeverExpires == set &&
                    first.GetObservationId().Value != Guid.Empty &&
                    first.GetObservationId() == collection.Batches[0].GetObservationId(Subject))),
                "The report lost or invented a decisive observation for " + scenario);
            if (scenario == "Omitted" || scenario == "Substituted")
            {
                Require(collection.Batches.All(batch => batch.ReaderViewVerified && !batch.GetObservationId(Peer).HasValue) &&
                    !check.Results.Any(row => row.ObjectGuid == Peer), "The omitted peer acquired evidence.");
            }
            if (scenario == "Complete" || scenario == "Substituted" || unsealed)
            {
                var second = check.Results[1];
                var expected = scenario == "Substituted" ? Substitute : Peer;
                Require(second.ObjectGuid == expected && second.Outcome == "Finding" &&
                    second.Reason == "PasswordNeverExpiresSet" && second.GetObservationId().HasValue &&
                    second.GetObservationId() == collection.Batches[1].GetObservationId(expected) &&
                    second.GetObservationId() != first.GetObservationId(), "Two observed users shared a decision.");
            }
            else if (scenario == "Conflict")
            {
                var second = check.Results[1];
                Require(second.ObjectGuid == Subject && second.Outcome == "Unknown" &&
                    second.Reason == "SubjectIdentityAmbiguous" && !second.GetObservationId().HasValue,
                    "A conflicting identity retained a decisive verdict.");
            }
            population = null;
        }

        private sealed class Session : IDomainPageSession
        {
            private readonly Queue<Func<SearchRequest, DomainSearchReply>> replies =
                new Queue<Func<SearchRequest, DomainSearchReply>>();
            internal int Attempts;
            internal int Disposals;
            internal Action AfterReply;
            internal Action OnDispose;
            public string Server { get; set; }
            public string ReaderIdentity { get; set; }

            internal Session()
            {
                Server = Host;
                ReaderIdentity = "reader@domain.fixture.invalid";
            }

            public DomainSearchReply Search(SearchRequest request)
            {
                Attempts++;
                Require(Disposals == 0 && replies.Count != 0, "Unexpected search, fallback or retry.");
                var reply = replies.Dequeue()(request);
                if (AfterReply != null)
                    AfterReply();
                return reply;
            }

            public void Dispose()
            {
                Disposals++;
                if (OnDispose != null)
                    OnDispose();
            }

            internal void Closed()
            {
                Require(Disposals == 1 && replies.Count == 0, "Wrong session lifetime or missing dispatch.");
            }

            internal void Identity(string host = Host, string namingContext = Context)
            {
                replies.Enqueue(request =>
                {
                    Require(request.Scope == SearchScope.Base && request.DistinguishedName == "" &&
                        (string)request.Filter == "(objectClass=*)" && request.SizeLimit == 1 &&
                        request.Controls.Count == 0 && !request.TypesOnly &&
                        Fields(request) == "dnsHostName|defaultNamingContext", "Unexpected identity lookup.");
                    var entry = new[] { Text("dnsHostName", host), Text("defaultNamingContext", namingContext) };
                    return new DomainSearchReply(request, ResultCode.Success, false, new[] { entry }, new byte[0][]);
                });
            }

            internal void Expect(string filter, byte[] cookie, Func<SearchRequest, DomainSearchReply> reply,
                string accountFields = AccountFields)
            {
                replies.Enqueue(request =>
                {
                    string properties = filter == Groups ? "objectGUID|objectClass|objectCategory|distinguishedName" :
                        filter == Gpos ? "objectGUID|name|objectClass|distinguishedName" : accountFields;
                    Require((string)request.Filter == filter && Fields(request) == properties &&
                        request.DistinguishedName == (filter == Gpos ? Policies : Context) &&
                        request.Scope == (filter == Gpos ? SearchScope.OneLevel : SearchScope.Subtree) &&
                        !request.TypesOnly && request.SizeLimit == 0 && request.Controls.Count == 1,
                        "Changed search scope, fields, selection or page control count.");
                    var control = request.Controls[0] as PageResultRequestControl;
                    Require(control != null && control.PageSize == 128 && control.ServerSide && control.IsCritical &&
                        control.Type == "1.2.840.113556.1.4.319" && control.Cookie.SequenceEqual(cookie),
                        "The selected family did not receive its exact binary continuation.");
                    return reply(request);
                });
            }

            private static string Fields(SearchRequest request)
            {
                return string.Join("|", request.Attributes.Cast<string>());
            }

            internal void Inventory()
            {
                Expect(Groups, Empty, r => Success(r, new[] { ObjectRow(2, "group", "Group") }, Cookie));
                Expect(Groups, Cookie, r => Success(r, new DirectoryAttribute[0][], Empty));
                Expect(Computers, Empty, r => Success(r, new[] { ObjectRow(3, "computer", "Computer") }, Empty));
                Expect(Gpos, Empty, r => Success(r, new[] { ObjectRow(4, "groupPolicyContainer", null) }, Empty));
            }
        }

        private static DirectoryAttribute Text(string name, params string[] values)
        {
            var field = new DirectoryAttribute();
            field.Name = name;
            foreach (var value in values)
                field.Add(Encoding.UTF8.GetBytes(value));
            return field;
        }

        private static DirectoryAttribute[] ObjectRow(int ordinal, string kind = "user", string category = "Person")
        {
            var id = ordinal == 1 ? Subject : new Guid(ordinal, 1, 1, new byte[8]);
            bool policy = kind == "groupPolicyContainer";
            var fields = new List<DirectoryAttribute>();
            fields.Add(new DirectoryAttribute("objectGUID", id.ToByteArray()));
            fields.Add(Text("objectClass", "top", kind));
            fields.Add(Text("distinguishedName", policy ? "CN=" + Policy + "," + Policies : "CN=Object" + ordinal + "," + Context));
            if (policy)
                fields.Add(Text("name", Policy));
            else
                fields.Add(Text("objectCategory", category));
            if (kind == "user" || kind == "computer")
                fields.Add(Text("userAccountControl", kind == "user" ? "66048" : "4098"));
            return fields.ToArray();
        }

        private static DomainSearchReply Success(SearchRequest request, DirectoryAttribute[][] entries, params byte[][] cookies)
        {
            return new DomainSearchReply(request, ResultCode.Success, false, entries, cookies);
        }

        private static DomainReport Run(Operations assessment, Plan plan, Profile approval, Session session)
        {
            var evidence = DomainPaging.Collect(plan, approval, session);
            session.Closed();
            var scan = assessment.Evaluate(plan, evidence);
            var report = Reports.ForDomainScan(scan);
            Require(ReferenceEquals(report.Evaluation, scan.GetDomainEvaluation()) &&
                ReferenceEquals(evidence.GetDomainCollection(), report.Evaluation.Collection) &&
                report.Evaluation.Status == "Limited" && !evidence.ReaderViewVerified &&
                report.GetGroups().Count == 0 && report.GetGpos().Count == 0,
                "The report replaced evidence or treated paging as proof of visibility.");
            return report;
        }

        private static void VerifyPages(Operations assessment, Plan plan, Profile approval)
        {
            var session = new Session();
            session.Identity();
            var firstCookie = (byte[])Cookie.Clone();
            var lastCookie = new byte[3072];
            lastCookie[3071] = 199;
            var first = ObjectRow(1);
            session.Expect(Users, Empty, r => Success(r, new[] { first }, firstCookie));
            session.Expect(Users, Cookie, r =>
            {
                firstCookie[1] = 0;
                first[4].Clear();
                return Success(r, new DirectoryAttribute[0][], lastCookie);
            });
            session.Expect(Users, lastCookie, r => Success(r, new[] { ObjectRow(5).Take(4).ToArray() }, Empty));
            session.Inventory();
            var report = Run(assessment, plan, approval, session);
            var collection = report.Evaluation.Collection;
            var families = collection.GetFamilyEvidence();
            Require(session.Attempts == 8 && collection.AcceptedBatchCount == 7 &&
                collection.ProviderPageCalls == 7 && collection.ObservedRowCount == 5 &&
                families.Select(f => f.ObservedRowCount).SequenceEqual(new[] { 2, 1, 1, 1 }) &&
                families.All(f => f.TerminalPage && !f.ReaderViewVerified && f.Reason == "ReaderViewUnverified"),
                "Short, empty, or inter-family replies lost coverage.");
            var users = report.Evaluation.Checks[0].Results;
            var computer = report.Evaluation.Checks[1].Results[0];
            Require(users.Count == 2 && users[0].ObjectGuid == Subject && users[0].PasswordNeverExpires == true &&
                users[0].Outcome == "Unknown" && users[0].Reason == "ReaderViewUnverified" &&
                users[1].Reason == "UserAccountControlMissing" && users[1].Outcome == "Unknown" &&
                computer.Enabled == false && computer.Outcome == "Unknown", "Raw flags, identity or uncertainty changed.");
            var policy = (GpoRecord)((DomainInventoryRow)collection.Rows[4]).Record;
            Require(policy.PolicyGuid == new Guid(Policy) && policy.ObjectGuid != policy.PolicyGuid,
                "Policy identity was confused with the directory object.");
        }

        private static void VerifyLateFailure(Operations assessment, Plan plan, Profile approval,
            Func<SearchRequest, DomainSearchReply> response, string reason = "DirectoryReadUnavailable")
        {
            var session = new Session();
            session.Identity();
            session.Expect(Users, Empty, r => Success(r, new[] { ObjectRow(1) }, Cookie));
            session.Expect(Users, Cookie, response);
            session.Inventory();
            var report = Run(assessment, plan, approval, session);
            var families = report.Evaluation.Collection.GetFamilyEvidence();
            Require(session.Attempts == 7 && !families[0].TerminalPage && families[0].Reason == reason &&
                families[0].ObservedRowCount == 1 && families[0].AcceptedBatchCount == 1 &&
                families.Skip(1).All(f => f.TerminalPage && f.Reason == "ReaderViewUnverified") &&
                report.Evaluation.Checks[0].Results.Single().Outcome == "Unknown",
                "A refused page lost prior evidence, leaked partial rows, or stopped an independent family.");
        }

        private static void VerifyRefusals(Operations assessment, Plan plan, Profile approved)
        {
            var rows = new[] { ObjectRow(5) };
            VerifyLateFailure(assessment, plan, approved, r => Success(r, rows));
            VerifyLateFailure(assessment, plan, approved, r => Success(r, rows, Empty, Cookie));
            VerifyLateFailure(assessment, plan, approved, r => Success(r, rows, (byte[])null));
            VerifyLateFailure(assessment, plan, approved, r => Success(r, rows, new byte[3073]));
            VerifyLateFailure(assessment, plan, approved, r => Success(r, rows, Cookie), "PageContinuationRepeated");
            VerifyLateFailure(assessment, plan, approved, r => Success(new SearchRequest(), rows, Empty));
            VerifyLateFailure(assessment, plan, approved, r => Success(r, null, Empty));
            VerifyLateFailure(assessment, plan, approved, r => Success(r, new DirectoryAttribute[1][], Empty));
            VerifyLateFailure(assessment, plan, approved, r => Success(r, rows, (byte[][])null));
            VerifyLateFailure(assessment, plan, approved, r => Success(r, new DirectoryAttribute[129][], Empty));
            VerifyLateFailure(assessment, plan, approved, r => new DomainSearchReply(r,
                ResultCode.InsufficientAccessRights, false, rows, new[] { Cookie }), "DirectoryReadDenied");
            VerifyLateFailure(assessment, plan, approved, r => new DomainSearchReply(r,
                ResultCode.SizeLimitExceeded, false, rows, new[] { Empty }));
            VerifyLateFailure(assessment, plan, approved, r => new DomainSearchReply(r,
                ResultCode.Success, true, rows, new[] { Empty }));
            VerifyLateFailure(assessment, plan, approved, r => { throw new TimeoutException("fixture detail"); });

            foreach (var field in new[] {
                Text("userAccountControl", "-1"), Text("userAccountControl", " "), Text("userAccountControl", "4294967296"),
                Text("userAccountControl", "512", "512"), Text("OBJECTGUID", "duplicate"), Text("other", "unapproved"),
                new DirectoryAttribute("userAccountControl", new byte[] { 0xff })
            })
            {
                var malformed = ObjectRow(6);
                malformed[4] = field;
                VerifyLateFailure(assessment, plan, approved, r => Success(r, new[] { ObjectRow(5), malformed }, Empty));
            }
            VerifyLateFailure(assessment, plan, approved, r =>
            {
                r.Filter = "(objectClass=*)";
                return Success(r, rows, Empty);
            });
            VerifyLateFailure(assessment, plan, approved, r =>
            {
                ((PageResultRequestControl)r.Controls[0]).Cookie = Empty;
                return Success(r, rows, Empty);
            });
            foreach (var field in new[] {
                new DirectoryAttribute("objectGUID", "0123456789abcdef"),
                new DirectoryAttribute("objectGUID", new Uri("https://fixture.invalid/"))
            })
            {
                var malformed = ObjectRow(6);
                malformed[0] = field;
                VerifyLateFailure(assessment, plan, approved, r => Success(r, new[] { malformed }, Empty));
            }
            var wrongSize = ObjectRow(6);
            wrongSize[0] = new DirectoryAttribute("objectGUID", new byte[15]);
            VerifyLateFailure(assessment, plan, approved, r => Success(r, new[] { wrongSize }, Empty));
        }

        private static void VerifyBinding(Operations assessment, Plan plan, Profile approved)
        {
            foreach (var session in new[] { new Session { Server = "wrong.invalid" }, new Session { ReaderIdentity = "other" } })
            {
                bool refused = false;
                try
                {
                    DomainPaging.Collect(plan, approved, session);
                }
                catch (ArgumentException)
                {
                    refused = true;
                }
                Require(refused && session.Attempts == 0, "Unapproved endpoint or reader reached I/O.");
                session.Closed();
            }
            foreach (bool wrongHost in new[] { true, false })
            {
                var session = new Session();
                session.Identity(wrongHost ? "wrong.invalid" : Host, wrongHost ? Context : "DC=wrong,DC=invalid");
                var report = Run(assessment, plan, approved, session);
                Require(session.Attempts == 1 && report.Evaluation.Collection.Reason == "DirectoryIdentityMismatch",
                    "Wrong domain identity permitted a page.");
            }

            using (var cancellation = new CancellationTokenSource())
            {
                var cancelled = new Session();
                cancelled.Identity();
                cancelled.Expect(Users, Empty, r =>
                {
                    cancellation.Cancel();
                    return Success(r, new[] { ObjectRow(1) }, Cookie);
                });
                bool stopped = false;
                try
                {
                    DomainPaging.Collect(plan, approved, cancelled, cancellation.Token);
                }
                catch (OperationCanceledException)
                {
                    stopped = true;
                }
                cancelled.Closed();
                Require(stopped && cancelled.Attempts == 2, "Cancellation admitted a further request.");
            }
        }

        private static void VerifyIsolation(Operations assessment, Plan plan, Profile approved)
        {
            var session = new Session();
            var selected = assessment.Plan();
            var field = typeof(DirectoryRequest).GetProperty("PopulationFilter");
            field.SetValue(selected.UserRequest, "(objectClass=*)", null);
            bool refused = false;
            try
            {
                DomainPaging.Collect(selected, approved, session);
            }
            catch (ArgumentException)
            {
                refused = true;
            }
            Require(refused && session.Attempts == 0, "A changed Plan reached the provider.");
            session.Closed();

            using (var shared = new CancellationTokenSource())
            {
                var first = new Session();
                var second = new Session();
                first.Identity("wrong.invalid");
                second.Identity("wrong.invalid");
                var prior = DomainPaging.Collect(plan, approved, first, shared.Token).GetDomainCollection();
                var fresh = DomainPaging.Collect(plan, approved, second, shared.Token).GetDomainCollection();
                first.Closed();
                second.Closed();
                Require(first.Attempts == 1 && second.Attempts == 1 && prior.RunId != Guid.Empty &&
                    fresh.RunId != Guid.Empty && prior.RunId != fresh.RunId && prior.CollectionId != fresh.CollectionId,
                    "Reusing a Plan and cancellation token reused an earlier collection or run.");
            }

            var drift = new Session();
            drift.Identity();
            drift.AfterReply = () => drift.ReaderIdentity = "other";
            var observed = Run(assessment, plan, approved, drift);
            Require(drift.Attempts == 1 && observed.Evaluation.Collection.AcceptedBatchCount == 0,
                "A changed session reached an object search.");

            using (var cancellation = new CancellationTokenSource())
            {
                var closing = new Session();
                closing.Identity("wrong.invalid");
                closing.OnDispose = cancellation.Cancel;
                bool stopped = false;
                try
                {
                    DomainPaging.Collect(plan, approved, closing, cancellation.Token);
                }
                catch (OperationCanceledException)
                {
                    stopped = true;
                }
                closing.Closed();
                Require(stopped, "Evidence escaped cancellation during session closure.");
            }
        }

        private static void VerifyCleanup(Plan plan, Profile approved)
        {
            var session = new Session();
            session.Identity("wrong.invalid");
            session.OnDispose = () => { throw new TimeoutException("private fixture detail"); };
            bool stopped = false;
            try
            {
                DomainPaging.Collect(plan, approved, session);
            }
            catch (InvalidOperationException failure)
            {
                stopped = failure.Message == "Domain session cleanup was not confirmed.";
            }
            Require(stopped && session.Attempts == 1, "Failed cleanup escaped as a usable result.");
            session.Closed();

            using (var cancellation = new CancellationTokenSource())
            {
                var cancelled = new Session();
                cancellation.Cancel();
                cancelled.OnDispose = session.OnDispose;
                bool primary = false;
                try
                {
                    DomainPaging.Collect(plan, approved, cancelled, cancellation.Token);
                }
                catch (OperationCanceledException failure)
                {
                    primary = (string)failure.Data["DomainSessionCleanup"] == "Unconfirmed";
                }
                Require(primary && cancelled.Attempts == 0, "Cleanup masked cancellation or a cancelled lookup ran.");
                cancelled.Closed();
            }
        }

        private static void VerifyDiscovery(Operations assessment, Plan plan, Profile approved)
        {
            var session = new Session();
            session.Identity();
            for (int i = 0; i < 1025; i++)
            {
                int item = i;
                session.Expect(Users, i == 0 ? Empty : BitConverter.GetBytes(i), r =>
                    Success(r, new[] { ObjectRow(1000 + item) },
                        item == 1024 ? Empty : BitConverter.GetBytes(item + 1)));
            }
            session.Inventory();
            var result = Run(assessment, plan, approved, session).Evaluation;
            Require(session.Attempts == 1030 && result.Checks[0].Results.Count == 1025 &&
                result.Collection.GetFamilyEvidence()[0].TerminalPage &&
                result.Checks[0].Results.All(row => row.Outcome == "Unknown"),
                "Dynamic discovery stopped at a guessed population or turned terminal paging into visibility.");
        }

        public static void VerifyLastSet(Operations assessment, Profile approved)
        {
            var plan = assessment.Plan();
            var session = new Session();
            session.Identity();
            var entries = new[] {
                ObjectRow(1).Concat(new[] { Text("pwdLastSet", "0") }).ToArray(),
                ObjectRow(2),
                ObjectRow(3).Concat(new[] { Text("pwdLastSet", "malformed") }).ToArray(),
                ObjectRow(4).Concat(new[] { Text("pwdLastSet", "123") }).ToArray()
            };
            session.Expect(Users, Empty, r => Success(r, entries, Empty), AccountFields + "|pwdLastSet");
            session.Expect(Computers, Empty, r => Success(r, new[] { ObjectRow(5, "computer", "Computer") }, Empty));
            var report = Run(assessment, plan, approved, session);
            var facts = report.Evaluation.Collection.Rows.Cast<DomainAccountRow>()
                .Select(row => row.Account.PasswordLastSet);
            Require(session.Attempts == 3 && facts.SequenceEqual(new[] {
                PasswordLastSetState.Zero, PasswordLastSetState.Missing, PasswordLastSetState.Invalid,
                PasswordLastSetState.Dated, PasswordLastSetState.Missing
            }), "Optional account facts or projection changed.");
            Require(report.Evaluation.Checks[0].Results.All(item => item.Reason == "ReaderViewUnverified") &&
                report.Evaluation.Checks[2].Results.Select(item => item.Reason).SequenceEqual(new[] {
                    "ReaderViewUnverified", "PasswordLastSetMissing", "PasswordLastSetInvalid", "ReaderViewUnverified"
                }), "Optional evidence changed the sibling check or qualified unverified visibility.");
        }

        public static void VerifyUnsupportedMembership(Operations assessment, Profile approved)
        {
            var session = new Session();
            bool refused = false;
            try
            {
                DomainPaging.Collect(assessment.Plan(), approved, session);
            }
            catch (ArgumentException error)
            {
                refused = error.Message.Contains("resolved, scoped group links");
            }
            Require(refused && session.Attempts == 0, "The protocol adapter accepted unresolved membership.");
            session.Closed();
        }

        public static void Verify(Operations assessment, Profile approved, Profile otherView)
        {
            var plan = assessment.Plan();
            Require(plan.GetDomainSettings().UsesAutomaticPaging(), "The fixture requires automatic discovery.");
            var unapproved = new Session();
            bool refused = false;
            try
            {
                DomainPaging.Collect(plan, otherView, unapproved);
            }
            catch (ArgumentException)
            {
                refused = true;
            }
            Require(refused && unapproved.Attempts == 0, "A different authorized reader view was accepted.");
            unapproved.Closed();
            VerifyBinding(assessment, plan, approved);
            VerifyIsolation(assessment, plan, approved);
            VerifyCleanup(plan, approved);
            VerifyDiscovery(assessment, plan, approved);
            VerifyPages(assessment, plan, approved);
            VerifyRefusals(assessment, plan, approved);
            VerifyPages(assessment, plan, approved);
        }
    }
}
