using System;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Threading;

namespace ADAnalyzer.Assessment
{
    // One already-bound session per collection. No default connection or fallback.
    internal interface IDomainPageSession : IDisposable
    {
        string Server { get; }
        string ReaderIdentity { get; }
        DomainSearchReply Search(SearchRequest request);
    }

    // The source, reader and field grant are independent of the search result.
    internal sealed class PopulationVisibility
    {
        private readonly DirectoryRequest request;
        private readonly HashSet<Guid> subjects = new HashSet<Guid>();
        private readonly PopulationRoster roster;
        private readonly string viewEpoch;

        internal PopulationVisibility(DirectoryRequest selected, string authority, string server,
            string context, string source, string scope, string searchBase, string reader, string view,
            Guid[] visibleSubjects, string[] fields, bool fullPopulation, PopulationRoster sealedRoster, string viewEpoch = null)
        {
            if (selected == null || selected.DirectoryAuthority != authority || selected.Server != server ||
                selected.DomainContext != context || selected.SourceId != source || selected.ScopeId != scope ||
                selected.SearchBase != searchBase || selected.ReaderIdentity != reader || selected.ReaderViewId != view ||
                selected.SearchScope != "OneLevel" || selected.Operation != "ReadDomainUserPage" ||
                selected.PopulationFilter != "(&(objectClass=user)(objectCategory=person))" ||
                fields == null || !selected.Properties.SequenceEqual(fields, StringComparer.Ordinal) ||
                visibleSubjects == null || visibleSubjects.Length > PopulationRoster.MaximumSubjects)
                return;

            foreach (var subject in visibleSubjects)
            {
                if (subject == Guid.Empty || !subjects.Add(subject))
                    return;
            }
            request = selected;
            if (!string.IsNullOrWhiteSpace(viewEpoch) && viewEpoch.Length <= 128)
                this.viewEpoch = viewEpoch;
            if (fullPopulation)
                roster = sealedRoster;
        }

        internal void Bind(DirectoryRequest actual, UserPage page, ObservationWindow window, ObservationWindow source)
        {
            if (!ReferenceEquals(actual, request) || window == null || !window.Contains(page.ObservedAt))
                return;
            var observed = new List<UserRecord>();
            bool verified = true;
            foreach (var row in page.Rows)
            {
                if (!row.ObjectGuid.HasValue || !subjects.Contains(row.ObjectGuid.Value))
                    verified = false;
                else if (row.UserAccountControl.HasValue)
                    observed.Add(row);
            }
            page.BindPopulation(verified, new PopulationEvidence(observed, window, source, viewEpoch), verified ? roster : null);
        }
    }

    // A host provides one bound raw session. Request creation, mapping and decisions stay in the engine.
    internal abstract class PopulationSession : PopulationReader, IDomainPageSession
    {
        internal abstract string Server { get; }
        internal abstract string ReaderIdentity { get; }
        internal abstract DomainSearchReply Search(SearchRequest request);
        internal abstract PopulationVisibility Visibility(DirectoryRequest request);
        string IDomainPageSession.Server { get { return Server; } }
        string IDomainPageSession.ReaderIdentity { get { return ReaderIdentity; } }
        DomainSearchReply IDomainPageSession.Search(SearchRequest request) { return Search(request); }

        internal sealed override DirectoryEvidence Read(Plan plan, ScanOperation execution)
        {
            return DomainPaging.Collect(plan, plan.Profile, this, execution: execution);
        }
    }

    internal sealed class DomainSearchReply
    {
        internal readonly SearchRequest Request;
        internal readonly ResultCode Status;
        internal readonly bool HasReferences;
        internal readonly DirectoryAttribute[][] Entries;
        internal readonly byte[][] PageCookies;
        internal readonly ObservationWindow SourceWindow;

        // Preserve each response control. An absent control is different from one empty cookie.
        internal DomainSearchReply(SearchRequest request, ResultCode status, bool hasReferences,
            DirectoryAttribute[][] entries, byte[][] pageCookies, ObservationWindow sourceWindow = null)
        {
            Request = request;
            Status = status;
            HasReferences = hasReferences;
            Entries = entries;
            PageCookies = pageCookies;
            SourceWindow = sourceWindow;
        }
    }

    // Optional adapter. Only the synthetic package fixture currently supplies a session.
    internal sealed class DomainPaging
    {
        private const int MaximumCookieBytes = 3072; // 4096 characters in the existing continuation contract.
        private readonly IDomainPageSession session;
        private readonly CancellationToken cancellation;
        private readonly string server;
        private readonly string readerIdentity;
        private bool lostBinding;
        private readonly ScanOperation operation;

        private DomainPaging(IDomainPageSession session, Profile approval, CancellationToken cancellation,
            ScanOperation operation)
        {
            this.operation = operation;
            this.session = session;
            this.cancellation = cancellation;
            server = approval.Server;
            readerIdentity = approval.ReaderIdentity;
        }

        private bool IsBound()
        {
            if (!StringComparer.OrdinalIgnoreCase.Equals(server, session.Server) ||
                !StringComparer.OrdinalIgnoreCase.Equals(readerIdentity, session.ReaderIdentity))
                lostBinding = true;
            return !lostBinding;
        }

        internal static DirectoryEvidence Collect(Plan plan, Profile approved, IDomainPageSession session,
            CancellationToken cancellation = default(CancellationToken), ScanOperation execution = null)
        {
            if (session == null)
                throw new ArgumentNullException("session");

            DirectoryEvidence evidence;
            Exception primary = null;
            try
            {
                if (plan == null || plan.Owner == null || approved == null || approved.Domain == null)
                    throw new ArgumentException("An approved Domain plan is required.");

                if (approved.Domain.ReadsMembership)
                    throw new ArgumentException("Membership requires a provider of resolved, scoped group links.");

                var bound = new Plan(approved, plan.Owner);
                var reader = new DomainPaging(session, approved, cancellation, execution);
                if (!bound.MatchesDomainIntent(plan) || !reader.IsBound())
                    throw new ArgumentException("The Domain request or reader differs from the approved selection.");

                var collector = new DirectoryCollector(reader.Identity, reader.Accounts,
                    () => DateTimeOffset.UtcNow, reader.Groups, reader.Policies);
                // The caller may reuse its cancellation token. Each collection still owns a new run ID.
                cancellation.ThrowIfCancellationRequested();
                evidence = collector.Collect(bound, session, execution: execution);
            }
            catch (Exception failure)
            {
                primary = failure;
                throw;
            }
            finally
            {
                try
                {
                    session.Dispose();
                }
                catch (Exception)
                {
                    if (primary == null)
                        throw new InvalidOperationException("Domain session cleanup was not confirmed.");
                    primary.Data["DomainSessionCleanup"] = "Unconfirmed";
                }
            }

            cancellation.ThrowIfCancellationRequested();
            return evidence;
        }

        private DomainSearchReply Exchange(SearchRequest search, DirectoryRequest request, out bool denied)
        {
            denied = false;
            if (!IsBound())
                return null;
            cancellation.ThrowIfCancellationRequested();
            DomainSearchReply reply;
            try
            {
                // The session opener and visibility provider can run after admission.
                if (operation != null)
                    operation.RequirePopulationAuthority();
                reply = session.Search(search);
            }
            catch (TimeoutException)
            {
                return null;
            }
            catch (LdapException)
            {
                return null;
            }
            catch (DirectoryOperationException failure)
            {
                denied = failure.Response != null && failure.Response.ResultCode == ResultCode.InsufficientAccessRights;
                return null;
            }

            cancellation.ThrowIfCancellationRequested();
            if (!IsBound() || reply == null || !ReferenceEquals(search, reply.Request) ||
                !search.Attributes.Cast<string>().SequenceEqual(request.Properties, StringComparer.Ordinal) ||
                search.TypesOnly || search.Aliases != DereferenceAlias.Never)
                return null;
            denied = reply.Status == ResultCode.InsufficientAccessRights;
            if (reply.Status != ResultCode.Success || reply.HasReferences ||
                reply.Entries == null || reply.PageCookies == null)
                return null;
            return reply;
        }

        private DirectoryIdentity Identity(DirectoryRequest request, object credential)
        {
            var search = new SearchRequest("", "(objectClass=*)", SearchScope.Base,
                request.Properties.ToArray());
            search.SizeLimit = 1;
            bool denied;
            var reply = Exchange(search, request, out denied);
            if (reply == null || reply.Entries.Length != 1 || reply.PageCookies.Length != 0 ||
                search.Scope != SearchScope.Base || search.DistinguishedName != "" ||
                (search.Filter as string) != "(objectClass=*)" || search.Controls.Count != 0 || search.SizeLimit != 1)
                return null;

            try
            {
                var fields = new Attributes(reply.Entries[0], request);
                return new DirectoryIdentity(fields.Text("dnsHostName"), fields.Text("defaultNamingContext"), true);
            }
            catch (FormatException)
            {
                return null;
            }
        }

        private DomainSearchReply Page(DirectoryRequest request, out bool denied, out string next)
        {
            next = null;
            if (request.SearchScope != "OneLevel" && request.SearchScope != "Subtree")
                throw new InvalidOperationException("The Domain search scope is unsupported.");

            var scope = request.SearchScope == "OneLevel" ? SearchScope.OneLevel : SearchScope.Subtree;
            var search = new SearchRequest(request.SearchBase, request.PopulationFilter, scope,
                request.Properties.ToArray());
            var control = new PageResultRequestControl(request.PageSize);
            control.IsCritical = true;
            control.Cookie = request.ContinuationToken == null
                ? new byte[0] : Convert.FromBase64String(request.ContinuationToken);
            search.Controls.Add(control);

            var reply = Exchange(search, request, out denied);
            if (reply == null || reply.Entries.Length > request.PageSize || reply.PageCookies.Length != 1 ||
                search.Scope != scope || search.DistinguishedName != request.SearchBase ||
                (search.Filter as string) != request.PopulationFilter || search.SizeLimit != 0 ||
                search.Controls.Count != 1 || !ReferenceEquals(control, search.Controls[0]) ||
                !control.IsCritical || !control.ServerSide || control.PageSize != request.PageSize ||
                Convert.ToBase64String(control.Cookie) != (request.ContinuationToken ?? ""))
                return null;

            // The server estimate and the number of entries cannot establish completion.
            var cookie = reply.PageCookies[0];
            if (cookie == null || cookie.Length > MaximumCookieBytes)
                return null;
            if (cookie.Length != 0)
                next = Convert.ToBase64String(cookie);
            return reply;
        }

        private delegate TPage CapturePage<TRow, TPage>(TRow[] rows, bool terminal, bool verified,
            DateTimeOffset observedAt, string next);

        private TPage Read<TRow, TPage>(DirectoryRequest request, Func<Attributes, TRow> decode,
            CapturePage<TRow, TPage> capture, Func<bool, TPage> refuse,
            Action<ObservationWindow> observeSource = null)
        {
            bool denied;
            string next;
            var reply = Page(request, out denied, out next);
            if (reply == null)
                return refuse(denied);

            var rows = new TRow[reply.Entries.Length];
            try
            {
                for (int i = 0; i < rows.Length; i++)
                    rows[i] = decode(new Attributes(reply.Entries[i], request));
            }
            catch (FormatException)
            {
                return refuse(false);
            }

            if (observeSource != null)
                observeSource(reply.SourceWindow);

            // A successful search does not independently establish the reader's visibility.
            return capture(rows, next == null, false, DateTimeOffset.UtcNow, next);
        }

        private UserPage Accounts(DirectoryRequest request, object credential)
        {
            var population = session as PopulationSession;
            var visibility = population != null && request.SearchScope == "OneLevel"
                ? population.Visibility(request) : null;
            ObservationWindow source = null;
            var before = DateTimeOffset.UtcNow;
            var page = Read<UserRecord, UserPage>(request, fields => new UserRecord(
                fields.Identity(), fields.Text("distinguishedName"), fields.Classes(),
                fields.Text("objectCategory"), fields.AccountControl(), fields.LastSet()),
                request.CaptureDomainPage, request.RefuseDomainPage, value => source = value);
            if (visibility != null && page.Available && page.ObservedAt >= before)
                visibility.Bind(request, page, new ObservationWindow(before, page.ObservedAt), source);
            return page;
        }

        private GroupPage Groups(DirectoryRequest request, object credential)
        {
            return Read<GroupRecord, GroupPage>(request, fields => new GroupRecord(
                fields.Identity(), fields.Text("distinguishedName"), fields.Classes(), fields.Text("objectCategory")),
                request.CaptureGroupPage, request.RefuseGroupPage);
        }

        private GpoPage Policies(DirectoryRequest request, object credential)
        {
            return Read<GpoRecord, GpoPage>(request, fields => new GpoRecord(
                fields.Identity(), fields.Text("name"), fields.Text("distinguishedName"), fields.Classes()),
                request.CaptureGpoPage, request.RefuseGpoPage);
        }

        private sealed class Attributes
        {
            private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
            private readonly Dictionary<string, DirectoryAttribute> values =
                new Dictionary<string, DirectoryAttribute>(StringComparer.OrdinalIgnoreCase);

            internal Attributes(DirectoryAttribute[] fields, DirectoryRequest request)
            {
                if (fields == null || fields.Length > request.Properties.Count)
                    throw new FormatException();

                foreach (var field in fields)
                {
                    if (field == null || string.IsNullOrEmpty(field.Name) || field.Name.Length > 64 ||
                        values.ContainsKey(field.Name) ||
                        !request.Properties.Contains(field.Name, StringComparer.OrdinalIgnoreCase))
                        throw new FormatException();
                    values.Add(field.Name, field);
                }
            }

            private byte[][] Bytes(string name, int maximum = 1)
            {
                DirectoryAttribute field;
                if (!values.TryGetValue(name, out field) || field.Count == 0 || field.Count > maximum)
                    throw new FormatException();

                // GetValues can silently encode a text value as a binary identity.
                var raw = new byte[field.Count][];
                int index = 0;
                foreach (object value in field)
                {
                    var bytes = value as byte[];
                    if (bytes == null)
                        throw new FormatException();
                    raw[index++] = bytes;
                }
                return raw;
            }

            internal Guid Identity()
            {
                var bytes = Bytes("objectGUID")[0];
                if (bytes.Length != 16)
                    throw new FormatException();
                var id = new Guid(bytes);
                if (id == Guid.Empty)
                    throw new FormatException();
                return id;
            }

            private static string Decode(byte[] bytes, int maximum)
            {
                if (bytes.Length == 0 || bytes.Length > maximum * 4)
                    throw new FormatException();
                string value;
                try
                {
                    value = Utf8.GetString(bytes);
                }
                catch (DecoderFallbackException)
                {
                    throw new FormatException();
                }
                if (value.Length > maximum || value.IndexOf('\0') >= 0)
                    throw new FormatException();
                return value;
            }

            internal string Text(string name)
            {
                return Decode(Bytes(name)[0], 4096);
            }

            internal string[] Classes()
            {
                return Array.ConvertAll(Bytes("objectClass", 16), bytes => Decode(bytes, 256));
            }

            internal PasswordLastSetState LastSet()
            {
                if (!values.ContainsKey("pwdLastSet"))
                    return PasswordLastSetState.Missing;

                // A malformed optional value limits its check, not the other facts on the page.
                try
                {
                    long ticks;
                    if (long.TryParse(Decode(Bytes("pwdLastSet")[0], 19), NumberStyles.None,
                        CultureInfo.InvariantCulture, out ticks))
                        return UserRecord.ClassifyPasswordLastSet(ticks);
                }
                catch (FormatException)
                {
                    return PasswordLastSetState.Invalid;
                }
                return PasswordLastSetState.Invalid;
            }

            internal object AccountControl()
            {
                if (!values.ContainsKey("userAccountControl"))
                    return null;
                uint value;
                if (!uint.TryParse(Decode(Bytes("userAccountControl")[0], 10), NumberStyles.None,
                    CultureInfo.InvariantCulture, out value))
                    throw new FormatException();
                return value;
            }
        }
    }
}
