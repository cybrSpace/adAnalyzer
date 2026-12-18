using System;
using System.Collections.Generic;
using System.Linq;

namespace ADAnalyzer.Assessment
{
    // An approval annotates an issued finding. It never participates in the verdict.
    public sealed class CatalogException
    {
        public CatalogDecision Finding { get; private set; }
        public string Owner { get; private set; }
        public string Reason { get; private set; }
        public string ApprovalId { get; private set; }
        public DateTimeOffset ExpiresUtc { get; private set; }
        public string LifecycleEntryId { get; private set; }

        internal CatalogException(CatalogDecision finding, ExceptionApproval approval, DateTimeOffset inventoryExpiry)
        {
            Finding = finding;
            Owner = approval.Owner;
            Reason = approval.Reason;
            ApprovalId = approval.ApprovalId;
            ExpiresUtc = approval.ExpiresUtc < inventoryExpiry ? approval.ExpiresUtc : inventoryExpiry;
            LifecycleEntryId = approval.EntryId;
        }
    }

    internal sealed class ExceptionApproval
    {
        internal readonly string Owner, Reason, ApprovalId, EntryId, SubjectId, CheckId, Family, RuleId;
        internal readonly DateTimeOffset ExpiresUtc;
        internal readonly Dictionary<string, string> Dimensions = new Dictionary<string, string>(StringComparer.Ordinal);

        internal ExceptionApproval(object raw, string domain, string scope, int? version)
        {
            var entry = CatalogInput.Map(raw, version.HasValue ? 11 : 13);
            if (!domain.Equals(CatalogInput.Require(entry, "DomainId")) ||
                !scope.Equals(CatalogInput.Require(entry, "ScopeId")) ||
                !true.Equals(CatalogInput.Require(entry, "Approved")))
                throw CatalogInput.Invalid();

            CheckId = CatalogInput.Name(CatalogInput.Require(entry, "CheckId"));
            SubjectId = CatalogInput.Name(CatalogInput.Require(entry, "SubjectId"), 256);
            Owner = CatalogInput.Name(CatalogInput.Require(entry, "Owner"));
            Reason = CatalogInput.Name(CatalogInput.Require(entry, "Reason"), 1024);
            ApprovalId = CatalogInput.Name(CatalogInput.Require(entry, "ApprovalId"));
            ExpiresUtc = LifecycleCatalog.Instant(entry, "ExpiresUtc");
            if (version.HasValue)
            {
                if (!version.Value.Equals(CatalogInput.Require(entry, "CatalogVersion")))
                    throw CatalogInput.Invalid();
                EntryId = CatalogInput.Name(CatalogInput.Require(entry, "EntryId"));
                Family = "Computer";
                RuleId = DomainEvidence.Lifecycle;
            }
            else
            {
                Family = CatalogInput.Name(CatalogInput.Require(entry, "Family"));
                RuleId = CatalogInput.Name(CatalogInput.Require(entry, "RuleId"));
                if (!Int32.Equals(1, CatalogInput.Require(entry, "DefinitionVersion")))
                    throw CatalogInput.Invalid();
                object dimensions;
                if (entry.TryGetValue("Dimensions", out dimensions))
                {
                    foreach (var pair in CatalogInput.Map(dimensions, 64))
                        Dimensions.Add(pair.Key, CatalogInput.Name(pair.Value, 256));
                }
                else if (entry.Count != 12)
                    throw CatalogInput.Invalid();
            }
        }
    }

    internal sealed class DomainExceptions
    {
        private readonly Dictionary<string, ExceptionApproval> approvals =
            new Dictionary<string, ExceptionApproval>(StringComparer.Ordinal);
        private readonly HashSet<string> checks = new HashSet<string>(StringComparer.Ordinal);

        internal DomainExceptions(object raw, string domain, string scope)
        {
            var items = raw as object[];
            if (items == null || items.Length > 4096)
                return;
            foreach (object item in items)
            {
                ExceptionApproval approval;
                try
                {
                    approval = new ExceptionApproval(item, domain, scope, null);
                }
                catch (ArgumentException)
                {
                    continue;
                }
                string key = Key(approval.Family, approval.CheckId, approval.SubjectId, approval.Dimensions);
                checks.Add(approval.CheckId);
                // Conflicting or repeated approvals confer no exception.
                approvals[key] = approvals.ContainsKey(key) ? null : approval;
            }
        }

        private static string Key(string family, string check, string subject,
            IEnumerable<KeyValuePair<string, string>> dimensions)
        {
            var key = new System.Text.StringBuilder(family).Append('\0').Append(check).Append('\0').Append(subject);
            foreach (var d in dimensions.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                key.Append('\0').Append(d.Key).Append('\0').Append(d.Value);
            return key.ToString();
        }

        internal ExceptionApproval Match(CatalogDecision decision, DateTimeOffset at)
        {
            ExceptionApproval item;
            if (!checks.Contains(decision.CheckId) ||
                !approvals.TryGetValue(Key(decision.Family, decision.CheckId, decision.SubjectId, decision.Dimensions), out item) ||
                item == null || item.RuleId != decision.RuleId || at >= item.ExpiresUtc)
                return null;
            return item;
        }
    }

    internal sealed class LifecycleCatalog
    {
        private sealed class Release
        {
            internal readonly string Id;
            internal readonly DateTimeOffset Start, End;

            internal Release(Dictionary<string, object> entry)
            {
                Id = CatalogInput.Name(CatalogInput.Require(entry, "EntryId"));
                Start = Instant(entry, "StartUtc");
                End = Instant(entry, "EndUtc");
                if (Start >= End)
                    throw CatalogInput.Invalid();
            }
        }

        private readonly Dictionary<string, Release> builds = new Dictionary<string, Release>(StringComparer.Ordinal);
        private readonly Dictionary<string, ExceptionApproval> extensions =
            new Dictionary<string, ExceptionApproval>(StringComparer.Ordinal);
        internal readonly int Version;

        internal static DateTimeOffset Instant(Dictionary<string, object> entry, string key)
        {
            object value = CatalogInput.Require(entry, key);
            if (!(value is DateTimeOffset))
                throw CatalogInput.Invalid();
            return (DateTimeOffset)value;
        }

        internal LifecycleCatalog(object raw, string domain, string scope)
        {
            var section = CatalogInput.Map(raw, 3);
            var version = CatalogInput.Require(section, "CatalogVersion");
            var entries = CatalogInput.Require(section, "Entries") as object[];
            if (!(version is int) || (int)version <= 0 || entries == null ||
                entries.Length == 0 || entries.Length > 4096)
                throw CatalogInput.Invalid();

            Version = (int)version;
            var ids = new HashSet<string>(StringComparer.Ordinal);
            foreach (object item in entries)
            {
                var entry = CatalogInput.Map(item, 6);
                var release = new Release(entry);
                if (!ids.Add(release.Id))
                    throw CatalogInput.Invalid();
                // No nearest build, marketing-name match or cross-edition fallback.
                string key = CatalogInput.Name(CatalogInput.Require(entry, "ProductId")) + "\0" +
                    CatalogInput.Name(CatalogInput.Require(entry, "Edition")) + "\0" +
                    CatalogInput.Name(CatalogInput.Require(entry, "Build"));
                builds.Add(key, release);
            }

            object supplied;
            if (!section.TryGetValue("Extensions", out supplied))
            {
                if (section.Count != 2)
                    throw CatalogInput.Invalid();
                return;
            }
            var approvals = supplied as object[];
            if (approvals == null || approvals.Length > 4096)
                return;
            foreach (object item in approvals)
            {
                ExceptionApproval approval;
                try
                {
                    approval = new ExceptionApproval(item, domain, scope, Version);
                }
                catch (ArgumentException)
                {
                    // Bad supplementary approval cannot conceal a known unsupported build.
                    continue;
                }
                string key = approval.CheckId + "\0" + approval.SubjectId + "\0" + approval.EntryId;
                extensions[key] = extensions.ContainsKey(key) ? null : approval;
            }
        }

        private Release Lookup(CatalogRow row)
        {
            object empty, product, edition, build;
            if (!row.TryRead("operatingSystem.empty", out empty) || !false.Equals(empty) ||
                !row.TryRead("operatingSystem.productId", out product) || !Valid(product) ||
                !row.TryRead("operatingSystem.edition", out edition) || !Valid(edition) ||
                !row.TryRead("operatingSystem.build", out build) || !Valid(build))
                return null;
            Release release;
            builds.TryGetValue((string)product + "\0" + (string)edition + "\0" + (string)build, out release);
            return release;
        }

        private static bool Valid(object value)
        {
            string text = value as string;
            return !String.IsNullOrEmpty(text) && text.Length <= 128 && text.IndexOf('\0') == -1;
        }

        internal string Project(CatalogRow row, Dictionary<string, object> facts, DateTimeOffset at)
        {
            var release = Lookup(row);
            if (release == null)
                return "LifecycleBuildUnverified";
            if (at < release.Start)
                return "LifecycleNotYetValid";
            facts.Add("domainLifecycleSupported", at < release.End);
            return null;
        }

        internal ExceptionApproval Extension(string checkId, CatalogRow row, DateTimeOffset at)
        {
            if (extensions.Count == 0 || !row.Qualified || row.Conflict)
                return null;
            var release = Lookup(row);
            if (release == null || at < release.End)
                return null;
            ExceptionApproval approval;
            if (!extensions.TryGetValue(checkId + "\0" + row.Subject + "\0" + release.Id, out approval) ||
                approval == null || at >= approval.ExpiresUtc)
                return null;
            return approval;
        }
    }

    // One detached inventory view per plan, built only for explicitly requested checks.
    internal sealed class DomainEvidence
    {
        internal const string Lifecycle = "computer.os.lifecycle";
        internal const string Rotation = "account.managed.rotation";
        internal const string Readers = "account.managed.readers";
        private readonly string domain, scope;
        private LifecycleCatalog catalog;
        private Dictionary<string, HashSet<string>> readers;
        private string lifecycleIssue, readerIssue;

        internal DomainEvidence(string domain, string scope)
        {
            this.domain = domain;
            this.scope = scope;
        }

        internal static bool IsManaged(string id)
        {
            return id == Rotation || id == Readers;
        }

        internal int? CatalogVersion { get { return catalog == null ? (int?)null : catalog.Version; } }

        internal ExceptionApproval Extension(string checkId, CatalogRow row, DateTimeOffset at)
        {
            return catalog == null ? null : catalog.Extension(checkId, row, at);
        }

        // Keep these issued rule identities tied to their actual predicates.
        // The domain selects the interval and the catalog revision independently.
        internal static void ValidateDefinition(string id, Dictionary<string, object> rule)
        {
            bool lifecycle = id == Lifecycle;
            bool rotation = id == Rotation;
            var applies = CatalogInput.Map(CatalogInput.Require(rule, "applies"), 3);
            var when = CatalogInput.Map(CatalogInput.Require(rule, "when"), 3);
            object expected = CatalogInput.Require(when, "value");
            if (!Object.Equals(CatalogInput.Require(applies, "field"), lifecycle ? "enabled" : DomainDefaults.CredentialField) ||
                !Object.Equals(CatalogInput.Require(applies, "value"), lifecycle ? (object)true : "Managed") ||
                !"eq".Equals(CatalogInput.Require(applies, "op")) ||
                !Object.Equals(CatalogInput.Require(when, "field"), lifecycle ? "domainLifecycleSupported" :
                    rotation ? "managedRotationDays" : "domainReadersApproved") ||
                !Object.Equals(CatalogInput.Require(when, "op"), rotation ? "ne" : "eq") ||
                (rotation ? !"requiredRotationDays".Equals(CatalogInput.Require(CatalogInput.Map(expected, 1), "parameter"))
                    : !false.Equals(expected)))
                throw CatalogInput.Invalid();
        }

        internal string Bind(CatalogRule rule, Dictionary<string, object> parameters, DomainInventory inventory)
        {
            if (rule.Kind != "decision" || rule.Dimensions.Length != 0)
                throw CatalogInput.Invalid();
            if (rule.Id == Lifecycle)
            {
                int version = Target(parameters, "catalogVersion");
                if (rule.Family != "Computer" || !rule.Fields.SetEquals(new[] { "enabled", "domainLifecycleSupported" }))
                    throw CatalogInput.Invalid();
                rule.Fields.Remove("domainLifecycleSupported");
                if (inventory.Reason != null)
                    return inventory.Reason;
                if (catalog == null && lifecycleIssue == null)
                {
                    try
                    {
                        var raw = inventory.Section("Lifecycle");
                        if (raw == null)
                            lifecycleIssue = "LifecycleCatalogMissing";
                        else
                            catalog = new LifecycleCatalog(raw, domain, scope);
                    }
                    catch (ArgumentException)
                    {
                        lifecycleIssue = "LifecycleCatalogInvalid";
                    }
                }
                if (lifecycleIssue != null)
                    return lifecycleIssue;
                if (catalog.Version != version)
                    return "LifecycleVersionMismatch";
                rule.Fields.UnionWith(new[] { "operatingSystem.empty", "operatingSystem.productId",
                    "operatingSystem.edition", "operatingSystem.build" });
                return null;
            }

            if (rule.Family != "User" || !rule.Fields.Contains(DomainDefaults.CredentialField) ||
                rule.Fields.Count != 2)
                throw CatalogInput.Invalid();
            if (rule.Id == Rotation)
            {
                if (!rule.Fields.Contains("managedRotationDays"))
                    throw CatalogInput.Invalid();
                Target(parameters, "requiredRotationDays");
                return null;
            }
            if (parameters.Count != 0 || !rule.Fields.Remove("domainReadersApproved"))
                throw CatalogInput.Invalid();
            if (inventory.Reason != null)
                return inventory.Reason;
            if (readers == null && readerIssue == null)
            {
                try
                {
                    var raw = inventory.Section("ManagedAccounts");
                    if (raw == null)
                        readerIssue = "ReaderInventoryMissing";
                    else
                        readers = ReadApprovals(raw);
                }
                catch (ArgumentException)
                {
                    readerIssue = "ReaderInventoryInvalid";
                }
            }
            if (readerIssue == null)
                rule.Fields.UnionWith(new[] { "managedReaderSids", "managedReadersComplete" });
            return readerIssue;
        }

        private static int Target(Dictionary<string, object> parameters, string key)
        {
            object raw = CatalogInput.Require(parameters, key);
            if (parameters.Count != 1 || !(raw is int) || (int)raw <= 0)
                throw CatalogInput.Invalid();
            return (int)raw;
        }

        private static Dictionary<string, HashSet<string>> ReadApprovals(object raw)
        {
            var result = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            int remaining = 65536;
            foreach (var pair in CatalogInput.Map(raw, 4096, 256))
            {
                var sids = pair.Value as object[];
                if (sids == null || sids.Length > 4096)
                {
                    result.Add(pair.Key, null);
                    continue;
                }
                if ((remaining -= sids.Length) < 0)
                    throw CatalogInput.Invalid();
                var approved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (object sid in sids)
                {
                    if (!UserRightPolicy.ValidSid(sid as string) || !approved.Add((string)sid))
                    {
                        approved = null;
                        break;
                    }
                }
                result.Add(pair.Key, approved);
            }
            return result;
        }

        internal string Project(string id, CatalogRow row, Dictionary<string, object> facts, DateTimeOffset at)
        {
            if (id == Lifecycle)
                return catalog.Project(row, facts, at);
            object raw;
            if (!facts.TryGetValue(DomainDefaults.CredentialField, out raw) || !"Managed".Equals(raw))
                return "ManagedIdentityUnverified";
            if (id == Rotation)
                return facts.TryGetValue("managedRotationDays", out raw) && raw is int && (int)raw > 0
                    ? null : "ManagedRotationUnverified";

            HashSet<string> approved;
            if (!readers.TryGetValue(row.Subject, out approved) || approved == null)
                return "ReaderApprovalUnverified";
            if (!facts.TryGetValue("managedReadersComplete", out raw) || !true.Equals(raw) ||
                !facts.TryGetValue("managedReaderSids", out raw) || !(raw is string[]))
                return "ReaderCoverageUnverified";
            bool permitted = true;
            foreach (string sid in (string[])raw)
            {
                if (!UserRightPolicy.ValidSid(sid))
                    return "ReaderIdentityUnverified";
                if (!approved.Contains(sid))
                    permitted = false;
            }
            facts.Add("domainReadersApproved", permitted);
            return null;
        }
    }
}
