using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Management.Automation;
using System.Threading;
#if ADANALYZER_PAGING_FIXTURE
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Text;
#endif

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

            // A worker page outside the approved view cannot bind a local
            // subject ID to this domain's reader approval.
            if (row.UnboundPage)
                return "ReaderCoverageUnverified";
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

    // A trusted host supplies the approved inventory independently of the
    // observations. The domain profile pins its source and revision.
    internal sealed class DomainInventory
    {
        private readonly Dictionary<string, object> fields;
        private readonly Dictionary<string, object> checks;
        private readonly Dictionary<string, object> roles;
        private readonly string source;
        private readonly int version;
        private bool pinned;
        private readonly bool scopedGroupOwners;
        internal string RequestedSource { get; private set; }
        internal int RequestedVersion { get; private set; }
        internal string ApprovalId { get; private set; }
        private string failure;

        internal string PinnedSource { get { return Reason == null ? source : null; } }
        internal int? PinnedVersion { get { return Reason == null ? (int?)version : null; } }
        internal DateTimeOffset ExpiresUtc { get; private set; }
        internal string Reason { get { return failure ?? (pinned ? null : "InventorySourceUnpinned"); } }

        internal DomainInventory(object raw, string scopeId, string domainId, DateTimeOffset now,
            bool scopedGroupOwners = false)
        {
            this.scopedGroupOwners = scopedGroupOwners;
            if (raw == null)
            {
                failure = "InventoryMissing";
                return;
            }
            try
            {
                fields = CatalogInput.Map(raw, 12);
                foreach (var key in fields.Keys)
                {
                    switch (key)
                    {
                        case "SourceId": case "Version": case "DomainId": case "ScopeId":
                        case "Approved": case "ApprovalId": case "ExpiresUtc": case "Checks":
                        case "Roles": case "Lifecycle": case "ManagedAccounts": case "Exceptions":
                            break;
                        default: throw CatalogInput.Invalid();
                    }
                }
                source = CatalogInput.Name(CatalogInput.Require(fields, "SourceId"));
                object revision = CatalogInput.Require(fields, "Version");
                object expiry = CatalogInput.Require(fields, "ExpiresUtc");
                if (!(revision is int) || (int)revision < 1 || !(expiry is DateTimeOffset))
                    throw CatalogInput.Invalid();

                version = (int)revision;
                ExpiresUtc = (DateTimeOffset)expiry;
                ApprovalId = CatalogInput.Name(CatalogInput.Require(fields, "ApprovalId"));
                if (!true.Equals(CatalogInput.Require(fields, "Approved")))
                    failure = "InventoryUnapproved";
                else if (CatalogInput.Name(CatalogInput.Require(fields, "DomainId")) != domainId)
                    failure = "InventoryDomainMismatch";
                else if (CatalogInput.Name(CatalogInput.Require(fields, "ScopeId")) != scopeId)
                    failure = "InventoryScopeMismatch";
                else if (now >= ExpiresUtc)
                    failure = "InventoryExpired";
                if (failure == null)
                {
                    checks = ReadSection("Checks", 4096);
                    roles = ReadSection("Roles", 128);
                }
            }
            catch (ArgumentException)
            {
                failure = "InventoryInvalid";
            }
        }

        internal void ReleaseInputs()
        {
            // The plan keeps compiled values and the expiry, never the caller's inventory graphs.
            if (fields != null)
                fields.Clear();
            if (checks != null)
                checks.Clear();
            if (roles != null)
                roles.Clear();
        }

        internal void RequireSource(string sourceId, int expectedVersion)
        {
            RequestedSource = sourceId;
            RequestedVersion = expectedVersion;
            if (failure != null)
                return;
            if (source != sourceId)
                failure = "InventorySourceMismatch";
            else if (version != expectedVersion)
                failure = "InventoryVersionMismatch";
            else
                pinned = true;
        }

        private Dictionary<string, object> ReadSection(string key, int limit)
        {
            object raw;
            if (!fields.TryGetValue(key, out raw))
                return new Dictionary<string, object>(StringComparer.Ordinal);
            try
            {
                return CatalogInput.Map(raw, limit);
            }
            catch (ArgumentException)
            {
                return null;
            }
        }

        internal object Section(string name)
        {
            object raw;
            return Reason == null && (name == "Lifecycle" || name == "ManagedAccounts" || name == "Exceptions") &&
                fields.TryGetValue(name, out raw) ? raw : null;
        }

        internal string ResolveRole(string roleId, string selectorKind)
        {
            object raw;
            if (Reason != null || roles == null || (selectorKind != "Group" && selectorKind != "Ou") ||
                !roles.TryGetValue(roleId, out raw))
                return null;
            try
            {
                var assignment = CatalogInput.Map(raw, 1);
                return CatalogInput.Name(CatalogInput.Require(assignment, selectorKind), 4096);
            }
            catch (ArgumentException)
            {
                return null;
            }
        }

        // Policy constants (e.g. a prohibited protocol) stay in the profile.
        // Empty or example allowlists are never inventory, even if the caller
        // changes needsBinding. Bind only parameters supported by the rule.
        internal static bool IsExternal(string id, string key)
        {
            switch (key)
            {
                case "Policy.PrivilegedSids": case "Policy.AllowedUserRightSids":
                case "Policy.AllowedAnonymousPipes": case "approvedPipeNames": case "approvedExactPaths":
                case "requiredRoleSid": case "allowedDestinations": case "groupBindings":
                case "approvedSids": case "approvedWorkloadIds": case "approvedHostId":
                case "approvedPrincipalId": case "approvedSubtreeRoots": case "approvedFilteringMode":
                case "requiredRootPeer": case "approvedTrustRootIds": case "approvedOwnerIds":
                case "approvedManagerIds": case "prohibitedPathClasses": case "authorizedSids":
                case "expected": case "approvedMode": case "approvedUpdaterIds":
                    return true;
                case "channels":
                    return id == "playbook.tier.boundary";
                case "disallowedVariants":
                    return id == "playbook.legacy.configured.availability" || id == "playbook.legacy.lm" ||
                        id == "playbook.legacy.digest" || id == "playbook.legacy.ssl";
                default:
                    return false;
            }
        }

        // Some consumers use these inputs outside their predicate. Removing
        // both the placeholder and needsBinding must not bypass the inventory.
        private static string[] ExternalKeys(string id, Dictionary<string, object> parameters)
        {
            string required = null;
            switch (id)
            {
                case "group.privileged.foreign.member":
                case "user.personal.privileged.membership":
                case "user.service.privileged.membership":
                case "user.admincount.without.privileged.membership":
                    required = "Policy.PrivilegedSids";
                    break;
                case "playbook.legacy.configured.availability": case "playbook.legacy.lm":
                case "playbook.legacy.digest": case "playbook.legacy.ssl":
                    required = "disallowedVariants";
                    break;
                case "playbook.tier.boundary": required = "channels"; break;
                case "playbook.daily.use.privilege": required = "groupBindings"; break;
            }
            if (required != null && !parameters.ContainsKey(required))
                throw CatalogInput.Invalid();
            return parameters.Keys.Where(key => IsExternal(id, key)).ToArray();
        }

        internal static bool DependsOnInventory(Hashtable rule)
        {
            string id = CatalogInput.Name(rule["id"]);
            if (rule.ContainsKey("profileBindings") && CatalogInput.Names(rule["profileBindings"]).Length != 0)
                return true;
            return CatalogInput.Names(rule["needsBinding"]).Length != 0 ||
                ExternalKeys(id, CatalogInput.Map(rule["parameters"], 64)).Length != 0;
        }

        internal string Bind(Hashtable rule, bool requirePolicyIds = false)
        {
            string id = CatalogInput.Name(rule["id"]);
            string check = CatalogInput.Name(rule["configuredCheckId"]);
            var parameters = CatalogInput.Map(rule["parameters"], 64);
            var external = ExternalKeys(id, parameters);
            string[] inputs = rule.ContainsKey("profileBindings")
                ? CatalogInput.Names(rule["profileBindings"]) : new string[0];
            var declared = CatalogInput.Names(rule["needsBinding"]);
            if (declared.Except(external).Except(inputs).Any() ||
                (rule.ContainsKey("bindings") && CatalogInput.Map(rule["bindings"], 64).Count != 0))
                throw CatalogInput.Invalid();
            if (external.Length == 0 && inputs.Length == 0)
                return null;
            if (Reason != null)
                return Reason;
            if (checks == null)
                return "InventoryCheckInvalid";
            object raw;
            if (!checks.TryGetValue(check, out raw))
                return "InventoryCheckMissing";
            try
            {
                var entry = CatalogInput.Map(raw, 2);
                if (entry.Keys.Any(key => key != "Parameters" && key != "Bindings"))
                    throw CatalogInput.Invalid();
                var values = ReadValues(id, entry, "Parameters", external);
                if (scopedGroupOwners && id == "playbook.hygiene.recorded.group.owner")
                {
                    var owners = (string[])values["approvedOwnerIds"];
                    for (int i = 0; i < owners.Length; i++)
                    {
                        Guid owner;
                        if (!Guid.TryParseExact(owners[i], "D", out owner) || owner == Guid.Empty)
                            throw CatalogInput.Invalid();
                        owners[i] = owner.ToString("D");
                    }
                }
                var inputsByName = ReadValues(id, entry, "Bindings", inputs);
                ValidateWindow(inputsByName, "approvedWindowStartUtc", "approvedWindowEndUtc");
                ValidateWindow(inputsByName, "approvedSupportStartUtc", "approvedSupportLastUtc");
                if (requirePolicyIds)
                {
                    if (inputsByName.ContainsKey("approvedTierPropertyValue") &&
                        !ResultantPolicy.Admitted(CatalogInput.Name(CatalogInput.Require(parameters, "exactTierProperty")),
                            inputsByName["approvedTierPropertyValue"]))
                        throw CatalogInput.Invalid();
                    foreach (string key in new[] { "approvedServicePolicyId", "requiredTierPolicyId" })
                    {
                        Guid guid;
                        if (inputsByName.ContainsKey(key) &&
                            (!Guid.TryParseExact(inputsByName[key] as string, "D", out guid) || guid == Guid.Empty))
                            throw CatalogInput.Invalid();
                    }
                }
                var bound = new Hashtable(parameters, StringComparer.Ordinal);
                foreach (string key in external)
                    bound[key] = values[key];
                rule["parameters"] = bound;
                rule["bindings"] = inputsByName;
                return null;
            }
            catch (ArgumentException)
            {
                return "InventoryCheckInvalid";
            }
        }

        private static Hashtable ReadValues(string id, Dictionary<string, object> entry, string key, string[] names)
        {
            var result = new Hashtable(StringComparer.Ordinal);
            if (names.Length == 0 && !entry.ContainsKey(key))
                return result;
            var values = CatalogInput.Map(CatalogInput.Require(entry, key), 64);
            if (values.Count != names.Length)
                throw CatalogInput.Invalid();
            foreach (string name in names)
            {
                object raw = CatalogInput.Require(values, name);
                if (name == "Policy.AllowedUserRightSids")
                {
                    var table = new Hashtable(StringComparer.Ordinal);
                    foreach (var item in CatalogInput.Map(raw, 256))
                    {
                        var sids = item.Value is string ? new[] { (string)item.Value } :
                            CatalogInput.CopyValue(item.Value) as string[];
                        if (sids == null || sids.Length > 128 || !sids.All(UserRightPolicy.ValidSid))
                            throw CatalogInput.Invalid();
                        table.Add(item.Key, sids);
                    }
                    result.Add(name, table);
                    continue;
                }

                object value = CatalogRule.PolicyValue(id, name, raw);
                var list = value as string[];
                if (list != null)
                {
                    if ((name == "channels" || name == "disallowedVariants" || name == "Policy.PrivilegedSids") &&
                        list.Length == 0)
                        throw CatalogInput.Invalid();
                    if ((name == "Policy.PrivilegedSids" || name == "approvedSids" || name == "authorizedSids" ||
                        name == "approvedHistorySidsForSubject" || name == "expectedSidsForRight" ||
                        name == "expectedSidsForOperation") &&
                        (!list.All(UserRightPolicy.ValidSid) || list.Distinct(StringComparer.OrdinalIgnoreCase).Count() != list.Length))
                        throw CatalogInput.Invalid();
                }
                if ((name == "requiredRoleSid" || name == "requiredTierGroupSid") && !UserRightPolicy.ValidSid(value as string))
                    throw CatalogInput.Invalid();
                result.Add(name, value);
            }
            return result;
        }

        private static void ValidateWindow(Hashtable values, string from, string through)
        {
            if (values.ContainsKey(from) && values.ContainsKey(through) &&
                (DateTimeOffset)values[from] > (DateTimeOffset)values[through])
                throw CatalogInput.Invalid();
        }
    }

    public sealed class DirectoryReadApproval
    {
        private readonly Profile profile;
        internal Profile SelectedProfile { get { return profile; } }
        internal ObservationWindow Window { get; private set; }
        internal TimeSpan MaximumDuration { get; private set; }

        public DirectoryReadApproval(object definition)
        {
            var fields = AssessmentInput.CaptureNativeMap(definition, 4, "directory read approval");
            if (fields.Count != 4 || !(fields["ValidFrom"] is DateTimeOffset) ||
                !(fields["ValidThrough"] is DateTimeOffset) || !(fields["MaximumDuration"] is TimeSpan))
                throw new ArgumentException("Select an exact directory read profile, approval window and duration.",
                    "definition");

            profile = new Profile(Profile.CaptureBoundedProfile(fields["Profile"], "approved directory profile"));
            Window = new ObservationWindow((DateTimeOffset)fields["ValidFrom"],
                (DateTimeOffset)fields["ValidThrough"]);
            MaximumDuration = (TimeSpan)fields["MaximumDuration"];
            if (MaximumDuration <= TimeSpan.Zero || MaximumDuration > TimeSpan.FromSeconds(30))
                throw new ArgumentException("Directory read duration must be positive and at most 30 seconds.", "definition");
        }

        internal Guid CheckpointSubject { get; private set; }
        internal Guid Cohort { get; private set; }

        // The ordinary expiry profile still selects a population. Only a fixed checkpoint
        // may narrow its read to one independently approved subject.
        public static DirectoryReadApproval ForCheckpoint(object definition, Guid subject, Guid cohort)
        {
            var approval = new DirectoryReadApproval(definition);
            if (subject == Guid.Empty || cohort == Guid.Empty || approval.profile.Domain != null ||
                !approval.profile.AccountRule.IsPasswordNeverExpires)
                throw new ArgumentException("Select a fixed Password never expires subject and acquisition cohort.");
            approval.CheckpointSubject = subject;
            approval.Cohort = cohort;
            return approval;
        }

        internal bool MatchesCheckpoint(Plan plan)
        {
            return Cohort != Guid.Empty && plan.AuthorizedRead && plan.SubjectGuid == CheckpointSubject &&
                profile.Matches(plan.Profile) && new DirectoryRequest(profile, false, null).Matches(plan.IdentityRequest) &&
                new DirectoryRequest(profile, true, CheckpointSubject, 1).Matches(plan.UserRequest);
        }

        internal void Validate(Profile requested)
        {
            if ((!requested.AccountRule.IsDisabledState && !requested.AccountRule.TargetsComputer) || !profile.Matches(requested) ||
                profile.SubjectGuid != requested.SubjectGuid)
                throw new ArgumentException("The approval must select this exact named disabled-state profile.",
                    "approval");
        }
    }

    // A trusted reader supplies this separate, one-use grant before observing a row.
    // A successful read, even of the exact account, cannot establish its own visibility.
    public sealed class CheckpointVisibility
    {
        private readonly DirectoryReadApproval scope;
        private int consumed;
        internal bool Terminal { get; private set; }

        public CheckpointVisibility(object definition, Guid subject, Guid cohort, bool terminal)
        {
            scope = DirectoryReadApproval.ForCheckpoint(definition, subject, cohort);
            Terminal = terminal;
        }

        internal bool Claim(Plan plan, Guid cohort)
        {
            return Interlocked.Exchange(ref consumed, 1) == 0 && scope.Cohort == cohort &&
                scope.MatchesCheckpoint(plan);
        }

        internal bool Covers(DateTimeOffset start, DateTimeOffset end)
        {
            return start <= end && scope.Window.Contains(start) && scope.Window.Contains(end) &&
                end - start < scope.MaximumDuration;
        }
    }

    internal sealed class AuthorizedDirectoryReader
    {
        private readonly DirectoryReadApproval approval;
        private readonly Action<DirectoryRequest, object, DirectoryReadResponse> dispatch;

        internal AuthorizedDirectoryReader(Profile profile, DirectoryReadApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
            : this(approval, dispatch)
        {
            approval.Validate(profile);
        }

        internal AuthorizedDirectoryReader(Plan checkpoint, DirectoryReadApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
            : this(approval, dispatch)
        {
            if (!approval.MatchesCheckpoint(checkpoint))
                throw new ArgumentException("Select the exact approved checkpoint subject and request.", "approval");
        }

        internal AuthorizedDirectoryReader(Profile disabled, Profile nextLogon, AccountReadPairApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
            : this(approval == null ? null : approval.DirectoryApproval, dispatch)
        {
            approval.Validate(disabled, nextLogon);
        }

        private AuthorizedDirectoryReader(DirectoryReadApproval approval,
            Action<DirectoryRequest, object, DirectoryReadResponse> dispatch)
        {
            if (approval == null)
                throw new ArgumentNullException("approval");
            if (dispatch == null)
                throw new ArgumentNullException("dispatch");
            this.approval = approval;
            this.dispatch = dispatch;
        }

        internal static void RequireUsableCredential(object credential)
        {
            var presented = credential as PSCredential;
            if (presented == null)
                return;
            try
            {
                presented.Password.Copy().Dispose();
            }
            catch (ObjectDisposedException)
            {
                throw new ArgumentException("Scan requires a usable explicit credential selected by the plan.", "credential");
            }
        }

        internal DirectoryEvidence Collect(Plan plan, object credential, CancellationToken cancellation,
            ScanOperation execution = null)
        {
            var budget = new DirectoryReadBudget(approval, cancellation, execution);
            bool fixedExpiry = approval.Cohort != Guid.Empty;
            var collectionId = fixedExpiry ? Guid.NewGuid() : Guid.Empty;
            var identity = new DirectoryReadResponse(budget, plan, true);
            Dispatch(plan.IdentityRequest, credential, identity, execution);
            if (!identity.SourceMatches)
            {
                var reason = identity.Refusal ?? "DirectoryIdentityUnavailable";
                return new DirectoryEvidence(plan, null, false, null, null, fixedExpiry
                    ? new CollectionExecution(execution.Id, collectionId, null, null, reason) : null, reason);
            }

            // A reused Plan must not make a prior request valid on this dispatch.
            var request = fixedExpiry ? plan.UserRequest.ForDispatch() : plan.UserRequest;
            var account = new DirectoryReadResponse(budget, plan, false, request, approval.Cohort);
            Dispatch(request, credential, account, execution);
            bool verified = account.VisibilityVerified;
            var page = account.Refusal == null
                ? new UserPage(account.Row == null ? null : new[] { account.Row }, true,
                    verified && account.Terminal, verified, account.SettledAt)
                : null;
            var collection = fixedExpiry ? new CollectionExecution(execution.Id, collectionId,
                account.StartedAt, account.StartedAt.HasValue ? (DateTimeOffset?)account.SettledAt : null,
                account.Refusal) : null;
            return new DirectoryEvidence(plan, new DirectoryIdentity(plan.Profile.Server, plan.Profile.NamingContext, true),
                true, page, null, collection, account.Refusal);
        }

        private void Dispatch(DirectoryRequest request, object credential, DirectoryReadResponse response,
            ScanOperation execution)
        {
            try
            {
                if (response.CanDispatch())
                {
                    if (execution != null)
                        execution.BeforeDirectoryRead();
                    try
                    {
                        dispatch(request, credential, response);
                    }
                    finally
                    {
                        if (execution != null)
                            execution.EndRead();
                    }
                }
            }
            finally
            {
                response.Settle();
            }
        }
    }

    internal sealed class DirectoryReadBudget
    {
        private readonly DirectoryReadApproval approval;
        private readonly CancellationToken cancellation;
        private readonly ScanOperation execution;
        private readonly Stopwatch elapsed = Stopwatch.StartNew();
        private int remainingBytes = 4096;
        private DateTimeOffset lastCheck;

        internal DirectoryReadBudget(DirectoryReadApproval approval, CancellationToken cancellation,
            ScanOperation execution = null)
        {
            this.approval = approval;
            this.cancellation = cancellation;
            this.execution = execution;
        }

        internal string ReadRefusal(DateTimeOffset now)
        {
            if (cancellation.IsCancellationRequested || (execution != null && execution.CancellationRequested))
                return "DirectoryReadCancelled";
            if (now < lastCheck)
                return "DirectoryReadClockMovedBackward";
            lastCheck = now;
            if (!approval.Window.Contains(now))
                return "DirectoryReadApprovalUnavailable";
            return elapsed.Elapsed >= approval.MaximumDuration ? "DirectoryReadTimeLimitExceeded" : null;
        }

        internal bool IncludeBytes(int bytes)
        {
            if (bytes > remainingBytes)
                return false;
            remainingBytes -= bytes;
            return true;
        }

        internal bool IncludeText(string value)
        {
            // Bound the copied attribute payload in UTF-16 bytes without converting a reply to another buffer.
            return value == null || (value.Length <= remainingBytes / sizeof(char) &&
                IncludeBytes(value.Length * sizeof(char)));
        }
    }

    // Only the host adapter can receive this transient callback. It holds no credential or dispatch delegate.
    public sealed class DirectoryReadResponse
    {
        private readonly DirectoryReadBudget budget;
        private readonly Plan plan;
        private readonly bool identity;
        private bool received;
        private bool settled;
        private Guid? accountGuid;
        private string accountDn;
        private readonly DirectoryRequest request;
        private readonly Guid cohort;
        private CheckpointVisibility visibility;
        private bool grantPresented;
        internal DateTimeOffset? StartedAt { get; private set; }
        internal bool VisibilityVerified
        {
            get
            {
                return settled && Refusal == null && Row != null && visibility != null && StartedAt.HasValue &&
                    visibility.Covers(StartedAt.Value, SettledAt);
            }
        }
        internal bool Terminal { get { return visibility != null && visibility.Terminal; } }

        internal bool SourceMatches { get; private set; }
        internal UserRecord Row { get; private set; }
        internal DateTimeOffset SettledAt { get; private set; }
        internal string Refusal { get; private set; }

        internal DirectoryReadResponse(DirectoryReadBudget budget, Plan plan, bool identity,
            DirectoryRequest request = null, Guid cohort = default(Guid))
        {
            this.budget = budget;
            this.plan = plan;
            this.identity = identity;
            this.request = request;
            this.cohort = cohort;
        }

        public void BindCheckpointVisibility(DirectoryRequest actual, CheckpointVisibility grant)
        {
            if (settled || cohort == Guid.Empty)
                return;
            bool qualified = grant != null && grant.Claim(plan, cohort);
            visibility = !grantPresented && !received && qualified && ReferenceEquals(request, actual) &&
                plan.UserRequest.Matches(actual) ? grant : null;
            grantPresented = true;
        }

        public bool CanDispatch()
        {
            if (settled || Refusal != null)
                return false;
            var now = DateTimeOffset.UtcNow;
            Refusal = budget.ReadRefusal(now);
            if (Refusal == null && cohort != Guid.Empty && !StartedAt.HasValue)
                StartedAt = now;
            return Refusal == null;
        }

        public bool TryAcceptRow()
        {
            if (!CanDispatch())
                return false;
            if (received)
            {
                Refusal = "DirectoryReadResponseLimitExceeded";
                return false;
            }
            received = true;
            return true;
        }

        public void ObserveIdentity(object serverValue, object contextValue)
        {
            if (!identity || !received || !CanDispatch())
                return;
            var server = serverValue as string;
            var context = contextValue as string;
            if (!budget.IncludeText(server) || !budget.IncludeText(context))
                Refusal = "DirectoryReadResponseLimitExceeded";
            else if (string.IsNullOrEmpty(server) || string.IsNullOrEmpty(context))
                Refusal = "DirectoryIdentityUnavailable";
            else if (StringComparer.OrdinalIgnoreCase.Equals(server, plan.Profile.Server) &&
                StringComparer.OrdinalIgnoreCase.Equals(context, plan.Profile.NamingContext))
                SourceMatches = true;
            else
                Refusal = "DirectoryIdentityMismatch";
        }

        public bool TryObserveAccountIdentity(object guidValue)
        {
            if (identity || !received || !CanDispatch())
                return false;
            Guid guid;
            var guidText = guidValue as string;
            if (!budget.IncludeText(guidText) || !budget.IncludeBytes(16))
            {
                Refusal = "DirectoryReadResponseLimitExceeded";
                return false;
            }
            if (guidValue is Guid)
                guid = (Guid)guidValue;
            else if (!Guid.TryParseExact(guidText, "D", out guid))
                guid = Guid.Empty;
            if (guid == Guid.Empty || guid != plan.SubjectGuid)
            {
                Refusal = guid == Guid.Empty ? "SubjectIdentityUnverified" : "SubjectIdentityMismatch";
                return false;
            }

            accountGuid = guid;
            return true;
        }

        public bool TryObserveAccountScope(object dnValue)
        {
            if (!accountGuid.HasValue || !CanDispatch())
                return false;
            var dn = dnValue as string;
            if (!budget.IncludeText(dn))
            {
                Refusal = "DirectoryReadResponseLimitExceeded";
                return false;
            }
            if (!DirectoryName.IsImmediateChild(dn, plan.Profile.SearchBase))
            {
                Refusal = "SubjectOutOfScope";
                return false;
            }

            accountDn = dn;
            return true;
        }

        public void ObserveAccount(object classesValue, object categoryValue, object accountControl)
        {
            ObserveAccountFacts(classesValue, categoryValue, accountControl, null);
        }

        public void ObserveAccountWithPasswordLastSet(object classesValue, object categoryValue,
            object accountControl, object passwordLastSet)
        {
            ObserveAccountFacts(classesValue, categoryValue, accountControl, passwordLastSet);
        }

        public void ObserveAccountWithPasswordLastSetMember(object classesValue, object categoryValue,
            object accountControl, object providerRow)
        {
            if (accountDn == null || !CanDispatch())
                return;
            if (!plan.Profile.AccountRule.ReadsPasswordLastSet)
            {
                ObserveAccount(classesValue, categoryValue, accountControl);
                return;
            }

            var row = providerRow == null ? null : PSObject.AsPSObject(providerRow);
            var member = row == null ? null : row.Properties["pwdLastSet"];
            var dictionary = row != null && member == null ? row.BaseObject as IDictionary : null;
            object passwordLastSet = null;
            bool unavailable = false;
            try
            {
                // ETS returns the getter failure here. PowerShell member syntax can collapse it into null.
                if (member != null || dictionary != null)
                {
                    var value = member != null ? member.Value : dictionary["pwdLastSet"];
                    if (!ReferenceEquals(value, System.Management.Automation.Internal.AutomationNull.Value))
                    {
                        var wrapped = value as PSObject;
                        passwordLastSet = wrapped == null ? value : wrapped.BaseObject;
                    }
                }
            }
            catch (GetValueException error)
            {
                var cause = error.GetBaseException();
                if (cause is PipelineStoppedException || cause is OperationCanceledException)
                    throw;
                unavailable = true;
            }
            ObserveAccountFacts(classesValue, categoryValue, accountControl, passwordLastSet, unavailable);
        }

        private void ObserveAccountFacts(object classesValue, object categoryValue,
            object accountControl, object passwordLastSet, bool passwordLastSetUnavailable = false)
        {
            if (accountDn == null || !CanDispatch())
                return;
            var category = categoryValue as string;
            bool readPasswordLastSet = plan.Profile.AccountRule.ReadsPasswordLastSet;
            if (!budget.IncludeText(category) || !budget.IncludeText(accountControl as string) || !budget.IncludeBytes(4) ||
                (readPasswordLastSet && (!budget.IncludeText(passwordLastSet as string) || !budget.IncludeBytes(8))))
            {
                Refusal = "DirectoryReadResponseLimitExceeded";
                return;
            }

            var classText = classesValue as string;
            var entries = classText == null ? classesValue as IEnumerable : new[] { classText };
            var classes = new List<string>();
            if (entries != null)
            {
                foreach (var entry in entries)
                {
                    var name = entry as string;
                    if (classes.Count == 16 || !budget.IncludeText(name))
                    {
                        Refusal = "DirectoryReadResponseLimitExceeded";
                        return;
                    }
                    if (string.IsNullOrEmpty(name))
                    {
                        Refusal = "DirectoryReadResponseMalformed";
                        return;
                    }
                    classes.Add(name);
                }
            }
            var lastSet = readPasswordLastSet && passwordLastSetUnavailable
                ? PasswordLastSetState.Unavailable
                : UserRecord.ClassifyPasswordLastSet(readPasswordLastSet ? passwordLastSet : null);
            Row = new UserRecord(accountGuid.Value, accountDn, classes.ToArray(), category, accountControl, lastSet);
        }

        public void MarkUnavailable(bool denied)
        {
            if (!settled)
                Refusal = denied ? "DirectoryReadDenied" : "DirectoryReadUnavailable";
        }

        public void MarkUnqualifiedTransport()
        {
            if (!settled)
                Refusal = "DirectoryReadTransportUnqualified";
        }

        internal void Settle()
        {
            SettledAt = DateTimeOffset.UtcNow;
            Refusal = budget.ReadRefusal(SettledAt) ?? Refusal;
            if (Refusal == null && !identity && received && Row == null)
                Refusal = "DirectoryReadResponseMalformed";
            if (Refusal != null)
            {
                SourceMatches = false;
                Row = null;
                // A refused read keeps its attempt and reason, never an inverted observation interval.
                if (StartedAt > SettledAt)
                    StartedAt = null;
            }
            settled = true;
        }
    }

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

#if ADANALYZER_PAGING_FIXTURE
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
#endif
}
