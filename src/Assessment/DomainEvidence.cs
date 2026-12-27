using System;
using System.Collections.Generic;
using System.Linq;
using System.Collections;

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
}
