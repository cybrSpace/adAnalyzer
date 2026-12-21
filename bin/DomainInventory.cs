using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;

namespace ADAnalyzer.Assessment
{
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
