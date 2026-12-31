using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Runtime.InteropServices;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;

namespace ADAnalyzer.Assessment
{
    // Passive, normalized input. This interface has no credential, resolver or provider.
    internal static class CatalogInput
    {
        internal const int MaximumFacts = 512;

        internal static ArgumentException Invalid()
        {
            return new ArgumentException("Invalid, unsupported or unbound catalog input.");
        }

        internal static string Name(object value, int limit = 128)
        {
            string text = value as string;
            if (String.IsNullOrWhiteSpace(text) || text.Length > limit ||
                text.Trim() != text)
                throw Invalid();
            foreach (char c in text)
                if (Char.IsControl(c))
                    throw Invalid();
            return text;
        }

        internal static Dictionary<string, object> Map(object value, int limit, int keyLength = 128,
            HashSet<string> scratch = null)
        {
            if (value != null && value.GetType() == typeof(System.Management.Automation.PSObject))
                value = ((System.Management.Automation.PSObject)value).ImmediateBaseObject;
            if (value == null || (value.GetType() != typeof(Hashtable) && value.GetType() != typeof(OrderedDictionary)))
                throw Invalid();
            var data = (IDictionary)value;
            int count = data.Count;
            if (count > limit)
                throw Invalid();
            var result = new Dictionary<string, object>(count, StringComparer.Ordinal);
            var seen = scratch ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (scratch != null)
                seen.Clear();
            foreach (DictionaryEntry item in data)
            {
                var key = Name(item.Key, keyLength);
                if (!seen.Add(key) || result.Count >= limit)
                    throw Invalid();
                result.Add(key, item.Value);
            }
            return result;
        }

        internal static object Require(Dictionary<string, object> fields, string key)
        {
            object value;
            if (!fields.TryGetValue(key, out value) || value == null)
                throw Invalid();
            return value;
        }

        internal static string[] Names(object input)
        {
            var items = input as object[];
            if (items == null || items.Length > 128)
                throw Invalid();
            var names = new HashSet<string>(StringComparer.Ordinal);
            var ordered = new List<string>();
            foreach (object item in items)
            {
                if (!names.Add(Name(item)))
                    throw Invalid();
                ordered.Add((string)item);
            }
            return ordered.ToArray();
        }

        internal static object NormalizeCount(object value)
        {
            if (value is long && (long)value >= 0 && (long)value <= Int32.MaxValue)
                return (int)(long)value;
            return value;
        }

        internal static object CopyValue(object value)
        {
            if (value == null || value is bool || value is int || value is long ||
                value is Decimal || value is DateTimeOffset || (value is string && ((string)value).Length <= 4096))
                return value;
            var items = value as object[];
            if (items == null || items.Length > 4096)
                throw Invalid();
            var copy = new string[items.Length];
            for (int i = 0; i < items.Length; i++)
                copy[i] = Name(items[i], 4096);
            return copy;
        }
    }

    // A missing key, an invalid list and a valid empty list have distinct legacy outcomes.
    internal sealed class UserRightPolicy
    {
        private readonly Dictionary<string, string[]> approved =
            new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);

        internal UserRightPolicy(object table)
        {
            foreach (var pair in CatalogInput.Map(table, 256))
            {
                var values = pair.Value is string ? new[] { pair.Value } : pair.Value as object[];
                if (values != null && values.Length > 128)
                    throw CatalogInput.Invalid();
                string[] frozen = values == null ? null : new string[values.Length];
                for (int i = 0; frozen != null && i < frozen.Length; i++)
                {
                    string sid = values[i] as string;
                    if (!ValidSid(sid))
                        frozen = null;
                    else
                        frozen[i] = sid.ToUpperInvariant();
                }
                approved.Add(pair.Key, frozen);
            }
        }

        // GroupPolicyObject.IsUserRightSid accepts 32-bit decimal or larger 48-bit
        // hexadecimal authorities followed by one through fifteen UInt32 components.
        internal static bool ValidSid(string sid)
        {
            if (sid == null || sid.Length > 183 || !Regex.IsMatch(sid,
                @"\AS-1-(?:0|[1-9][0-9]{0,9}|0x[0-9a-f]{12})(?:-(?:0|[1-9][0-9]{0,9})){1,15}\z",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                return false;
            string[] parts = sid.Split('-');
            bool hex = parts[2].StartsWith("0x", StringComparison.OrdinalIgnoreCase);
            ulong authority;
            if (!UInt64.TryParse(hex ? parts[2].Substring(2) : parts[2],
                hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None, CultureInfo.InvariantCulture, out authority) ||
                hex != (authority > UInt32.MaxValue))
                return false;
            uint component;
            for (int i = 3; i < parts.Length; i++)
                if (!UInt32.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out component))
                    return false;
            return true;
        }

        internal void Project(string right, Dictionary<string, object> facts)
        {
            string[] sids;
            facts["rightAllowlist.configured"] = approved.TryGetValue(right, out sids);
            facts["rightAllowlist.valid"] = sids != null;
            if (sids != null)
                facts["rightAllowlist.sids"] = sids;
            object input;
            if (facts.TryGetValue("property.setting.sid", out input) && (input == null || input is string))
            {
                string member = ((string)input ?? "").Trim();
                facts["memberSid.valid"] = ValidSid(member);
                facts["property.setting.sid"] = member.ToUpperInvariant();
            }
        }
    }

    // One display record per configured check. Detached decisions need no
    // reference to the rule's bindings, input facts or evaluation buffers.
    internal sealed class CatalogLabels
    {
        internal const int Version = 1;
        internal readonly string Id, CheckId, Family, Severity, Guidance, Kind;

        internal CatalogLabels(Dictionary<string, object> rule)
        {
            Id = CatalogInput.Name(CatalogInput.Require(rule, "id"));
            CheckId = CatalogInput.Name(CatalogInput.Require(rule, "configuredCheckId"));
            Family = CatalogInput.Name(CatalogInput.Require(rule, "family"));
            Kind = CatalogInput.Name(CatalogInput.Require(rule, "kind"));
            Severity = CatalogInput.Name(CatalogInput.Require(rule, "severity"));
            Guidance = CatalogInput.Name(CatalogInput.Require(rule, "guidance"), 1024);
        }
    }

    internal sealed class CatalogRule
    {
        internal readonly CatalogLabels Labels;
        internal string Id { get { return Labels.Id; } }
        internal string CheckId { get { return Labels.CheckId; } }
        internal string Family { get { return Labels.Family; } }
        internal string Kind { get { return Labels.Kind; } }
        internal string Severity { get { return Labels.Severity; } }
        internal string Guidance { get { return Labels.Guidance; } }
        internal readonly bool UsesInventoryReview;
        internal readonly bool Active;
        internal bool UsesPolicy { get; private set; }
        internal readonly HashSet<string> Fields;
        internal readonly string[] Dimensions;
        internal readonly long ExpectedPositions;
        internal readonly bool HasContext;
        private readonly Dictionary<string, object> parameters;
        private readonly Dictionary<string, object> bindings;
        private readonly RulePredicate applies, when;
        private readonly UserRightPolicy rights;
        private string policyProperty;
        private Guid? requiredServicePolicy;
        private readonly string countdown;
        private readonly int passwordAge;
        private readonly Dictionary<string, string[]> prohibitedRoles =
            new Dictionary<string, string[]>(StringComparer.Ordinal);

        private readonly bool projectCredential;
        private readonly HashSet<string> privilegedSids;
        private readonly bool inclusiveInactivity;

        private readonly DomainEvidence reference;
        internal int? LifecycleVersion
        {
            get { return Id == DomainEvidence.Lifecycle && reference != null && BlockReason == null
                ? reference.CatalogVersion : null; }
        }

        internal ExceptionApproval SupportExtension(CatalogRow row, DateTimeOffset at)
        {
            return LifecycleVersion.HasValue ? reference.Extension(CheckId, row, at) : null;
        }

        internal readonly string BlockReason;
        internal readonly bool NeedsApproval;
        internal DomainRoles RoleOverrides;

        internal string ManagedBlock { get; private set; }
        private bool usesMembership;

        internal void BindManaged(CatalogPlan plan)
        {
            usesMembership = Family == "User" && (Fields.Any(CatalogMembership.IsField) ||
                (RoleOverrides != null && RoleOverrides.Fields.Any(CatalogMembership.IsField)));
            if (UsesPolicy && plan.PolicyAuthority == null)
                ManagedBlock = "PolicyAuthorityMissing";
            else if (usesMembership && plan.MembershipAuthority == null)
                ManagedBlock = "MembershipAuthorityMissing";
        }

        internal bool RequiresCurrentInventory
        {
            get { return NeedsApproval || (RoleOverrides != null && RoleOverrides.NeedsInventory); }
        }

        internal string ApprovalFailure(bool expired)
        {
            if (BlockReason != null)
                return BlockReason;
            if (RoleOverrides != null && RoleOverrides.BlockReason != null)
                return RoleOverrides.BlockReason;
            if (ManagedBlock != null)
                return ManagedBlock;
            if (expired && RequiresCurrentInventory)
                return "InventoryExpired";
            return null;
        }

        internal bool AllowsUnlimitedAge
        {
            get
            {
                object value;
                return parameters != null && parameters.TryGetValue("allowNeverExpires", out value) && true.Equals(value);
            }
        }

        internal CatalogRule(object input, bool domainProfile = false, DomainInventory inventory = null,
            bool requirePolicyIds = false, bool hasMembership = false, DomainEvidence evidence = null)
        {
            var rule = CatalogInput.Map(input, 24);
            foreach (var name in rule.Keys)
            {
                switch (name)
                {
                    case "catalog": case "id": case "configuredCheckId": case "definitionVersion":
                    case "enabled": case "family": case "applies": case "when": case "parameters":
                    case "facts": case "requires": case "needsBinding": case "profileBindings":
                    case "each": case "kind": case "severity": case "guidance": case "disabledWhen":
                    case "unit": case "evidenceGate": case "bindings": case "held":
                        break;
                    default: throw CatalogInput.Invalid();
                }
            }
            string source = CatalogInput.Name(CatalogInput.Require(rule, "catalog"));
            Labels = new CatalogLabels(rule);
            if (StringComparer.OrdinalIgnoreCase.Equals(Id, InventoryPlan.Identity) ||
                StringComparer.OrdinalIgnoreCase.Equals(CheckId, InventoryPlan.Identity) ||
                StringComparer.OrdinalIgnoreCase.Equals(Id, InventoryPlan.Dacl) ||
                StringComparer.OrdinalIgnoreCase.Equals(CheckId, InventoryPlan.Dacl))
            {
                // Only the approved reader can supply these facts. A page or caller predicate cannot.
                if (!domainProfile || source != "Domain" || Family != "Domain" || CheckId != Id ||
                    !(Id == InventoryPlan.Identity && Kind == "stateObservation" ||
                      Id == InventoryPlan.Dacl && Kind == "decision") || rule.Count != 10 ||
                    !CatalogLabels.Version.Equals(CatalogInput.Require(rule, "definitionVersion")) ||
                    !(CatalogInput.Require(rule, "enabled") is bool) ||
                    CatalogInput.Map(CatalogInput.Require(rule, "parameters"), 1).Count != 0)
                    throw CatalogInput.Invalid();
                UsesInventoryReview = true;
                Active = (bool)rule["enabled"];
                Fields = new HashSet<string>(StringComparer.Ordinal);
                Dimensions = new string[0];
                bindings = parameters = new Dictionary<string, object>(StringComparer.Ordinal);
                return;
            }
            if (Id == DomainEvidence.Lifecycle && Kind == "decision" && !domainProfile)
                throw CatalogInput.Invalid();
            if (source == "Domain" || DomainEvidence.IsManaged(Id))
            {
                if (!domainProfile || source != "Domain" || !DomainEvidence.IsManaged(Id))
                    throw CatalogInput.Invalid();
            }
            else if (source != "ADEnvironment" && source != "HardeningPlaybook" && source != "ResultantPolicy")
                throw CatalogInput.Invalid();
            if (!Int32.Equals(CatalogLabels.Version, CatalogInput.Require(rule, "definitionVersion")) ||
                !(CatalogInput.Require(rule, "enabled") is bool))
                throw CatalogInput.Invalid();
            Fields = new HashSet<string>(CatalogInput.Names(CatalogInput.Require(rule, "facts")), StringComparer.Ordinal);
            Dimensions = rule.ContainsKey("each") ? CatalogInput.Names(rule["each"]) : new string[0];
            switch (Kind)
            {
                case "decision": case "stateObservation": case "operatorReviewReadiness": case "review":
                case "collectionDiagnostic": case "validationDiagnostic": case "sharedEvidence": case "evidenceGap":
                    break;
                default: throw CatalogInput.Invalid();
            }
            applies = RulePredicate.Compile(CatalogInput.Require(rule, "applies"), Family);
            when = RulePredicate.Compile(CatalogInput.Require(rule, "when"), Family);
            if (!(bool)rule["enabled"])
                return;
            if (rule.ContainsKey("held") || StringComparer.OrdinalIgnoreCase.Equals(Id, "playbook.forest.recycle.bin") ||
                StringComparer.OrdinalIgnoreCase.Equals(Id, "playbook.dc.spooler.disabled.startup") ||
                StringComparer.OrdinalIgnoreCase.Equals(Id, "playbook.dc.spooler.stopped.runtime"))
                throw CatalogInput.Invalid();

            if (inventory != null)
            {
                var declaration = (Hashtable)input;
                NeedsApproval = DomainInventory.DependsOnInventory(declaration);
                BlockReason = inventory.Bind(declaration, requirePolicyIds);
                if (BlockReason != null)
                {
                    // Preserve the requested check and an explicit gap without collecting its fields.
                    Active = true;
                    Fields.Clear();
                    // The declaration identifies the axes even though no
                    // approved selector values can be used for a denominator.
                    if (Dimensions.Length != 0)
                    {
                        var declared = CatalogInput.Map(CatalogInput.Require(rule, "parameters"), 64);
                        var names = rule.ContainsKey("profileBindings") ?
                            CatalogInput.Names(rule["profileBindings"]) : new string[0];
                        HasContext = Dimensions.Any(axis => axis == "requiredGroupId" ?
                            !names.Contains(axis) : !ParameterAxis(axis) || !declared.ContainsKey(axis));
                    }
                    return;
                }
                rule = CatalogInput.Map(declaration, 24);
            }
            parameters = CatalogInput.Map(CatalogInput.Require(rule, "parameters"), 64);
            foreach (string key in parameters.Keys.ToArray())
            {
                if (parameters[key] == null || (parameters[key] is int && (int)parameters[key] < 0) ||
                    parameters[key] is long || parameters[key] is decimal)
                    throw CatalogInput.Invalid();
                if (key == "Policy.AllowedUserRightSids")
                {
                    rights = new UserRightPolicy(parameters[key]);
                    parameters[key] = rights;
                }
                else if (key == "forbiddenRolesByTier")
                {
                    var map = CatalogInput.Map(parameters[key], 256);
                    foreach (var item in map)
                        prohibitedRoles.Add(item.Key, CatalogInput.Names(item.Value));
                    parameters.Remove(key);
                }
                else
                    parameters[key] = PolicyValue(Id, key, parameters[key]);
            }
            bindings = rule.ContainsKey("bindings") ? CatalogInput.Map(rule["bindings"], 64)
                : new Dictionary<string, object>(StringComparer.Ordinal);
            var approved = rule.ContainsKey("profileBindings")
                ? CatalogInput.Names(rule["profileBindings"]) : new string[0];
            if (bindings.Count != approved.Length || !AcceptsBindings(approved))
                throw CatalogInput.Invalid();
            foreach (var name in approved)
            {
                if (ResultantPolicy.IsField(name))
                    throw CatalogInput.Invalid();
                bindings[name] = PolicyValue(Id, name, CatalogInput.Require(bindings, name));
                Fields.Remove(name);
            }
            foreach (string key in CatalogInput.Names(CatalogInput.Require(rule, "needsBinding")))
            {
                if (!parameters.ContainsKey(key) && !bindings.ContainsKey(key))
                    throw CatalogInput.Invalid();
            }
            foreach (var predicate in new[] { applies, when })
            {
                if (predicate.Parameters.Any(key => !parameters.ContainsKey(key)) ||
                    predicate.Fields.Any(key => !Fields.Contains(key) && !bindings.ContainsKey(key)))
                    throw CatalogInput.Invalid();
                predicate.RequireParameters(parameters);
            }
            if (domainProfile)
            {
                // A role flag or a precomputed count is not bound to this domain's approved SID set.
                if (Id == "group.privileged.foreign.member")
                {
                    privilegedSids = new HashSet<string>((string[])parameters["Policy.PrivilegedSids"],
                        StringComparer.OrdinalIgnoreCase);
                    Fields.Remove("privilegedGroup");
                    Fields.Add("groupSid");
                }
                if (Family == "User" && !hasMembership && Fields.Contains("privilegedGroup.count"))
                    BlockReason = "MembershipAuthorityMissing";
                // Legacy lifecycle declarations retain their original evidence-gap semantics.
                if (DomainEvidence.IsManaged(Id) || (Id == DomainEvidence.Lifecycle && Kind == "decision"))
                {
                    DomainEvidence.ValidateDefinition(Id, rule);
                    reference = evidence;
                    NeedsApproval = Id != DomainEvidence.Rotation;
                    BlockReason = reference.Bind(this, parameters, inventory);
                }
                if (Family == "User" && Fields.Remove(DomainDefaults.CredentialField))
                {
                    projectCredential = true;
                    Fields.Add("acctType");
                    Fields.Add("manualServiceIdentity");
                    Fields.Add("managedServiceIdentity");
                }
                if (Id == "playbook.hygiene.dormant.user" || Id == "playbook.hygiene.dormant.computer")
                {
                    object op;
                    inclusiveInactivity = !(rule["when"] is bool) &&
                        CatalogInput.Map(rule["when"], 3).TryGetValue("op", out op) && "gte".Equals(op);
                }
            }
            if (Fields.Remove("personalRemainingDays"))
                countdown = "personalRemainingDays";
            if (Fields.Remove("serviceRemainingDays"))
            {
                if (countdown != null)
                    throw CatalogInput.Invalid();
                countdown = "serviceRemainingDays";
            }
            if (countdown != null)
            {
                var key = countdown == "personalRemainingDays" ? "Policy.UserPasswordAgeDays" : "Policy.ServicePasswordAgeDays";
                passwordAge = (int)CatalogInput.Require(parameters, key);
                Fields.Add("days.pwdLastSet");
            }
            if (Id.StartsWith("gpo.right.", StringComparison.Ordinal))
            {
                if (rights == null || !Dimensions.Contains("right") || bindings.Count != 0)
                    throw CatalogInput.Invalid();
                Fields.Remove("rightAllowlist.configured");
                Fields.Remove("rightAllowlist.valid");
                Fields.Remove("rightAllowlist.sids");
                if (Fields.Remove("memberSid.valid"))
                    Fields.Add("property.setting.sid");
            }
            else if (rights != null)
                throw CatalogInput.Invalid();
            if (rule.ContainsKey("disabledWhen"))
            {
                var disabled = RulePredicate.Compile(rule["disabledWhen"]);
                if (disabled.Fields.Any())
                    throw CatalogInput.Invalid();
                disabled.RequireParameters(parameters);
                bool? skip = disabled.Test(null, parameters);
                if (!skip.HasValue)
                    throw CatalogInput.Invalid();
                if (skip.Value)
                    return;
            }
            RequireOrderedWindow("approvedSupportStartUtc", "approvedSupportLastUtc");
            RequireOrderedWindow("approvedWindowStartUtc", "approvedWindowEndUtc");
            if (Id == "resultant.lockout.attempts")
            {
                object maximum = CatalogInput.Require(parameters, "maximumAttempts");
                if (!(maximum is int) || (int)maximum == 0 || (int)maximum > 65535)
                    throw CatalogInput.Invalid();
            }
            UsesPolicy = applies.Fields.Any(ResultantPolicy.IsField) || when.Fields.Any(ResultantPolicy.IsField);
            if (domainProfile && UsesPolicy && !requirePolicyIds)
                BlockReason = "PolicyAuthorityMissing";
            // Count the frozen product without materializing its combinations.
            // Dimensions not selected by this check must come from the observation.
            long expected = 1;
            foreach (string name in Dimensions)
            {
                object target;
                if (!Selector(name, out target))
                {
                    HasContext = true;
                    continue;
                }
                var choices = target as string[];
                if (choices == null)
                    CatalogInput.Name(target);
                else
                {
                    if (choices.Length == 0)
                        throw CatalogInput.Invalid();
                    foreach (var choice in choices)
                        CatalogInput.Name(choice);
                    expected = checked(expected * choices.Distinct(StringComparer.Ordinal).Count());
                }
                ExpectedPositions = expected;
            }
            Active = true;
        }

        // Approved group IDs can identify distinct subjects. Do not multiply
        // each group by its peers or infer another tier, role, window or level.
        private static bool ParameterAxis(string name)
        {
            switch (name)
            {
                case "auditSubcategory": case "requiredAuditFlag": case "channels":
                case "protocol": case "disallowedVariants": case "right": case "exactTierProperty":
                    return true;
                default: return false;
            }
        }

        private bool Selector(string name, out object target)
        {
            if (ParameterAxis(name))
                return parameters.TryGetValue(name, out target);
            if (name == "requiredGroupId")
                return bindings.TryGetValue(name, out target);
            target = null;
            return false;
        }

        private bool ApprovedTier(string assignment)
        {
            string[] roles;
            string[] pair = assignment.Split('/');
            return pair.Length == 2 && prohibitedRoles.TryGetValue(pair[0], out roles) &&
                roles.Contains(pair[1], StringComparer.Ordinal);
        }

        // A proof names the complementary axes only. The active plan fixes
        // the selector product and a context-only check has one position.
        internal CatalogMap<string> ReadContext(object value)
        {
            var fields = CatalogInput.Map(value, 64);
            var context = new CatalogMap<string>();
            foreach (string name in Dimensions)
            {
                object target;
                if (Selector(name, out target))
                    continue;
                string axis = CatalogInput.Name(CatalogInput.Require(fields, name));
                if (name == "forbiddenRolesByTier" && !ApprovedTier(axis))
                    throw CatalogInput.Invalid();
                context.Add(name, axis);
            }
            if (context.Count != fields.Count || context.Count == 0)
                throw CatalogInput.Invalid();
            return context;
        }

        internal string ContextKey(string subject, CatalogMap<string> context)
        {
            // Check IDs are unique within a plan. Declaration order is fixed
            // and the input contract excludes NUL.
            return CheckId + "\0" + subject + "\0" +
                String.Join("\0", Dimensions.Where(context.ContainsKey).Select(name => context[name]));
        }

        // A scalar parameter selects one slice of the family's observations.
        // Keep the other slices' decisions, but count neither observations nor
        // replays for them. Unapproved list values remain visible as unexpected.
        internal bool IsPosition(ReadOnlyDictionary<string, string> dimensions)
        {
            foreach (string name in Dimensions)
            {
                string observed;
                object target;
                if (!dimensions.TryGetValue(name, out observed))
                    return false;
                // Blocked inventory can leave the rule without bound parameters.
                if (parameters != null && ParameterAxis(name) && parameters.TryGetValue(name, out target) &&
                    target is string && !target.Equals(observed))
                    return false;
            }
            return true;
        }

        // The caller supplies each distinct decision position once, across all
        // admitted pages. A returned position may still have an Unknown verdict.
        internal void RecordPosition(CatalogDecision decision, Dictionary<string, CatalogDimensionGap> index,
            List<CatalogDimensionGap> ordered, CatalogPositionCoverage proof)
        {
            if (proof != null)
            {
                if (!IsPosition(decision.Dimensions))
                    return;
                proof.Observe();
                // Inferred gaps are only for checks without an independent binding.
                if (!proof.Expected.HasValue)
                    return;
            }
            else if (ExpectedPositions == 0)
                return;
            bool admitted = true;
            var context = new CatalogMap<string>();
            foreach (string name in Dimensions)
            {
                string observed;
                bool present = decision.Dimensions.TryGetValue(name, out observed);
                object target;
                if (Selector(name, out target))
                {
                    if (!present || !(target is string ? target.Equals(observed) :
                        ((string[])target).Contains(observed, StringComparer.Ordinal)))
                        admitted = false;
                }
                else
                {
                    if (!present || (name == "forbiddenRolesByTier" && !ApprovedTier(observed)))
                        return;
                    context.Add(name, observed);
                }
            }
            string key = ContextKey(decision.SubjectId, context);
            CatalogDimensionGap group;
            if (!index.TryGetValue(key, out group))
            {
                // An unexpected context cannot enlarge an approved denominator.
                if (proof != null)
                    return;
                group = new CatalogDimensionGap(this, decision.SubjectId, context);
                index.Add(key, group);
                ordered.Add(group);
            }
            if (admitted)
            {
                group.Observe();
                if (proof != null)
                    proof.Match();
            }
        }

        // Compare only active targets within one family. An omitted target adds no constraint.
        internal static void ValidateResultantBounds(IEnumerable<CatalogRule> rules, bool domainProfile)
        {
            int minimumAge = 0, maximumAge = Int32.MaxValue;
            int reset = 0, duration = Int32.MaxValue;
            foreach (var rule in rules)
            {
                switch (rule.Id)
                {
                    case "resultant.age.minimum":
                        minimumAge = Math.Max(minimumAge, (int)CatalogInput.Require(rule.parameters, "minimumDays"));
                        break;
                    case "resultant.age.maximum":
                        int upper = (int)CatalogInput.Require(rule.parameters, "maximumDays");
                        if (!domainProfile || upper != 0 || !rule.AllowsUnlimitedAge)
                            maximumAge = Math.Min(maximumAge, upper);
                        break;
                    case "resultant.lockout.duration":
                    case "resultant.lockout.reset":
                        int minutes = (int)CatalogInput.Require(rule.parameters, "minimumMinutes");
                        if (minutes <= 0)
                            throw CatalogInput.Invalid();
                        if (rule.Id == "resultant.lockout.duration")
                            duration = Math.Min(duration, minutes);
                        else
                            reset = Math.Max(reset, minutes);
                        break;
                }
            }
            // Both domain targets are minima. A longer reset minimum can still be met
            // by a longer lockout. Keep the original catalog validation unchanged.
            if (minimumAge > maximumAge || (!domainProfile && reset > duration))
                throw CatalogInput.Invalid();
        }

        private void RequireOrderedWindow(string start, string end)
        {
            object from, through;
            if (bindings.TryGetValue(start, out from) && bindings.TryGetValue(end, out through) &&
                (DateTimeOffset)from > (DateTimeOffset)through)
                throw CatalogInput.Invalid();
        }

        // Only these reviewed policy inputs can replace a projected field. The
        // operator still supplies the values. Everything else is observation-only.
        private bool AcceptsBindings(string[] names)
        {
            switch (Id)
            {
                case "playbook.gpo.local.users.groups":
                    return names.Length == 3 && names.Contains("approvedAction") &&
                        names.Contains("approvedMembers") &&
                        names.Contains("approvedRemovals");
                case "playbook.attributes.formerly.protected.user.residual.access":
                    return names.Length == 1 && names.Contains("approvedGrantSet");
                case "playbook.attributes.sid.history.approval":
                    return names.Length == 1 && names.Contains("approvedHistorySidsForSubject");
                case "playbook.service.fine.grained.password.policy":
                    return names.Length == 1 && names.Contains("approvedServicePolicyId");
                case "playbook.dc.patch.lifecycle.state":
                    return names.Length == 2 && names.Contains("approvedSupportLastUtc") &&
                        names.Contains("approvedSupportStartUtc");
                case "playbook.tier.ou.placement":
                    return names.Length == 1 && names.Contains("approvedTierOuId");
                case "playbook.tier.fgpp.exact.property":
                    return names.Length == 1 && names.Contains("approvedTierPropertyValue");
                case "playbook.backup.proof.freshness":
                case "playbook.dsrm.rotation":
                    return names.Length == 2 && names.Contains("approvedWindowEndUtc") &&
                        names.Contains("approvedWindowStartUtc");
                case "playbook.service.principal.name.owner":
                    return names.Length == 1 && names.Contains("authorizedServiceAccountIds");
                case "playbook.hygiene.terminated.ad.account":
                    return names.Length == 1 && names.Contains("disableDueUtc");
                case "playbook.dns.aging.and.scavenging.record":
                    return names.Length == 1 && names.Contains("eligibleAgeLimitSeconds");
                case "playbook.dc.pki.certificate.binding":
                    return names.Length == 2 && names.Contains("expectedEndpointId") &&
                        names.Contains("expectedEndpointRole");
                case "playbook.gpo.restricted.groups.memberof":
                case "playbook.gpo.restricted.groups.members":
                    return names.Length == 1 && names.Contains("expectedSidsForOperation");
                case "playbook.gpo.user.rights":
                    return names.Length == 1 && names.Contains("expectedSidsForRight");
                case "playbook.tier.gpo.deployment.configured":
                case "playbook.tier.gpo.deployment.effective":
                    return names.Length == 1 && names.Contains("requiredGroupId");
                case "playbook.tier.gpo.rights":
                    return names.Length == 1 && names.Contains("requiredTierGroupSid");
                case "playbook.tier.fgpp.identity":
                    return names.Length == 1 && names.Contains("requiredTierPolicyId");
                case "playbook.gpo.uac.settings":
                    return names.Length == 1 && names.Contains("requiredUacValue");
                case "playbook.dc.installed.update.deadline":
                    return names.Length == 1 && names.Contains("requiredUpdateDeadlineUtc");
                case "playbook.backup.identity.rights":
                    return names.Length == 1 && names.Contains("requiredWorkloadRights");
                case "playbook.dc.pending.reboot":
                    return names.Length == 1 && names.Contains("restartDeadlineUtc");
                default:
                    return names.Length == 0;
            }
        }

        internal static object PolicyValue(string id, string key, object raw)
        {
            object value = CatalogInput.CopyValue(raw);
            if (key.EndsWith("Utc", StringComparison.Ordinal))
            {
                if (!(value is DateTimeOffset))
                    throw CatalogInput.Invalid();
                return value;
            }
            switch (key)
            {
                case "Policy.RequireLdapClientSigning": case "Policy.RequireLdapServerSigning":
                case "Policy.AllowPasswordNeverExpires": case "roleRequirementApplies": case "required":
                case "allowNeverExpires": case "allowAdministratorOnly": case "requireComplexity": case "allow":
                    if (!(value is bool))
                        throw CatalogInput.Invalid();
                    break;
                case "approvedTierPropertyValue":
                    if (!(value is bool) && !(value is int && (int)value >= 0) && !(value is string))
                        throw CatalogInput.Invalid();
                    return value is string ? CatalogInput.Name(value) : value;
                case "expected":
                    if (id.EndsWith("enabled", StringComparison.Ordinal) ? !(value is bool) : !(value is string[]))
                        throw CatalogInput.Invalid();
                    break;
                case "Policy.PrivilegedSids": case "Policy.AllowedAnonymousPipes":
                case "approvedExactPaths": case "approvedPipeNames": case "approvedSids": case "auditSubcategory":
                case "builtinSids": case "channels": case "disallowedVariants": case "protocol": case "requiredAuditFlag":
                case "allowedDestinations": case "approvedGrantSet": case "approvedHistorySidsForSubject":
                case "approvedManagerIds": case "approvedMembers": case "approvedOwnerIds": case "approvedRemovals":
                case "approvedSubtreeRoots": case "approvedTrustRootIds": case "approvedUpdaterIds":
                case "approvedWorkloadIds": case "authorizedServiceAccountIds": case "authorizedSids":
                case "expectedSidsForOperation": case "expectedSidsForRight": case "groupBindings":
                case "prohibitedPathClasses": case "requiredWorkloadRights":
                    if (!(value is string[]))
                        throw CatalogInput.Invalid();
                    break;
                case "approvedAction": case "approvedFilteringMode": case "approvedHostId": case "approvedMode":
                case "exactTierProperty": case "approvedPrincipalId": case "approvedServicePolicyId": case "approvedTierOuId":
                case "expectedEndpointId": case "expectedEndpointRole": case "requiredGroupId": case "requiredRoleSid":
                case "requiredRootPeer": case "requiredTierGroupSid": case "requiredTierPolicyId": case "approvedCadence":
                case "approvedDirection": case "approvedTrustType": case "expectedBuiltInBehavior": case "expectedConsentBehavior":
                case "requiredMemberMode": case "requiredUsage": case "right":
                    return CatalogInput.Name(value, 4096);
                default:
                    if (!(value is int) || (int)value < 0)
                        throw CatalogInput.Invalid();
                    break;
            }
            return value;
        }

        private bool Permits(Dictionary<string, object> facts, string parameter, string field)
        {
            object values, selected;
            if (!parameters.TryGetValue(parameter, out values) || !facts.TryGetValue(field, out selected))
                return true;
            return values is string[] && selected is string &&
                Array.IndexOf((string[])values, (string)selected) >= 0;
        }

        internal void BindMembership(CatalogMembership membership)
        {
            if (Family == "User" && (Fields.Contains("privilegedGroup.count") || Fields.Contains("privilegeResolution")))
                membership.Bind(CatalogInput.Require(parameters, "Policy.PrivilegedSids") as string[]);
        }

        internal void BindPolicy()
        {
            if (!UsesPolicy)
                return;
            foreach (var name in new[] { "requiredTierPolicyId", "approvedServicePolicyId" })
            {
                object value;
                if (!bindings.TryGetValue(name, out value))
                    continue;
                Guid id;
                if (!Guid.TryParseExact(value as string, "D", out id) || id == Guid.Empty)
                    throw CatalogInput.Invalid();
                bindings[name] = id.ToString("D");
                if (name == "approvedServicePolicyId" && Family == "ServiceIdentity" && Kind == "decision" &&
                    Id == "playbook.service.fine.grained.password.policy" &&
                    when.TestsDifferentReference("resultant.policyId", name))
                    requiredServicePolicy = id;
            }
            // The dimension identifies the exact property. A generic propertyValue
            // in a reply cannot stand in for that field.
            if (Fields.Remove("resultant.propertyValue"))
            {
                policyProperty = CatalogInput.Name(CatalogInput.Require(parameters, "exactTierProperty"));
                if (!Dimensions.Contains("exactTierProperty") ||
                    !ResultantPolicy.Admitted(policyProperty, CatalogInput.Require(bindings, "approvedTierPropertyValue")))
                    throw CatalogInput.Invalid();
                Fields.Add(policyProperty);
            }
        }

        private Dictionary<string, int> layout;
        private KeyValuePair<string, int>[] slots;

        // Bind only the rule's authorized fields once the family projection is final.
        internal void BindColumns(Dictionary<string, int> columns)
        {
            if (Fields.Count == 0)
                return;
            var selected = new KeyValuePair<string, int>[Fields.Count];
            int next = 0;
            foreach (string name in Fields)
            {
                int position;
                if (!columns.TryGetValue(name, out position))
                    return;
                selected[next++] = new KeyValuePair<string, int>(name, position);
            }
            layout = columns;
            slots = selected;
        }

        internal CatalogDecision Decide(CatalogRow row, Dictionary<string, object> scratch = null,
            bool ignoreRoles = false, DateTimeOffset at = default(DateTimeOffset), string blocked = null)
        {
            if (blocked != null && reference == null)
                return new CatalogDecision(this, row, "Unknown", blocked);
            foreach (string name in Dimensions)
                if (!row.Dimensions.ContainsKey(name))
                    return new CatalogDecision(this, row, "Unknown", "MissingDimension");
            if (!row.Qualified || row.Conflict)
                return new CatalogDecision(this, row, "Unknown", row.Conflict ? "ConflictingIdentity" : "UnqualifiedEvidence");
            if (row.UnboundPage && (UsesPolicy || usesMembership))
                return new CatalogDecision(this, row, "Unknown", UsesPolicy ? "PolicyUnverified" : "MembershipUnverified");

            // Do not expose another rule's inputs or allow observed facts to overwrite approved policy.
            var facts = scratch ?? new Dictionary<string, object>(StringComparer.Ordinal);
            facts.Clear();
            foreach (var binding in bindings)
                facts.Add(binding.Key, binding.Value);
            if (!row.CopyColumns(layout, slots, facts))
            {
                foreach (string key in Fields)
                {
                    object value;
                    if (row.TryRead(key, out value))
                        facts.Add(key, value);
                }
            }
            if (privilegedSids != null)
            {
                object sid;
                if (facts.TryGetValue("groupSid", out sid) && UserRightPolicy.ValidSid(sid as string))
                    facts.Add("privilegedGroup", privilegedSids.Contains((string)sid));
            }
            if (projectCredential)
                facts.Add(DomainDefaults.CredentialField, DomainDefaults.CredentialClass(facts));
            // A role must not re-enter evaluation without the inventory block.
            if (RoleOverrides != null && !ignoreRoles && blocked == null)
                return RoleOverrides.Decide(row, facts);
            // A domain default cannot satisfy a required fine-grained assignment.
            if (row.Policy != null && row.Policy.Basis == "Default")
            {
                if (Id == "playbook.tier.fgpp.identity" &&
                    !row.Policy.PolicyId.ToString("D").Equals(bindings["requiredTierPolicyId"]))
                    return new CatalogDecision(this, row, "Finding", "RequiredPolicyAbsent");
                if (policyProperty != null)
                    return new CatalogDecision(this, row, "Unknown", "NoFineGrainedPolicyProperty");
            }
            object policyValue;
            if (policyProperty != null && facts.TryGetValue(policyProperty, out policyValue))
                facts.Add("resultant.propertyValue", policyValue);
            object elapsed;
            if (countdown != null && facts.TryGetValue("days.pwdLastSet", out elapsed))
            {
                if (elapsed is int && (int)elapsed >= 0)
                    facts.Add(countdown, passwordAge - (int)elapsed);
                else if (elapsed is long && (long)elapsed >= 0)
                    facts.Add(countdown, passwordAge - (long)elapsed);
            }
            foreach (var dimension in Dimensions)
            {
                object choices;
                if (parameters.TryGetValue(dimension, out choices) && choices is string &&
                    !choices.Equals(row.Dimensions[dimension]))
                {
                    // A different label alone cannot establish a qualified observation.
                    if (facts.Count == 0)
                        return new CatalogDecision(this, row, "Unknown", "UnverifiedSelection");
                    return new CatalogDecision(this, row, "NotApplicable", "OutsideRuleScope");
                }
                string selector = dimension == "disallowedVariants" ? "selectedVariant" :
                    dimension == "dialect" ? "applicableDialect" : dimension;
                object observed;
                if (facts.TryGetValue(selector, out observed) && !row.Dimensions[dimension].Equals(observed))
                    return new CatalogDecision(this, row, "Unknown", "ConflictingSelection");
                if (parameters.TryGetValue(dimension, out choices) && choices is string[] &&
                    !((string[])choices).Contains(row.Dimensions[dimension], StringComparer.Ordinal))
                    return new CatalogDecision(this, row, "Unknown", "UnapprovedDimension");
            }
            if (Id == "playbook.tier.boundary")
            {
                string assignment;
                if (!row.Dimensions.TryGetValue("forbiddenRolesByTier", out assignment))
                    return new CatalogDecision(this, row, "Unknown", "MissingDimension");
                if (!ApprovedTier(assignment))
                    return new CatalogDecision(this, row, "Unknown", "UnapprovedDimension");
            }
            if (Id == "playbook.gpo.uac.settings")
            {
                string control;
                if (!row.Dimensions.TryGetValue("uacControl", out control))
                    return new CatalogDecision(this, row, "Unknown", "MissingDimension");
                if (control != "EnableLUA")
                {
                    object mode;
                    if (!facts.TryGetValue("controllingModeForDependentSetting", out mode) || !(mode is bool))
                        return new CatalogDecision(this, row, "Unknown", "ControllingModeUnverified");
                    if (!(bool)mode)
                        return new CatalogDecision(this, row, "NotApplicable", "ControllingModeDisabled");
                }
            }
            if (rights != null)
                rights.Project(row.Dimensions["right"], facts);
            if (!Permits(facts, "disallowedVariants", "selectedVariant") || !Permits(facts, "protocol", "protocol"))
                return new CatalogDecision(this, row, "Unknown", "UnapprovedDimension");
            bool? applicable = applies.Test(facts, parameters);
            if (applicable == false)
                return new CatalogDecision(this, row, "NotApplicable", "OutsideRuleScope");
            if (UsesPolicy && row.RequiresPolicy && row.Policy == null)
                return new CatalogDecision(this, row, "Unknown", "PolicyUnverified");
            if (!applicable.HasValue)
                return new CatalogDecision(this, row, "Unknown", "ApplicabilityUnverified");
            if (reference != null)
            {
                string issue = blocked ?? reference.Project(Id, row, facts, at);
                if (issue != null)
                    return new CatalogDecision(this, row, "Unknown", issue);
            }
            // A proven default excludes a distinct required assignment. It supplies no fine-grained policy ID.
            object manual, required;
            if (requiredServicePolicy.HasValue && row.Policy != null && row.Policy.Basis == "Default" &&
                row.Policy.PolicyId != requiredServicePolicy.Value &&
                facts.TryGetValue("manualServiceIdentity", out manual) && true.Equals(manual) &&
                facts.TryGetValue("manualFineGrainedRequirement", out required) && true.Equals(required))
                return new CatalogDecision(this, row, "Finding", "RequiredPolicyAbsent");
            if (Id == "policy.lockout.threshold" || Id == "gpo.account.lockout.threshold")
            {
                // Match the stored LockoutBadCount range in ADAnalyzerGpoPolicyEvaluator.EvaluateAccount.
                // Normalize only this rule's copy for the typed zero comparison.
                object raw;
                if (!facts.TryGetValue("property.setting.value", out raw) || !(raw is int || raw is long))
                    return new CatalogDecision(this, row, "Unknown", "InsufficientEvidence");
                long count = raw is int ? (int)raw : (long)raw;
                if (count < 0 || count > 65536)
                    return new CatalogDecision(this, row, "Unknown", "InsufficientEvidence");
                facts["property.setting.value"] = (int)count;
            }
            bool? match = when.Test(facts, parameters);
            if (!match.HasValue || !Sufficient(facts, match.Value))
                return new CatalogDecision(this, row, "Unknown", "InsufficientEvidence");
            if (Kind == "evidenceGap" && match.Value)
                return new CatalogDecision(this, row, "Unknown", "AdditionalEvidenceRequired");
            string outcome;
            if (Kind == "decision")
                outcome = match.Value ? "Finding" : "ScopedNonfinding";
            else if (!match.Value)
                outcome = "NotObserved";
            else if (Kind == "validationDiagnostic" || Kind == "collectionDiagnostic")
                outcome = "Diagnostic";
            else if (Kind == "review" || Kind == "operatorReviewReadiness")
                outcome = "Review";
            else
                outcome = "Observed";
            return new CatalogDecision(this, row, outcome, match.Value ? "ConditionMet" : "ConditionNotMet");
        }

        private bool Sufficient(Dictionary<string, object> facts, bool match)
        {
            object value;
            switch (Id)
            {
                case "resultant.lockout.duration":
                case "playbook.hygiene.lockout.auto.unlock":
                    if (!facts.TryGetValue("resultant.unlockMode", out value))
                        return false;
                    if (value as string == "AdministratorOnly")
                        return !facts.TryGetValue("resultant.durationMinutes", out value) || Int32.Equals(0, value);
                    return value as string == "Timed" && facts.TryGetValue("resultant.durationMinutes", out value) &&
                        value is int && (int)value > 0;
                case "playbook.backup.proof.freshness":
                case "playbook.dsrm.rotation":
                    string eventName = Id == "playbook.backup.proof.freshness"
                        ? "newestSuccessAtWindowEndUtc" : "lastRotationAtWindowEndUtc";
                    object end;
                    return facts.TryGetValue(eventName, out value) && value is DateTimeOffset &&
                        bindings.TryGetValue("approvedWindowEndUtc", out end) && end is DateTimeOffset &&
                        (DateTimeOffset)value <= (DateTimeOffset)end;
                case "playbook.hygiene.membership.threshold":
                    return match || (facts.TryGetValue("membershipComplete", out value) && true.Equals(value));
                case "user.personal.privileged.membership":
                case "user.service.privileged.membership":
                    return match || (facts.TryGetValue("privilegeResolution", out value) && value as string == "Complete");
                case "user.admincount.without.privileged.membership":
                    return (facts.TryGetValue("privilegeResolution", out value) && value as string == "Complete") ||
                        (facts.TryGetValue("privilegedGroup.count", out value) && value is int && (int)value > 0);
                case "playbook.dc.audit.delivery":
                    if (!facts.TryGetValue("collectorMatch", out value))
                        return false;
                    // A complete interval beyond the deadline can prove a miss, never timely delivery.
                    if (value as string == "NoMatch")
                        return match;
                    return value as string == "Delivered" && facts.TryGetValue("deliveryDelaySeconds", out value) &&
                        (value is int && (int)value >= 0 || value is long && (long)value >= 0 ||
                        value is decimal && (decimal)value >= 0);
                case "playbook.dc.ntp.measured.offset":
                    return Interval(facts, "absoluteOffsetLowerBoundMs", "absoluteOffsetUpperBoundMs", "maxAbsoluteOffsetMs", match);
                case "playbook.hygiene.dormant.user":
                case "playbook.hygiene.dormant.computer":
                    return Interval(facts, "confirmedInactivityLowerBoundDays", "confirmedInactivityUpperBoundDays", "limitDays", match);
                case "playbook.dc.effective.named.network.denial":
                    if (match)
                        return true;
                    object tokens, denies;
                    if (!facts.TryGetValue("principalDenyTokenSids", out tokens) ||
                        !facts.TryGetValue("effectiveNetworkAccessDenySids", out denies) ||
                        !(tokens is string[]) || !(denies is string[]))
                        return false;
                    return new HashSet<string>((string[])tokens, StringComparer.Ordinal).Overlaps((string[])denies);
                default:
                    return true;
            }
        }

        private bool Interval(Dictionary<string, object> facts, string lower, string upper, string limit, bool match)
        {
            object lo, hi, threshold;
            if (!facts.TryGetValue(lower, out lo) || !(lo is int) || (int)lo < 0 ||
                !parameters.TryGetValue(limit, out threshold) || !(threshold is int))
                return false;
            if (!facts.TryGetValue(upper, out hi))
                return match;
            return hi is int && (int)hi >= (int)lo &&
                (match || (inclusiveInactivity ? (int)hi < (int)threshold : (int)hi <= (int)threshold));
        }
    }

    // Keep the runtime probe out of the profile, the provider and the page loop.
    internal static class CatalogMemory
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct MemoryStatus
        {
            internal uint Length, Load;
            internal ulong TotalPhysical, AvailablePhysical, TotalCommit, AvailableCommit;
            internal ulong TotalVirtual, AvailableVirtual, ExtendedVirtual;
        }

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);

        internal static int ForCollection(int ceiling)
        {
            if (!Environment.Is64BitProcess)
                return Math.Min(ceiling, CatalogPlan.DefaultRetainedBytes);

            long available = Int64.MaxValue;
            if (Environment.OSVersion.Platform == PlatformID.Win32NT)
            {
                var status = new MemoryStatus();
                status.Length = (uint)Marshal.SizeOf(typeof(MemoryStatus));
                if (!GlobalMemoryStatusEx(ref status))
                    return Math.Min(ceiling, CatalogPlan.DefaultRetainedBytes);
                available = (long)Math.Min(status.AvailablePhysical, status.AvailableCommit);
            }

            // Windows PowerShell's .NET Framework has no GetGCMemoryInfo.
            var method = typeof(GC).GetMethod("GetGCMemoryInfo", Type.EmptyTypes);
            if (method != null)
            {
                var info = method.Invoke(null, null);
                long limit = (long)info.GetType().GetProperty("TotalAvailableMemoryBytes").GetValue(info, null);
                if (limit > 0)
                    available = Math.Min(available, limit - GC.GetTotalMemory(false));
            }
            if (available == Int64.MaxValue)
                return Math.Min(ceiling, CatalogPlan.DefaultRetainedBytes);
            return Allowance(ceiling, available);
        }

        internal static int Allowance(int ceiling, long available)
        {
            // Leave room for the host, transient page work and other processes.
            return (int)Math.Min(ceiling, Math.Max(0L, available) / 4);
        }
    }

    public sealed class CatalogPlan
    {
        internal readonly Dictionary<string, int> DimensionChecks = new Dictionary<string, int>(StringComparer.Ordinal);
        internal readonly Dictionary<string, CatalogRule> PositionChecks =
            new Dictionary<string, CatalogRule>(StringComparer.Ordinal);
        internal readonly Dictionary<string, List<CatalogRule>> Rules =
            new Dictionary<string, List<CatalogRule>>(StringComparer.Ordinal);
        private readonly Dictionary<string, ReadOnlyCollection<string>> independentFields =
            new Dictionary<string, ReadOnlyCollection<string>>(StringComparer.Ordinal);
        private readonly Dictionary<string, ReadOnlyCollection<string>> projections =
            new Dictionary<string, ReadOnlyCollection<string>>(StringComparer.Ordinal);
        public string ProfileId { get; private set; }
        public string ScopeId { get; private set; }
        public string ReaderViewId { get; private set; }
        public ReadOnlyCollection<string> Families { get; private set; }
        public ReadOnlyCollection<string> ActiveChecks { get; private set; }
        public ReadOnlyCollection<string> DisabledChecks { get; private set; }

        public int PageSize { get { return 256; } }
        public PolicyAuthority PolicyAuthority { get; private set; }
        public PolicyAuthority MembershipAuthority { get; private set; }
        internal readonly CatalogMembership Membership;
        public ReadOnlyDictionary<string, PopulationBinding> PopulationBindings { get; private set; }
        public int MaximumPageAttempts { get; private set; }

        public bool UsesAutomaticPaging()
        {
            return MaximumPageAttempts == 0;
        }
        public int MaximumRetainedBytes { get; private set; }
        internal const int DefaultRetainedBytes = 512 * 1024 * 1024;
        internal const int MaximumDeclarations = 4096;

        internal readonly DomainPolicy Domain;
        internal readonly string InventoryOperation;
        internal readonly bool ManagedWorker;
        internal readonly Dictionary<string, CatalogLabels> CheckOwners =
            new Dictionary<string, CatalogLabels>(StringComparer.OrdinalIgnoreCase);
        public string DomainId { get { return Domain == null ? null : Domain.DomainId; } }
        public string InventorySourceId { get { return Domain == null ? null : Domain.Inventory.PinnedSource; } }
        public int? InventoryVersion { get { return Domain == null ? null : Domain.Inventory.PinnedVersion; } }
        public int? LifecycleVersion { get; private set; }

        internal CatalogPlan(string profile, string scope, string view, string[] families, object[] declarations,
            int? maximumPageAttempts = null, int maximumRetainedBytes = DefaultRetainedBytes,
            PolicyAuthority policyAuthority = null, PolicyAuthority membershipAuthority = null,
            DomainPolicy domain = null, object bindings = null, bool managedWorker = false)
        {
            ManagedWorker = managedWorker;
            Domain = domain;
            PolicyAuthority = policyAuthority;
            MembershipAuthority = membershipAuthority;
            if (membershipAuthority != null)
            {
                if (policyAuthority != null && (membershipAuthority.SourceId != policyAuthority.SourceId ||
                    membershipAuthority.DomainId != policyAuthority.DomainId ||
                    membershipAuthority.ForestId != policyAuthority.ForestId))
                    throw CatalogInput.Invalid();
                Membership = new CatalogMembership();
            }
            if (maximumRetainedBytes < 1)
                throw CatalogInput.Invalid();
            MaximumRetainedBytes = maximumRetainedBytes;
            // As on the Domain plan, zero represents an omitted total only.
            MaximumPageAttempts = maximumPageAttempts.GetValueOrDefault();
            ProfileId = CatalogInput.Name(profile);
            ScopeId = CatalogInput.Name(scope);
            ReaderViewId = CatalogInput.Name(view);
            if (families == null || families.Length == 0 || families.Length > 128 ||
                declarations == null || declarations.Length > MaximumDeclarations)
                throw CatalogInput.Invalid();
            if (maximumPageAttempts.HasValue && maximumPageAttempts.Value < families.Length)
                throw CatalogInput.Invalid();
            Families = Plan.Freeze(families);
            var selected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string family in Families)
            {
                if (!selected.Add(CatalogInput.Name(family)))
                    throw CatalogInput.Invalid();
                Rules.Add(family, new List<CatalogRule>());
            }
            var approved = new CatalogMap<PopulationBinding>();
            if (bindings != null)
            {
                foreach (var binding in CatalogInput.Map(bindings, Families.Count))
                {
                    var value = new PopulationBinding(binding.Value, ReaderViewId);
                    if (!Rules.ContainsKey(binding.Key) ||
                        (binding.Key == "User" &&
                            ((policyAuthority != null && policyAuthority.SourceId != value.SourceId) ||
                             (membershipAuthority != null && membershipAuthority.SourceId != value.SourceId))))
                        throw CatalogInput.Invalid();
                    approved.Add(binding.Key, value);
                }
                if (approved.Count == 0)
                    throw CatalogInput.Invalid();
            }
            PopulationBindings = approved.Freeze();
            if (managedWorker && PopulationBindings.Count != Families.Count)
                throw CatalogInput.Invalid();
            var active = new List<string>();
            var disabled = new List<string>();
            var evidence = domain == null ? null : new DomainEvidence(domain.DomainId, ScopeId);
            foreach (object item in declarations)
            {
                var rule = new CatalogRule(item, domain != null,
                    domain == null ? null : domain.Inventory, policyAuthority != null, Membership != null, evidence);
                if (CheckOwners.ContainsKey(rule.CheckId))
                    throw CatalogInput.Invalid();
                CheckOwners.Add(rule.CheckId, rule.Labels);
                if (!rule.Active)
                {
                    disabled.Add(rule.CheckId);
                    continue;
                }
                if (rule.UsesInventoryReview)
                {
                    // One independent review authorizes exactly one enabled operation.
                    if (!managedWorker || InventoryOperation != null)
                        throw CatalogInput.Invalid();
                    InventoryOperation = rule.Id;
                }
                if (!Rules.ContainsKey(rule.Family))
                    throw CatalogInput.Invalid();
                if (policyAuthority != null)
                    rule.BindPolicy();
                if (Membership != null)
                    rule.BindMembership(Membership);
                if (rule.LifecycleVersion.HasValue)
                    LifecycleVersion = rule.LifecycleVersion;
                Rules[rule.Family].Add(rule);
                active.Add(rule.CheckId);
            }
            if (domain != null)
            {
                DomainRoles.Bind(domain.Roles, declarations, Rules.Values.SelectMany(items => items),
                    domain.Inventory, policyAuthority != null, Membership != null, evidence);
                domain.Roles = null;
                domain.Inventory.ReleaseInputs();
            }
            ActiveChecks = Plan.Freeze(active);
            DisabledChecks = Plan.Freeze(disabled);
            foreach (var family in PopulationBindings)
            {
                foreach (string id in family.Value.PositionChecks)
                {
                    var rule = Rules[family.Key].FirstOrDefault(item => item.CheckId == id);
                    if (rule == null || !rule.HasContext || rule.Dimensions.Length > 64)
                        throw CatalogInput.Invalid();
                    PositionChecks.Add(id, rule);
                }
            }
            foreach (var family in Rules)
            {
                CatalogRule.ValidateResultantBounds(family.Value.Where(r =>
                    r.BlockReason == null || r.BlockReason == "PolicyAuthorityMissing"), domain != null);
                DimensionChecks.Add(family.Key, family.Value.Count(item =>
                    item.ExpectedPositions != 0 || PositionChecks.ContainsKey(item.CheckId)));
                if (managedWorker)
                    foreach (var rule in family.Value)
                        rule.BindManaged(this);
                var fields = SelectFields(family.Value);
                if (managedWorker && policyAuthority != null && fields.Any(ResultantPolicy.IsField) &&
                    PopulationBindings[family.Key].SourceId != policyAuthority.SourceId)
                    throw CatalogInput.Invalid();
                projections.Add(family.Key, fields);
                if (domain != null && family.Value.Any(rule => rule.RequiresCurrentInventory))
                    independentFields.Add(family.Key, SelectFields(family.Value.Where(rule => !rule.RequiresCurrentInventory)));
                var positions = new Dictionary<string, int>(StringComparer.Ordinal);
                foreach (string field in fields)
                    positions.Add(field, positions.Count);
                columns.Add(family.Key, positions);
                foreach (var rule in family.Value)
                    rule.BindColumns(positions);
            }
        }

        private readonly Dictionary<string, Dictionary<string, int>> columns =
            new Dictionary<string, Dictionary<string, int>>(StringComparer.Ordinal);

        // Union still-eligible rules. Removing every field of an expired
        // check would also remove shared inputs needed by an independent peer.
        private static ReadOnlyCollection<string> SelectFields(IEnumerable<CatalogRule> rules)
        {
            var fields = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var rule in rules)
            {
                if (rule.ManagedBlock != null)
                    continue;
                if (rule.RoleOverrides != null && (rule.BlockReason != null || rule.RoleOverrides.BlockReason != null))
                    continue;
                fields.UnionWith(rule.Fields);
                if (rule.RoleOverrides != null)
                    fields.UnionWith(rule.RoleOverrides.Fields);
            }
            if (fields.Count > CatalogInput.MaximumFacts)
                throw CatalogInput.Invalid();
            return Plan.Freeze(fields);
        }

        internal ReadOnlyCollection<string> FieldsForPage(string family, bool expired)
        {
            ReadOnlyCollection<string> subset;
            return expired && independentFields.TryGetValue(family, out subset) ? subset : projections[family];
        }

        internal Dictionary<string, int> Columns(string family)
        {
            return columns[family];
        }

        // An active but blocked check can have no requested fields.
        public ReadOnlyCollection<string> ActiveChecksFor(string family)
        {
            List<CatalogRule> rules;
            if (family == null || !Rules.TryGetValue(family, out rules))
                throw CatalogInput.Invalid();
            return Plan.Freeze(rules.Select(rule => rule.CheckId));
        }

        public ReadOnlyCollection<string> RequiredFacts(string family)
        {
            if (family == null || !Rules.ContainsKey(family))
                throw CatalogInput.Invalid();
            return projections[family];
        }
    }

    // ReadOnlyDictionary can expose its backing map via ICollection.SyncRoot,
    // including on Keys and Values. Keep the synchronization object separate.
    internal sealed class CatalogMap<T> : Dictionary<string, T>, ICollection
    {
        private readonly object gate = new object();
        object ICollection.SyncRoot { get { return gate; } }

        internal CatalogMap() : base(StringComparer.Ordinal) { }

        internal ReadOnlyDictionary<string, T> Freeze()
        {
            return new ReadOnlyDictionary<string, T>(this);
        }
    }

    internal sealed class CatalogRow
    {
        internal readonly string Family, Subject, EvidenceId;
        internal readonly bool Qualified;
        internal readonly bool RequiresPolicy;
        internal readonly bool UnboundPage;
        internal PolicyReference Policy { get; private set; }
        internal bool Conflict;
        // Preserve the first row's qualification for its facts. A disputed
        // position may still contain a qualified encounter in either order.
        private enum Dispute : byte { None, UnqualifiedOnly, QualifiedSeen }
        private Dispute dispute;
        internal bool IdentityConflict { get { return dispute != Dispute.None; } }
        internal bool QualifiedEncounter { get { return Qualified || dispute == Dispute.QualifiedSeen; } }
        internal CatalogMembership.Paths Links;
        private bool linksDisputed;
        // All rows in this family share one field index. A missing cell must
        // remain distinguishable from a qualified, explicitly null reading.
        private static readonly object ExplicitNull = new object();
        private readonly Dictionary<string, int> columns;
        private readonly object[] cells;
        private readonly Dictionary<string, object> domainFacts;
        internal readonly ReadOnlyDictionary<string, string> Dimensions;
        internal string InstanceKey { get; private set; }

        // The full tuple is required for comparison through the last page.
        // Family, subject and all dimensions remain on the sealed row.
        internal void ReleaseInstanceKey()
        {
            InstanceKey = null;
        }

        private static readonly ReadOnlyDictionary<string, string> NoDimensions =
            new CatalogMap<string>().Freeze();

        // The Domain collector already qualified this family and subject. Project only
        // the current descriptor's authorized facts from its immutable account row.
        internal CatalogRow(string family, Guid subject, Guid collectionId, Dictionary<string, object> facts,
            CatalogRule groupRule = null)
        {
            Family = family;
            Subject = subject.ToString("D");
            InstanceKey = Family + "\0" + Subject + "\0";
            EvidenceId = collectionId.ToString("D") + "/" + Subject;
            Dimensions = NoDimensions;
            Qualified = true;
            domainFacts = facts;
            if (groupRule != null)
            {
                // Cross-check related selectors before isolating this declaration's inputs.
                NormalizeGroup();
                foreach (string name in facts.Keys.ToArray())
                    if (!groupRule.Fields.Contains(name)) facts.Remove(name);
            }
        }

        internal bool TryRead(string name, out object value)
        {
            if (domainFacts != null)
                return domainFacts.TryGetValue(name, out value);
            int position;
            if (columns.TryGetValue(name, out position))
                return ReadCell(position, out value);
            value = null;
            return false;
        }

        private bool ReadCell(int position, out object value)
        {
            object cell = cells[position];
            value = Object.ReferenceEquals(cell, ExplicitNull) ? null : cell;
            return cell != null;
        }

        internal bool CopyColumns(Dictionary<string, int> layout, KeyValuePair<string, int>[] slots,
            Dictionary<string, object> facts)
        {
            // Standalone Domain rows and role variants can lack a bound layout.
            if (slots == null || !Object.ReferenceEquals(columns, layout))
                return false;
            foreach (var slot in slots)
            {
                object value;
                if (ReadCell(slot.Value, out value))
                    facts.Add(slot.Key, value);
            }
            return true;
        }

        internal static void RequireView(Dictionary<string, object> input, CatalogPlan plan)
        {
            if (CatalogInput.Name(CatalogInput.Require(input, "ScopeId")) != plan.ScopeId ||
                CatalogInput.Name(CatalogInput.Require(input, "ReaderViewId")) != plan.ReaderViewId)
                throw CatalogInput.Invalid();
        }

        internal CatalogRow(Dictionary<string, object> input, string family, CatalogPlan plan, CatalogPageRequest request,
            PolicyVersions versions, HashSet<string> keys)
        {
            RequireView(input, plan);
            Family = CatalogInput.Name(CatalogInput.Require(input, "Family"));
            if (family != null && Family != family)
                throw CatalogInput.Invalid();
            Subject = CatalogInput.Name(CatalogInput.Require(input, "SubjectId"), 256);
            EvidenceId = CatalogInput.Name(CatalogInput.Require(input, "EvidenceId"));
            if (!plan.Rules.ContainsKey(Family) || !(CatalogInput.Require(input, "Qualified") is bool))
                throw CatalogInput.Invalid();
            Dimensions = NoDimensions;
            if (input.ContainsKey("Dimensions"))
            {
                var dimensions = new SortedDictionary<string, string>(StringComparer.Ordinal);
                foreach (var pair in CatalogInput.Map(input["Dimensions"], 64))
                    dimensions.Add(pair.Key, CatalogInput.Name(pair.Value));
                if (dimensions.Count != 0)
                    Dimensions = new ReadOnlyDictionary<string, string>(dimensions);
            }
            // Names cannot contain NUL. The tuple retains assignment and setting positions.
            InstanceKey = Family + "\0" + Subject + "\0";
            if (Dimensions.Count != 0)
                InstanceKey += String.Join("\0", Dimensions.Select(pair => pair.Key + "\0" + pair.Value));
            Qualified = (bool)input["Qualified"];
            var observed = CatalogInput.Map(CatalogInput.Require(input, "Facts"), CatalogInput.MaximumFacts, scratch: keys);
            columns = plan.Columns(Family);
            cells = new object[columns.Count];
            if (!Qualified)
                return;
            // A managed Group or Default candidate needs the graph, never a scalar completeness assertion.
            UnboundPage = request != null && request.UnboundPage;
            bool membershipSatisfied = !plan.ManagedWorker;
            if (request != null && request.MembershipAuthority != null)
            {
                object links;
                input.TryGetValue("Membership", out links);
                membershipSatisfied = plan.Membership.Project(request, this, UnboundPage ? null : links, observed, out Links);
            }
            var requested = request == null ? plan.RequiredFacts(Family) : request.RequiredFacts;
            RequiresPolicy = plan.PolicyAuthority != null && requested.Any(ResultantPolicy.IsField);
            if (RequiresPolicy)
            {
                // Never use a caller's bare resultant scalars as a fallback for failed binding.
                foreach (string key in requested)
                {
                    if (ResultantPolicy.IsField(key))
                        observed.Remove(key);
                }
                object rawPolicy;
                if (!UnboundPage && input.TryGetValue("Policy", out rawPolicy))
                    Policy = ResultantPolicy.Project(request, this, rawPolicy, observed, versions, membershipSatisfied);
            }
            foreach (string key in requested)
            {
                object value, secret;
                if (!observed.TryGetValue(key, out value))
                    continue;
                // Never retain a payload unless the setting explicitly permits a non-secret value.
                object valid;
                if (key == "property.setting.value" &&
                    (!observed.TryGetValue("property.setting.secretPresent", out secret) || secret != null ||
                    !observed.TryGetValue("property.setting.valid", out valid) || !true.Equals(valid)))
                    continue;
                try
                {
                    value = CatalogInput.CopyValue(value);
                }
                catch (ArgumentException)
                {
                    // A malformed service flag must not look omitted to the credential classifier.
                    if (Family == "User" && (key == "manualServiceIdentity" || key == "managedServiceIdentity"))
                        cells[columns[key]] = ExplicitNull;
                    continue;
                }
                if (key == "acctType" && !Object.Equals(value, "personal") && !Object.Equals(value, "non-personal"))
                    continue;
                // Invalid counts cannot prove absence. Preserve signed stored policy sentinels.
                if ((key.EndsWith(".count", StringComparison.Ordinal) || key.EndsWith("Count", StringComparison.Ordinal) ||
                    key.EndsWith("CountInWindow", StringComparison.Ordinal) || key == "distinctTierAssignmentsToOu" ||
                    key == "distinctUsesWithinApplication" || key == "machineAccountQuota") &&
                    !(value is int && (int)value >= 0) && !(value is long && (long)value >= 0))
                    continue;
                // A fractional password age proves neither side of a whole-day threshold.
                // Keep independent facts such as a verified never-set marker available.
                if (value is decimal &&
                    ((Family == "User" && (key == "days.pwdLastSet" || key == "passwordAgeDays")) ||
                     (Family == "Computer" && key == "days.pwdLastSet")) &&
                    Decimal.Truncate((decimal)value) != (decimal)value)
                    continue;
                // These integer facts drive exact comparisons and duplicate detection.
                if (value is long &&
                    ((Family == "Group" && key.EndsWith(".count", StringComparison.Ordinal)) ||
                    (Family == "Domain" && key == "machineAccountQuota") ||
                    (Family == "User" && (key == "days.pwdLastSet" || key == "adminCount"))))
                    value = CatalogInput.NormalizeCount(value);
                if ((key.StartsWith("resultant.", StringComparison.Ordinal) ||
                    key == "distinctQualifyingGroupLowerBound") &&
                    (value is long || value is decimal || (value is int && (int)value < 0)))
                    value = null;
                cells[columns[key]] = value ?? ExplicitNull;
            }
            if (Family == "Group")
                NormalizeGroup();
        }

        private void SetGroupField(string name, object value)
        {
            if (domainFacts == null)
                cells[columns[name]] = value;
            else if (value == null)
                domainFacts.Remove(name);
            else
                domainFacts[name] = value;
        }

        private void NormalizeGroup()
        {
            object location;
            if (TryRead("orgUnit.L0", out location))
            {
                string label = location as string;
                if (String.IsNullOrWhiteSpace(label))
                    SetGroupField("orgUnit.L0", null);
                else if (String.Equals(label, "Builtin", StringComparison.OrdinalIgnoreCase))
                    SetGroupField("orgUnit.L0", "Builtin");
            }

            // A confirmed foreign member rules out an empty member list.
            object count, foreign;
            if (TryRead("members.count", out count) && Int32.Equals(count, 0) &&
                TryRead("foreignSecurityPrincipalMembers.count", out foreign) &&
                ((foreign is int && (int)foreign > 0) || (foreign is long && (long)foreign > 0)))
                SetGroupField("members.count", null);

            // Normalize each requested selector independently, including single-check plans.
            string sid = NormalizeGroupSid("sid");
            string groupSid = NormalizeGroupSid("groupSid");
            if (sid != null && groupSid != null && sid != groupSid)
            {
                SetGroupField("sid", null);
                SetGroupField("groupSid", null);
            }
        }

        private string NormalizeGroupSid(string name)
        {
            object value;
            if (!TryRead(name, out value))
                return null;

            string sid = value as string;
            if (!UserRightPolicy.ValidSid(sid))
            {
                SetGroupField(name, null);
                return null;
            }
            sid = sid.ToUpperInvariant();
            SetGroupField(name, sid);
            return sid;
        }

        internal const long FlatDecisionBytes = 128L;

        internal long Estimate(CatalogPlan plan)
        {
            // Charge for retained projections, identities and output before admitting a row.
            int rules = plan.Rules[Family].Count;
            // Reserve 128 bytes per flat result for its object header, seven
            // references, list slot and alignment. Charge projected maps separately.
            long decisionBytes = Dimensions.Count == 0 ? FlatDecisionBytes :
                1536L + 4L * InstanceKey.Length + 128L * Dimensions.Count;
            long bytes = 2048L + 4L * InstanceKey.Length + 512L * Dimensions.Count + rules * decisionBytes;
            // At most one new context and index entry per selected check and
            // admitted row, even if every configured position is missing.
            bytes += plan.DimensionChecks[Family] * (1536L + 4L * InstanceKey.Length + 128L * Dimensions.Count);
            // Charge a slot for every field, including missing fields. Names
            // and indexes belong to the plan, not to an individual observation.
            if (Policy != null)
                bytes += 256L + (Policy.Ranked == null ? 0L : 64L * Policy.Ranked.Length);
            if (Links != null)
                bytes += Links.Estimate();
            bytes += 32L + 16L * cells.Length;
            foreach (object cell in cells)
            {
                if (cell == null)
                    continue;
                bytes += 96L;
                if (cell is string)
                    bytes += 2L * ((string)cell).Length;
                var items = cell as string[];
                if (items != null)
                {
                    foreach (string value in items)
                        bytes += 48L + 2L * value.Length;
                }
            }
            return bytes;
        }

        internal void SealMembership(CatalogMembership.Bindings bindings, CatalogMembership membership,
            CancellationToken cancellation)
        {
            int matches = 0;
            var reachable = linksDisputed || Links == null ? null :
                Links.Recount(bindings, membership, cancellation, out matches);
            Links = null;
            if (!linksDisputed && reachable == null)
                return;
            if (Policy != null && (Policy.Basis == "Group" || Policy.Basis == "Default"))
                UnbindPolicy();
            foreach (var entry in columns)
            {
                if (!CatalogMembership.IsField(entry.Key))
                    continue;
                if (linksDisputed)
                {
                    cells[entry.Value] = null;
                    continue;
                }
                switch (entry.Key)
                {
                    // Only the independently reachable subset can prove a role.
                    // Reuse the already charged, ordered GUID strings, never a scalar fallback.
                    case DomainRoles.Groups:
                        var retained = new string[reachable.Count];
                        int next = 0;
                        foreach (string value in (string[])cells[entry.Value])
                        {
                            cancellation.ThrowIfCancellationRequested();
                            if (reachable.Contains(new Guid(value)))
                                retained[next++] = value;
                        }
                        cells[entry.Value] = retained;
                        break;
                    case DomainRoles.Complete: cells[entry.Value] = false; break;
                    case "distinctQualifyingGroupLowerBound": cells[entry.Value] = reachable.Count; break;
                    case "membershipComplete": cells[entry.Value] = false; break;
                    case "privilegedGroup.count": cells[entry.Value] = matches; break;
                    case "privilegeResolution": cells[entry.Value] = "Incomplete"; break;
                }
            }
        }

        private void UnbindPolicy()
        {
            Policy = null;
            foreach (var column in columns)
                if (ResultantPolicy.IsField(column.Key))
                    cells[column.Value] = null;
        }

        internal void Reconcile(PolicyVersions versions)
        {
            if (Policy == null || Conflict)
                return;
            if (Policy.Ranked != null && Policy.Ranked.Any(versions.RankDisputed))
            {
                UnbindPolicy();
                return;
            }
            foreach (string name in versions.ConflictingFields(Policy))
            {
                int index;
                // Administrator-only unlock permits omitted minutes. Dispute is not omission.
                if (columns.TryGetValue(name, out index))
                    cells[index] = name == "resultant.durationMinutes" ? ExplicitNull : null;
            }
        }

        internal void MergeDuplicate(CatalogRow other)
        {
            // A whole page may have merged several observations before it
            // meets a prior page. Never resolve a dispute by replaying a row.
            if (other.IdentityConflict || Qualified != other.Qualified || EvidenceId != other.EvidenceId)
            {
                dispute = QualifiedEncounter || other.QualifiedEncounter ?
                    Dispute.QualifiedSeen : Dispute.UnqualifiedOnly;
                Conflict = true;
                return;
            }
            if (other.Conflict || !MergeFacts(other))
                Conflict = true;
        }

        private bool MergeFacts(CatalogRow other)
        {
            if (!Object.ReferenceEquals(columns, other.columns))
                return false;
            // An unbound page has no join evidence to contradict an earlier bound copy.
            bool ignoreJoins = !UnboundPage && other.UnboundPage;
            bool hasLinks = !ignoreJoins && (Links != null || other.Links != null);
            if (hasLinks && (other.linksDisputed || Links == null || !Links.Equivalent(other.Links)))
                linksDisputed = true;
            if (!ignoreJoins && RequiresPolicy && !PolicyReference.Equivalent(Policy, other.Policy))
                UnbindPolicy();
            foreach (var column in columns)
            {
                int slot = column.Value;
                if (ignoreJoins && (ResultantPolicy.IsField(column.Key) ||
                    (Family == "User" && CatalogMembership.IsField(column.Key))))
                    continue;
                if (SameValue(cells[slot], other.cells[slot]))
                    continue;
                if (RequiresPolicy && ResultantPolicy.IsField(column.Key))
                {
                    if (Policy != null)
                        cells[slot] = column.Key == "resultant.durationMinutes" ? ExplicitNull : null;
                }
                else if (hasLinks && CatalogMembership.IsField(column.Key))
                    linksDisputed = true;
                else
                    return false;
            }
            return true;
        }

        private static bool SameValue(object a, object b)
        {
            return Object.Equals(a, b) || (a is string[] && b is string[] && ((string[])a).SequenceEqual((string[])b));
        }
    }

    public sealed class PopulationBinding
    {
        public string SourceId { get; private set; }
        public string AuthorityId { get; private set; }
        public ReadOnlyCollection<string> PositionChecks { get; private set; }

        internal PopulationBinding(object binding, string reader)
        {
            var fields = CatalogInput.Map(binding, 3);
            SourceId = CatalogInput.Name(CatalogInput.Require(fields, "SourceId"));
            AuthorityId = CatalogInput.Name(CatalogInput.Require(fields, "AuthorityId"));
            PositionChecks = Plan.Freeze(fields.Count == 2 ? new string[0] :
                CatalogInput.Names(CatalogInput.Require(fields, "PositionChecks")));
            if (String.Equals(AuthorityId, SourceId, StringComparison.OrdinalIgnoreCase) ||
                String.Equals(AuthorityId, reader, StringComparison.OrdinalIgnoreCase))
                throw CatalogInput.Invalid();
        }
    }

    // One monotonic budget for all proof and page calls in this collection.
    // A blocking adapter owns its call until it returns.
    internal sealed class CatalogDeadline
    {
        private readonly System.Diagnostics.Stopwatch clock;
        private readonly int? duration;

        internal CatalogDeadline(int? milliseconds)
        {
            duration = milliseconds;
            if (duration.HasValue)
                clock = System.Diagnostics.Stopwatch.StartNew();
        }

        internal int? Remaining
        {
            get
            {
                if (!duration.HasValue)
                    return null;
                return (int)Math.Max(0L, duration.Value - clock.ElapsedMilliseconds);
            }
        }

        internal bool Expired { get { return Remaining == 0; } }
    }

    // The callback can retain the request and receipt. Only the collection
    // may keep the captured data after the callback, even on an exceptional exit.
    internal sealed class CatalogTransfer<T> where T : class
    {
        internal readonly object Stamp = new object();
        private T pending;
        private bool closed;
        internal long SealedBytes { get; private set; }

        internal object Store(T value, long bytes = 0)
        {
            lock (Stamp)
            {
                if (closed)
                    throw CatalogInput.Invalid();
                pending = value;
                SealedBytes = bytes;
                return Stamp;
            }
        }

        internal T Finish(object receipt)
        {
            lock (Stamp)
            {
                closed = true;
                T result = Object.ReferenceEquals(Stamp, receipt) ? pending : null;
                pending = null;
                return result;
            }
        }
    }

    // Only the trusted host supplies this channel. The page adapter receives neither
    // the expected identities nor the authority to issue a population reference.
    public sealed class CatalogPopulationRequest
    {
        private readonly CatalogDeadline deadline;
        public int? RemainingMilliseconds { get { return deadline.Remaining; } }
        private readonly CatalogTransfer<PopulationSnapshot> capture = new CatalogTransfer<PopulationSnapshot>();
        private readonly long available;
        internal string Failure = "PopulationCoverageUnverified";
        // A failed capture can leave a charge but must never retain its index.
        internal long CapturePeak;
        internal bool InventoryExpired;
        private int consumed;

        public CatalogPlan Plan { get; private set; }
        public string Family { get; private set; }
        public Guid CollectionId { get; private set; }
        public CancellationToken CancellationToken { get; private set; }

        public string ProfileId { get; private set; }
        public string ReaderViewId { get; private set; }
        public string ScopeId { get; private set; }
        internal readonly PopulationBinding Binding;

        public string SourceId { get { return Binding.SourceId; } }
        public string AuthorityId { get { return Binding.AuthorityId; } }
        public string NamingContext { get; private set; }

        internal CatalogPopulationRequest(Profile profile, string family, Guid collection,
            long availableBytes, CatalogDeadline deadline)
        {
            this.deadline = deadline;
            ProfileId = profile.ProfileId;
            ReaderViewId = profile.ReaderViewId;
            ScopeId = profile.ScopeId;
            Binding = profile.Domain.Population;
            NamingContext = profile.NamingContext;
            Family = family;
            CollectionId = collection;
            available = availableBytes;
        }

        internal CatalogPopulationRequest(CatalogPlan plan, string family, Guid collection,
            long availableBytes, CancellationToken cancellation, CatalogDeadline deadline)
        {
            this.deadline = deadline;
            Plan = plan;
            ProfileId = plan.ProfileId;
            ReaderViewId = plan.ReaderViewId;
            ScopeId = plan.ScopeId;
            Binding = plan.PopulationBindings[family];
            Family = family;
            CollectionId = collection;
            available = availableBytes;
            CancellationToken = cancellation;
        }

        internal PopulationSnapshot Finish(CatalogPopulation receipt)
        {
            Interlocked.Exchange(ref consumed, 1);
            return capture.Finish(receipt == null ? null : receipt.Owner);
        }

        public CatalogPopulation Seal(object reference)
        {
            CancellationToken.ThrowIfCancellationRequested();
            if (Interlocked.Exchange(ref consumed, 1) != 0)
                throw CatalogInput.Invalid();
            try
            {
                if (deadline.Expired)
                    throw CatalogInput.Invalid();
                var snapshot = new PopulationSnapshot(this, reference, available);
                return new CatalogPopulation(capture.Store(snapshot));
            }
            catch (InvalidOperationException)
            {
                Failure = "PopulationBudgetExhausted";
                throw;
            }
        }
    }

    public sealed class CatalogPopulation
    {
        internal readonly object Owner;

        internal CatalogPopulation(object owner)
        {
            Owner = owner;
        }
    }

    // Sparse denominator, never an instruction to the page reader. Retain
    // only explicit contexts, not the issuer's full subject index.
    internal sealed class CatalogPositionReference
    {
        internal readonly SortedDictionary<string, CatalogDimensionGap> Groups =
            new SortedDictionary<string, CatalogDimensionGap>(StringComparer.Ordinal);
        internal readonly Dictionary<string, long> Expected = new Dictionary<string, long>(StringComparer.Ordinal);
        private readonly HashSet<string> unseen = new HashSet<string>(StringComparer.Ordinal);
        internal readonly long Bytes;

        internal CatalogPositionReference(CatalogPopulationRequest request, object input, string[] subjects,
            long available, ref long peak, bool inventoryExpired)
        {
            var entries = input as object[];
            if (entries == null)
                throw CatalogInput.Invalid();
            foreach (string check in request.Plan.PopulationBindings[request.Family].PositionChecks)
                Expected.Add(check, 0);
            // Bound work on discarded entries independently of the retained
            // groups. Skipping one must not consume an eligible peer's space.
            const long baseCost = 3072L;
            long remainingSkips = available / baseCost;
            foreach (object item in entries)
            {
                request.CancellationToken.ThrowIfCancellationRequested();
                var fields = CatalogInput.Map(item, 4);
                string id = CatalogInput.Name(CatalogInput.Require(fields, "CheckId"));
                if (!Expected.ContainsKey(id))
                    throw CatalogInput.Invalid();
                var rule = request.Plan.PositionChecks[id];
                // Only the exact family-bound check can be ignored. Its
                // subject, version and context confer no authority.
                if (rule.ApprovalFailure(inventoryExpired) != null)
                {
                    if (--remainingSkips < 0)
                        throw new InvalidOperationException("Position reference exceeds the collection budget.");
                    continue;
                }
                string subject = CatalogInput.Name(CatalogInput.Require(fields, "SubjectId"), 256);
                if (!Int32.Equals(1, CatalogInput.Require(fields, "DefinitionVersion")) ||
                    Array.BinarySearch(subjects, subject, StringComparer.Ordinal) < 0)
                    throw CatalogInput.Invalid();
                // Reserve the detached context, key, subject membership,
                // lookup and fresh result group before copying any axes.
                long cost = baseCost + 8L * (id.Length + subject.Length) + 1536L * rule.Dimensions.Length;
                if (cost > available - Bytes)
                    throw new InvalidOperationException("Position reference exceeds the collection budget.");
                Bytes += cost;
                peak = Bytes;
                var context = rule.ReadContext(CatalogInput.Require(fields, "Context"));
                var group = new CatalogDimensionGap(rule, subject, context);
                Groups.Add(rule.ContextKey(subject, context), group);
                unseen.Add(subject);
                if (Expected[id] > Int64.MaxValue - group.ExpectedPositions)
                    throw CatalogInput.Invalid();
                Expected[id] += group.ExpectedPositions;
            }
        }

        internal void Admit(string subject)
        {
            unseen.Remove(subject);
        }

        internal void Seal(CancellationToken cancellation)
        {
            // Keep the denominator but discard every unobserved subject
            // before transferring sparse evidence to the evaluator.
            if (unseen.Count == 0)
                return;
            var hidden = new List<string>();
            foreach (var pair in Groups)
            {
                cancellation.ThrowIfCancellationRequested();
                if (unseen.Contains(pair.Value.SubjectId))
                    hidden.Add(pair.Key);
            }
            foreach (string key in hidden)
            {
                cancellation.ThrowIfCancellationRequested();
                Groups.Remove(key);
            }
            unseen.Clear();
        }
    }

    // Keep the large index inside Collect. A caller holding the receipt can
    // neither keep the index alive nor reuse it on another collection.
    internal sealed class PopulationSnapshot
    {
        internal readonly string Source, Cohort;
        internal readonly DateTimeOffset From;
        internal readonly DateTimeOffset Until;
        internal readonly bool InventoryExpired;
        internal readonly string[] Subjects;
        internal readonly long Bytes;
        internal readonly CatalogPositionReference Positions;
        internal readonly string PositionFailure = "PositionCoverageUnverified";

        internal PopulationSnapshot(CatalogPopulationRequest request, object reference, long available)
        {
            var fields = CatalogInput.Map(reference, 12);
            var plan = request.Plan;
            if (!request.CollectionId.Equals(CatalogInput.Require(fields, "CollectionId")) ||
                !request.ProfileId.Equals(CatalogInput.Require(fields, "ProfileId")) ||
                !request.ReaderViewId.Equals(CatalogInput.Require(fields, "ReaderViewId")) ||
                !request.ScopeId.Equals(CatalogInput.Require(fields, "ScopeId")) ||
                !request.Family.Equals(CatalogInput.Require(fields, "Family")))
                throw CatalogInput.Invalid();

            Source = CatalogInput.Name(CatalogInput.Require(fields, "SourceId"));
            Cohort = CatalogInput.Name(CatalogInput.Require(fields, "CohortId"));
            var issuer = CatalogInput.Name(CatalogInput.Require(fields, "AuthorityId"));
            var from = CatalogInput.Require(fields, "ValidFrom");
            var until = CatalogInput.Require(fields, "ValidUntil");
            var subjects = CatalogInput.Require(fields, "SubjectIds") as object[];
            var now = DateTimeOffset.UtcNow;
            var approved = request.Binding;
            if (fields.Count > 11 && (!fields.ContainsKey("PositionContexts") || approved.PositionChecks.Count == 0))
                throw CatalogInput.Invalid();
            if (issuer != approved.AuthorityId || Source != approved.SourceId ||
                !(from is DateTimeOffset) || !(until is DateTimeOffset) ||
                (DateTimeOffset)from > now || (DateTimeOffset)until <= now || subjects == null)
                throw CatalogInput.Invalid();
            From = (DateTimeOffset)from;
            Until = (DateTimeOffset)until;
            request.InventoryExpired |= plan != null && plan.Domain != null && now >= plan.Domain.Inventory.ExpiresUtc;
            InventoryExpired = request.InventoryExpired;

            long charge = 2048L + 48L * subjects.Length;
            if (charge > available)
                throw new InvalidOperationException("Population reference exceeds the collection budget.");
            request.CapturePeak = charge;
            Subjects = new string[subjects.Length];
            for (int i = 0; i < subjects.Length; i++)
            {
                request.CancellationToken.ThrowIfCancellationRequested();
                string id = CatalogInput.Name(subjects[i], 256);
                if (plan == null)
                {
                    Guid subject;
                    if (!Guid.TryParseExact(id, "D", out subject) || subject == Guid.Empty)
                        throw CatalogInput.Invalid();
                    id = subject.ToString("D");
                }
                charge += 2L * id.Length;
                if (charge > available)
                    throw new InvalidOperationException("Population reference exceeds the collection budget.");
                request.CapturePeak = charge;
                Subjects[i] = id;
            }
            var cancellation = request.CancellationToken;
            if (cancellation.CanBeCanceled)
            {
                Array.Sort(Subjects, delegate(string left, string right)
                {
                    cancellation.ThrowIfCancellationRequested();
                    return StringComparer.Ordinal.Compare(left, right);
                });
            }
            else
                Array.Sort(Subjects, StringComparer.Ordinal);
            for (int i = 1; i < Subjects.Length; i++)
            {
                cancellation.ThrowIfCancellationRequested();
                if (Subjects[i] == Subjects[i - 1])
                    throw CatalogInput.Invalid();
            }
            cancellation.ThrowIfCancellationRequested();
            long peak = 0;
            object contexts;
            if (fields.TryGetValue("PositionContexts", out contexts))
            {
                // A bad context proof cannot certify positions or invalidate
                // a separately valid subject roster.
                try
                {
                    Positions = new CatalogPositionReference(request, contexts, Subjects, available - charge, ref peak, InventoryExpired);
                }
                catch (ArgumentException) { PositionFailure = "PositionCoverageUnverified"; }
                catch (InvalidOperationException) { PositionFailure = "PositionBudgetExhausted"; }
            }
            request.CapturePeak = charge + peak;
            Bytes = charge + (Positions == null ? 0L : Positions.Bytes);
        }

        internal static PopulationSnapshot Read(CatalogPopulationRequest request,
            Func<CatalogPopulationRequest, CatalogPopulation> authority)
        {
            CatalogPopulation receipt = null;
            PopulationSnapshot snapshot;
            try
            {
                receipt = authority(request);
                request.CancellationToken.ThrowIfCancellationRequested();
            }
            catch (OperationCanceledException) { throw; }
            catch (System.Management.Automation.PipelineStoppedException) { throw; }
            catch (Exception error)
            {
                if (error is OutOfMemoryException || error is AccessViolationException)
                    throw;
                request.CancellationToken.ThrowIfCancellationRequested();
                return null;
            }
            finally
            {
                snapshot = request.Finish(receipt);
            }
            return snapshot;
        }
    }

    public sealed class CatalogCoverage
    {
        // RepeatedRows counts a replay of the same position, including a
        // contradiction. IdentityConflicts counts disputed positions once.
        public int AdmittedRows { get; private set; }
        public int RepeatedRows { get; private set; }
        public int IdentityConflicts { get; private set; }
        public int UnqualifiedPositions { get; private set; }
        public int? Expected { get; private set; }
        public int Observed { get; private set; }
        public int? Matched { get; private set; }
        public int? Missing { get { return Expected - Matched; } }
        public int? Unexpected { get { return Observed - Matched; } }
        public string Reason { get; private set; }
        // Keep the independently admitted reference window, never its subject index.
        internal sealed class ReferenceWindow
        {
            internal readonly string Source, Cohort;
            internal readonly DateTimeOffset From, Until;

            internal ReferenceWindow(PopulationSnapshot proof)
            {
                Source = proof.Source;
                Cohort = proof.Cohort;
                From = proof.From;
                Until = proof.Until;
            }
        }

        internal ReferenceWindow Reference { get; private set; }
        internal CatalogPositionReference Positions;
        internal string PositionFailure = "PositionCoverageUnverified";

        // Count a qualified encounter once, independently of rule sufficiency.
        private bool Observe(PopulationSnapshot reference, string subject)
        {
            Observed++;
            return reference != null && Array.BinarySearch(reference.Subjects, subject, StringComparer.Ordinal) >= 0;
        }

        internal CatalogCoverage(PopulationSnapshot reference, DomainFamilyEvidence family,
            List<DomainRow> rows, HashSet<Guid> disputed, string unavailable)
        {
            int matches = 0;
            AdmittedRows = family.ObservedRowCount;
            Dictionary<Guid, DomainRow> conflicts = null;
            int end = family.FirstRowIndex + family.ObservedRowCount;
            for (int i = family.FirstRowIndex; i < end; i++)
            {
                var row = rows[i];
                Guid subject = row.ObjectGuid.Value;
                bool visible = row.ReaderViewVerified;
                if (disputed.Contains(subject))
                {
                    // Keep one position in encounter order. A later verified copy
                    // can establish identity, never the disputed decision.
                    if (conflicts == null)
                        conflicts = new Dictionary<Guid, DomainRow>();
                    DomainRow first;
                    if (conflicts.TryGetValue(subject, out first))
                    {
                        row.Replayed = true;
                        RepeatedRows++;
                        if (first.Counted || !visible)
                            continue;
                        UnqualifiedPositions--;
                        row = first;
                    }
                    else
                    {
                        conflicts.Add(subject, row);
                        IdentityConflicts++;
                    }
                }
                if (!visible)
                {
                    UnqualifiedPositions++;
                    continue;
                }
                row.Counted = true;
                row.Matched = Observe(reference, subject.ToString("D"));
                if (row.Matched)
                    matches++;
            }
            Reconcile(reference, family.Reason ?? "Terminal", unavailable, matches, CancellationToken.None);
        }

        internal CatalogCoverage(PopulationSnapshot reference, string status, string unverified, List<CatalogRow> rows,
            int offset, int repeats, CancellationToken cancellation)
        {
            RepeatedRows = repeats;
            AdmittedRows = rows.Count - offset + repeats;
            // Rows already have unique position keys. Only dimensional observations
            // need extra tracking to count a subject once across several positions.
            HashSet<string> dimensional = null;
            int matches = 0;
            for (int i = offset; i < rows.Count; i++)
            {
                cancellation.ThrowIfCancellationRequested();
                var row = rows[i];
                if (row.IdentityConflict)
                    IdentityConflicts++;
                if (!row.QualifiedEncounter)
                {
                    UnqualifiedPositions++;
                    continue;
                }
                if (reference != null && reference.Positions != null)
                    reference.Positions.Admit(row.Subject);
                if (row.Dimensions.Count != 0)
                {
                    if (dimensional == null)
                        dimensional = new HashSet<string>(StringComparer.Ordinal);
                    if (!dimensional.Add(row.Subject))
                        continue;
                }
                if (Observe(reference, row.Subject))
                    matches++;
            }
            if (dimensional != null)
            {
                for (int i = offset; i < rows.Count; i++)
                {
                    cancellation.ThrowIfCancellationRequested();
                    var row = rows[i];
                    if (row.Dimensions.Count == 0 && row.QualifiedEncounter &&
                        dimensional.Remove(row.Subject))
                    {
                        Observed--;
                        if (reference != null && Array.BinarySearch(reference.Subjects, row.Subject, StringComparer.Ordinal) >= 0)
                            matches--;
                    }
                }
            }
            Reconcile(reference, status, unverified, matches, cancellation);
        }

        private void Reconcile(PopulationSnapshot reference, string status, string unverified,
            int matches, CancellationToken cancellation)
        {
            if (reference != null)
            {
                Expected = reference.Subjects.Length;
                Matched = matches;
                Reference = new ReferenceWindow(reference);
                if (IdentityConflicts == 0 && UnqualifiedPositions == 0)
                {
                    Positions = reference.Positions;
                    if (Positions != null)
                        Positions.Seal(cancellation);
                    PositionFailure = reference.PositionFailure;
                }
            }
            Reason = status != "Terminal" ? status :
                reference == null ? unverified :
                IdentityConflicts != 0 || UnqualifiedPositions != 0 ? "PopulationIdentityUnverified" :
                matches != Expected || matches != Observed ? "PopulationRosterMismatch" : "Complete";
        }

        internal void Seal(DateTimeOffset now)
        {
            if (Reference != null && now >= Reference.Until)
            {
                Reference = null;
                Expected = Matched = null;
                Positions = null;
                PositionFailure = "PositionCoverageUnverified";
                if (Reason == "Complete" || Reason == "PopulationRosterMismatch")
                    Reason = "PopulationCoverageUnverified";
            }
        }
    }

    // One reply belongs to one call. A continuation never authorizes a different scope.
    public sealed class CatalogPage
    {
        internal readonly object Owner;
        internal readonly string Next, Failure, Source, Cohort;

        internal CatalogPage(object owner, string next, string failure,
            string source = null, string cohort = null)
        {
            Source = source;
            Cohort = cohort;
            Owner = owner;
            Next = next;
            Failure = failure;
        }
    }

    public sealed class CatalogPageRequest
    {
        private readonly CatalogDeadline deadline;
        public int? RemainingMilliseconds { get { return deadline.Remaining; } }
        private readonly CatalogTransfer<CatalogEvidence> capture = new CatalogTransfer<CatalogEvidence>();
        private readonly string expectedSource, expectedCohort;
        private readonly DateTimeOffset validFrom, validUntil;
        internal bool UnboundPage { get; private set; }
        internal readonly int RetainedByteLimit;
        private readonly CatalogPlan plan;
        private int consumed;

        public string Family { get; private set; }
        public string ScopeId { get { return plan.ScopeId; } }
        public string ReaderViewId { get { return plan.ReaderViewId; } }
        public int PageSize { get { return plan.PageSize; } }
        public PolicyAuthority PolicyAuthority { get { return plan.PolicyAuthority; } }
        public PolicyAuthority MembershipAuthority { get; private set; }
        public Guid CollectionId { get; private set; }
        public Guid RequestId { get; private set; }
        public DateTimeOffset StartedAt { get; private set; }
        public string ContinuationToken { get; private set; }
        public ReadOnlyCollection<string> RequiredFacts { get; private set; }
        internal readonly bool InventoryExpired;
        public CancellationToken CancellationToken { get; private set; }

        internal CatalogPageRequest(CatalogPlan plan, string family, string token, CancellationToken cancellation,
            Guid collection, int retainedByteLimit, CatalogDeadline deadline, bool inventoryExpired,
            PopulationSnapshot reference = null)
        {
            this.deadline = deadline;
            RetainedByteLimit = retainedByteLimit;
            CollectionId = collection;
            RequestId = Guid.NewGuid();
            StartedAt = DateTimeOffset.UtcNow;
            InventoryExpired = inventoryExpired || (plan.Domain != null && StartedAt >= plan.Domain.Inventory.ExpiresUtc);
            RequiredFacts = plan.FieldsForPage(family, InventoryExpired);
            if (plan.ManagedWorker && reference != null)
            {
                // Never retain the roster or hand it to the page adapter.
                expectedSource = reference.Source;
                expectedCohort = reference.Cohort;
                validFrom = reference.From;
                validUntil = reference.Until;
            }
            if (plan.Membership != null && family == "User" && (RequiredFacts.Any(CatalogMembership.IsField) ||
                (plan.ManagedWorker && plan.PolicyAuthority != null && RequiredFacts.Any(ResultantPolicy.IsField))))
                MembershipAuthority = plan.MembershipAuthority;
            this.plan = plan;
            Family = family;
            ContinuationToken = token;
            CancellationToken = cancellation;
        }

        public CatalogPage Complete(object[] rows)
        {
            return Capture(rows, null, false);
        }

        public CatalogPage ContinueWith(object[] rows, string next)
        {
            return Capture(rows, next, true);
        }

        public CatalogPage CompleteFrom(object[] rows, string sourceId, string cohortId)
        {
            return Capture(rows, null, false, sourceId, cohortId);
        }

        public CatalogPage ContinueFrom(object[] rows, string next, string sourceId, string cohortId)
        {
            return Capture(rows, next, true, sourceId, cohortId);
        }

        public CatalogPage Denied()
        {
            Consume();
            return new CatalogPage(capture.Stamp, null, "Denied");
        }

        internal CatalogEvidence Finish(CatalogPage reply, out long sealedBytes)
        {
            Interlocked.Exchange(ref consumed, 1);
            var page = capture.Finish(reply == null ? null : reply.Owner);
            sealedBytes = capture.SealedBytes;
            return page;
        }

        internal bool Issued(CatalogPage reply)
        {
            return reply != null && Object.ReferenceEquals(reply.Owner, capture.Stamp);
        }

        private void Consume()
        {
            CancellationToken.ThrowIfCancellationRequested();
            if (Interlocked.Exchange(ref consumed, 1) != 0)
                throw new InvalidOperationException("The page request has already ended.");
        }

        private CatalogPage Capture(object[] rows, string next, bool more,
            string source = null, string cohort = null)
        {
            Consume();
            try
            {
                if (deadline.Expired)
                    return new CatalogPage(capture.Stamp, null, "DeadlineExceeded");
                if (rows == null || rows.Length > PageSize)
                    throw CatalogInput.Invalid();
                if (more)
                    next = CatalogInput.Name(next, 1024);
                // Quarantine the joins before projection so no disputed graph or policy reaches another page.
                UnboundPage = plan.ManagedWorker && (expectedSource == null || expectedSource != source ||
                    expectedCohort != cohort || StartedAt < validFrom || DateTimeOffset.UtcNow >= validUntil);
                // Freeze the entire page before handing control back to its supplier.
                var copy = new CatalogEvidence(plan, rows, CancellationToken, this);
                return new CatalogPage(capture.Store(copy, copy.EstimatedBytes), next, null, source, cohort);
            }
            catch (ArgumentException)
            {
                return new CatalogPage(capture.Stamp, null, "InvalidPage");
            }
            catch (InvalidOperationException)
            {
                return new CatalogPage(capture.Stamp, null, "AllocationBudgetExhausted");
            }
        }
    }

    public sealed class CatalogEvidence
    {
        internal readonly CatalogPlan Plan;
        internal bool InventoryExpired { get; private set; }
        private readonly PolicyVersions pagePolicies;
        // Only the outer position-aware collector moves duplicate-detection
        // keys into the same collection-only charge as the subject index.
        private readonly bool releaseInstanceKeys;
        private long snapshotBytes;
        private long futureDecisions;
        private Dictionary<string, long> positionReplays;

        private void ReservePositions()
        {
            // Covers per-check result counters and both the page-local and
            // retained replay maps. Flat checks have no per-row surcharge.
            long reserve = 4096L * Plan.PositionChecks.Count;
            if (reserve > RetainedByteLimit)
                throw new InvalidOperationException("Position accounting exceeds the collection budget.");
            EstimatedBytes += reserve;
        }

        internal long Replays(string id)
        {
            long count;
            return positionReplays != null && positionReplays.TryGetValue(id, out count) ? count : 0;
        }

        private void Replay(string id, long count)
        {
            if (positionReplays == null)
                positionReplays = new Dictionary<string, long>(StringComparer.Ordinal);
            positionReplays[id] = Replays(id) + count;
        }
        public long EstimatedCollectionPeakBytes { get; private set; }
        public long EstimatedResultBytes { get; private set; }
        private readonly CatalogMembership.Bindings pageGroups;
        internal readonly InventoryResult Inventory;

        private InventoryResult ObserveInventory(InventoryReview review, ScanOperation operation,
            CatalogCoverage domain, CatalogRow selected, CatalogDeadline deadline, CancellationToken cancellation)
        {
            if (review == null)
                return new InventoryResult("ApprovalRequired", 0);
            domain.Seal(DateTimeOffset.UtcNow);
            if (domain.Reason != "Complete" || domain.Matched != 1)
                return new InventoryResult("DomainUnverified", 0);
            if (selected == null || selected.Subject != Plan.Domain.DomainId || !selected.Qualified ||
                selected.Conflict || selected.UnboundPage || selected.Dimensions.Count != 0)
                return new InventoryResult("DomainUnverified", 0);
            const int receiptBytes = 512;
            if (RetainedByteLimit - EstimatedBytes < receiptBytes)
                return new InventoryResult("AllocationBudgetExhausted", 0);
            EstimatedBytes += receiptBytes;
            return review.Observe(operation, deadline, cancellation, domain.Reference);
        }

        internal readonly List<CatalogRow> Rows = new List<CatalogRow>();
        public int Excluded { get; private set; }
        public long EstimatedBytes { get; private set; }
        public int RetainedByteLimit { get; private set; }
        public int Dependencies { get; private set; }
        public int DuplicateObservations { get; private set; }
        public int Observed { get { return Rows.Count; } }

        public Guid CollectionId { get; private set; }
        internal readonly DateTimeOffset SealedAt;
        public int PagesAttempted { get; private set; }
        public ReadOnlyDictionary<string, string> FamilyStatus { get; private set; }

        public ReadOnlyDictionary<string, CatalogCoverage> Population { get; private set; }

        internal CatalogEvidence(CatalogPlan plan, Func<CatalogPageRequest, CatalogPage> source,
            CancellationToken cancellation, Func<CatalogPopulationRequest, CatalogPopulation> populationSource,
            int? deadlineMilliseconds, Action beforeFirstRead = null,
            InventoryReview review = null, ScanOperation operation = null)
        {
            var deadline = new CatalogDeadline(deadlineMilliseconds);
            Plan = plan;
            RetainedByteLimit = CatalogMemory.ForCollection(plan.MaximumRetainedBytes);
            releaseInstanceKeys = plan.PositionChecks.Count != 0;
            ReservePositions();
            var policies = plan.PolicyAuthority == null ? null : new PolicyVersions();
            var groups = plan.Membership == null ? null : new CatalogMembership.Bindings();
            CollectionId = Guid.NewGuid();
            var status = new CatalogMap<string>();
            var coverage = new CatalogMap<CatalogCoverage>();
            CatalogRow domainRow = null;
            // Freeze every independent reference before the first page callback.
            var references = new CatalogMap<PopulationSnapshot>();
            var gaps = new CatalogMap<string>();
            var cohorts = new CatalogMap<string>();
            if (populationSource != null)
            {
                foreach (string family in plan.Families)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (deadline.Expired)
                        break;
                    if (!plan.PopulationBindings.ContainsKey(family))
                        continue;
                    if (RetainedByteLimit - EstimatedBytes - snapshotBytes < 2048)
                    {
                        gaps.Add(family, "PopulationBudgetExhausted");
                        continue;
                    }
                    var request = new CatalogPopulationRequest(plan, family, CollectionId,
                        RetainedByteLimit - EstimatedBytes - snapshotBytes, cancellation, deadline)
                        { InventoryExpired = this.InventoryExpired };
                    if (deadline.Expired)
                        break;
                    // Keep permission failure outside the adapter that turns unavailable evidence into a gap.
                    if (beforeFirstRead != null)
                    {
                        beforeFirstRead();
                        beforeFirstRead = null;
                        if (deadline.Expired)
                            break;
                    }
                    var reference = PopulationSnapshot.Read(request, populationSource);
                    // The engine observed the approval expiry even if the host discarded its roster receipt.
                    InventoryExpired |= request.InventoryExpired;
                    // Scratch was live even if the callback returned a stale
                    // receipt, threw after capture or exceeded its deadline.
                    EstimatedCollectionPeakBytes = Math.Max(EstimatedCollectionPeakBytes,
                        EstimatedBytes + snapshotBytes + request.CapturePeak);
                    if (deadline.Expired)
                        break;
                    if (reference != null)
                    {
                        references.Add(family, reference);
                        long retained = 2048L + (reference.Positions == null ? 0L : reference.Positions.Bytes);
                        EstimatedBytes += retained;
                        snapshotBytes += reference.Bytes - retained;
                        string prior;
                        cohorts[reference.Source] = cohorts.TryGetValue(reference.Source, out prior) &&
                            prior != reference.Cohort ? null : reference.Cohort;
                    }
                    else
                        gaps.Add(family, request.Failure);
                }
            }
            foreach (string family in plan.Families)
            {
                cancellation.ThrowIfCancellationRequested();
                // Reserve the first attempt of each remaining family.
                int reserved = plan.Families.Count - status.Count - 1;
                int offset = Rows.Count;
                int priorRepeats = DuplicateObservations;
                PopulationSnapshot reference;
                references.TryGetValue(family, out reference);
                if (reference != null && cohorts[reference.Source] == null)
                    reference = null;
                string end = RetainedByteLimit == 0 ? "AllocationBudgetExhausted" :
                    ReadFamily(family, source, cancellation, reserved, policies, groups, ref reference, deadline, ref beforeFirstRead);
                status.Add(family, end);
                if (populationSource != null)
                {
                    string gap;
                    if (!gaps.TryGetValue(family, out gap))
                        gap = "PopulationCoverageUnverified";
                    if (plan.InventoryOperation != null && family == "Domain" && Rows.Count == offset + 1)
                        domainRow = Rows[offset];
                    coverage.Add(family, new CatalogCoverage(reference, end, gap, Rows, offset,
                        DuplicateObservations - priorRepeats, cancellation));
                }
            }
            if (policies != null || groups != null || releaseInstanceKeys)
            {
                foreach (var row in Rows)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (groups != null)
                        row.SealMembership(groups, plan.Membership, cancellation);
                    if (policies != null)
                        row.Reconcile(policies);
                    if (releaseInstanceKeys)
                        row.ReleaseInstanceKey();
                }
            }
            if (plan.InventoryOperation != null)
                Inventory = ObserveInventory(review, operation, coverage["Domain"], domainRow, deadline, cancellation);
            // The reference index dies with Collect, before any decision is
            // constructed. Preserve the greater of the two simultaneous charges.
            EstimatedResultBytes = EstimatedBytes;
            EstimatedBytes = Math.Max(EstimatedBytes, EstimatedCollectionPeakBytes);
            SealedAt = DateTimeOffset.UtcNow;
            InventoryExpired |= plan.Domain != null && SealedAt >= plan.Domain.Inventory.ExpiresUtc;
            foreach (var item in coverage.Values)
                item.Seal(SealedAt);
            Population = coverage.Freeze();
            FamilyStatus = status.Freeze();
        }

        private string ReadFamily(string family, Func<CatalogPageRequest, CatalogPage> source,
            CancellationToken cancellation, int reserved, PolicyVersions policies, CatalogMembership.Bindings groups,
            ref PopulationSnapshot reference, CatalogDeadline deadline, ref Action beforeFirstRead)
        {
            // A validated page cannot contain another family. Only the authority
            // tables and accepted observations have to survive the family boundary.
            var seen = new Dictionary<string, CatalogRow>(StringComparer.Ordinal);
            var continuations = new HashSet<string>(StringComparer.Ordinal);
            string token = null;
            int emptyPages = 0;
            const long cursorBytes = 2304L;
            while (Plan.UsesAutomaticPaging() || PagesAttempted < Plan.MaximumPageAttempts - reserved)
            {
                cancellation.ThrowIfCancellationRequested();
                if (deadline.Expired)
                    return "DeadlineExceeded";
                int pageBudget = RetainedByteLimit;
                long live = 0;
                if (Plan.PopulationBindings.Count != 0)
                {
                    // Account for the index, continuations and current request even
                    // when the next response is a replay or an empty final page.
                    live = EstimatedBytes - futureDecisions + snapshotBytes +
                        128L * seen.Count + cursorBytes * continuations.Count + 2048L;
                    if (live > RetainedByteLimit)
                        return "AllocationBudgetExhausted";
                    pageBudget = (int)(RetainedByteLimit - live);
                    EstimatedCollectionPeakBytes = Math.Max(EstimatedCollectionPeakBytes, live);
                }
                // Remember observed expiry for this capture, even if the clock
                // moves back before a continuation or offline evaluation.
                var request = new CatalogPageRequest(Plan, family, token, cancellation, CollectionId,
                    pageBudget, deadline, InventoryExpired, reference);
                InventoryExpired = request.InventoryExpired;
                if (deadline.Expired)
                    return "DeadlineExceeded";
                // Budget or coverage can skip every roster. A page must never bypass the same check.
                if (beforeFirstRead != null)
                {
                    beforeFirstRead();
                    beforeFirstRead = null;
                    if (deadline.Expired)
                        return "DeadlineExceeded";
                }
                CatalogPage reply = null;
                CatalogEvidence page;
                try
                {
                    PagesAttempted++;
                    reply = source(request);
                }
                catch (OperationCanceledException) { throw; }
                catch (System.Management.Automation.PipelineStoppedException) { throw; }
                catch (Exception failure)
                {
                    if (failure is OutOfMemoryException || failure is AccessViolationException)
                        throw;
                    cancellation.ThrowIfCancellationRequested();
                    return deadline.Expired ? "DeadlineExceeded" : "SourceFailure";
                }
                finally
                {
                    // A sealed copy used its share of the request budget even when
                    // the supplier threw or returned a different receipt.
                    long sealedBytes;
                    page = request.Finish(reply, out sealedBytes);
                    if (Plan.PopulationBindings.Count != 0)
                        EstimatedCollectionPeakBytes = Math.Max(EstimatedCollectionPeakBytes, live + sealedBytes);
                }
                cancellation.ThrowIfCancellationRequested();
                if (deadline.Expired)
                    return "DeadlineExceeded";
                if (!request.Issued(reply) || (reply.Failure == null && page == null))
                    return "InvalidPage";
                if (reply.Failure != null)
                    return reply.Failure;
                if (reply.Next != null && continuations.Contains(reply.Next))
                    return "RepeatedContinuation";

                // Replayed identities must still be checked for conflicts. Reserve
                // space only for new records before admitting the whole page.
                emptyPages = page.Observed + page.Excluded + page.Dependencies == 0 ? emptyPages + 1 : 0;
                if (reply.Next != null && emptyPages >= DomainBufferBudget.EmptyPageLimit)
                    return "EmptyPageLimitExceeded";
                long required = 0;
                int flatRows = 0;
                int repeats = page.DuplicateObservations;
                foreach (CatalogRow row in page.Rows)
                {
                    if (seen.ContainsKey(row.InstanceKey))
                    {
                        repeats++;
                        continue;
                    }
                    required += row.Estimate(Plan) - CollectionKeyBytes(row);
                    if (row.Dimensions.Count == 0)
                        flatRows++;
                }
                // Replays and markers can accumulate without adding retained rows.
                // Preserve the public Int32 counts and reject the whole page before overflow.
                if (page.Excluded > Int32.MaxValue - Excluded ||
                    page.Dependencies > Int32.MaxValue - Dependencies ||
                    repeats > Int32.MaxValue - DuplicateObservations)
                    return "ObservationCountExceeded";

                long reserve = policies == null ? 0L : policies.Reservation(page.pagePolicies);
                if (groups != null)
                    reserve += groups.Reservation(page.pageGroups);
                if (required + reserve > RetainedByteLimit - EstimatedBytes)
                    return "AllocationBudgetExhausted";
                if (Plan.PopulationBindings.Count != 0)
                {
                    long duringRead = live + page.EstimatedBytes + reserve +
                        128L * page.Observed + (reply.Next == null ? 0L : cursorBytes);
                    if (duringRead > RetainedByteLimit)
                        return "AllocationBudgetExhausted";
                    EstimatedCollectionPeakBytes = Math.Max(EstimatedCollectionPeakBytes, duringRead);
                    futureDecisions += flatRows * CatalogRow.FlatDecisionBytes * Plan.Rules[family].Count;
                }
                else if (reply.Next != null && cursorBytes * (continuations.Count + 1L) > RetainedByteLimit)
                {
                    // Without a roster, retained rows and per-family cursor history
                    // have separate bounds. Replays must not grow the latter forever.
                    return "AllocationBudgetExhausted";
                }
                if (deadline.Expired)
                    return "DeadlineExceeded";
                // Only admitted pages can change the reference for the family.
                if (reply.Next != null)
                    continuations.Add(reply.Next);
                if (reference != null && (request.UnboundPage || reply.Source != reference.Source || reply.Cohort != reference.Cohort))
                    reference = null;
                if (policies != null)
                    policies.Admit(page.pagePolicies);
                if (groups != null)
                    groups.Admit(page.pageGroups);
                EstimatedBytes += reserve;
                Excluded += page.Excluded;
                Dependencies += page.Dependencies;
                DuplicateObservations += page.DuplicateObservations;
                if (page.positionReplays != null)
                    foreach (var item in page.positionReplays)
                        Replay(item.Key, item.Value);
                foreach (CatalogRow row in page.Rows)
                {
                    cancellation.ThrowIfCancellationRequested();
                    Admit(row, seen);
                }
                if (reply.Next == null)
                    return "Terminal";
                token = reply.Next;
            }
            return "PageAttemptLimitExceeded";
        }

        internal CatalogEvidence(CatalogPlan plan, object[] observations, CancellationToken cancellation,
            CatalogPageRequest request = null)
        {
            string family = request == null ? null : request.Family;
            RetainedByteLimit = request == null
                ? Math.Min(plan.MaximumRetainedBytes, CatalogPlan.DefaultRetainedBytes)
                : request.RetainedByteLimit;
            if (plan.PolicyAuthority != null)
                pagePolicies = new PolicyVersions();
            if (plan.Membership != null)
                pageGroups = new CatalogMembership.Bindings();
            Plan = plan;
            if (request == null)
                ReservePositions();
            FamilyStatus = new CatalogMap<string>().Freeze();
            Population = new CatalogMap<CatalogCoverage>().Freeze();
            if (observations == null)
                throw CatalogInput.Invalid();
            var seen = new Dictionary<string, CatalogRow>(StringComparer.Ordinal);
            // Reuse only the key collision check within this page. Each admitted map owns its data.
            var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (object observation in observations)
            {
                cancellation.ThrowIfCancellationRequested();
                var fields = CatalogInput.Map(observation, 11, scratch: keys);
                foreach (string name in fields.Keys)
                {
                    if (name != "Family" && name != "SubjectId" && name != "EvidenceId" &&
                        name != "ScopeId" && name != "ReaderViewId" && name != "Qualified" &&
                        name != "Facts" && name != "Dimensions" && name != "Role" &&
                        !(name == "Policy" && plan.PolicyAuthority != null && request != null) &&
                        !(name == "Membership" && request != null && request.MembershipAuthority != null))
                        throw CatalogInput.Invalid();
                }
                if (fields.ContainsKey("Role"))
                {
                    CatalogRow.RequireView(fields, plan);
                    if (family != null && CatalogInput.Name(CatalogInput.Require(fields, "Family")) != family)
                        throw CatalogInput.Invalid();
                    string role = CatalogInput.Name(fields["Role"]);
                    if (role == "Excluded")
                        Excluded++;
                    else if (role == "Dependency")
                        Dependencies++;
                    else
                        throw CatalogInput.Invalid();
                    continue;
                }
                var row = new CatalogRow(fields, family, plan, request, pagePolicies, keys);
                if (pageGroups != null)
                    pageGroups.Observe(row.Links);
                bool temporary = request != null && plan.PopulationBindings.Count != 0;
                Admit(row, seen, temporary);
                if (temporary && TemporaryTableBytes > RetainedByteLimit - EstimatedBytes)
                    throw new InvalidOperationException("The catalog page index exceeds the collection budget.");
            }
            if (request != null && plan.PopulationBindings.Count != 0)
                EstimatedBytes += TemporaryTableBytes;
            EstimatedResultBytes = EstimatedBytes;
        }

        // Even a replay needs its own join tables before the existing bindings
        // can be checked. Only new keys consume space in the retained tables.
        private long TemporaryTableBytes
        {
            get
            {
                return (pagePolicies == null ? 0L : pagePolicies.TableBytes) +
                    (pageGroups == null ? 0L : pageGroups.TableBytes);
            }
        }

        private void Admit(CatalogRow row, Dictionary<string, CatalogRow> seen, bool temporary = false)
        {
            CatalogRow prior;
            if (seen.TryGetValue(row.InstanceKey, out prior))
            {
                DuplicateObservations++;
                PopulationBinding binding;
                if (Plan.PositionChecks.Count != 0 && Plan.PopulationBindings.TryGetValue(row.Family, out binding))
                    foreach (string id in binding.PositionChecks)
                        if (Plan.PositionChecks[id].IsPosition(row.Dimensions))
                            Replay(id, 1);
                // Different policy or group observations on a duplicate can
                // occupy page-local join tables until admission.
                if (temporary && (pageGroups != null || pagePolicies != null))
                    Charge(row, true);
                prior.MergeDuplicate(row);
                return;
            }
            Charge(row, temporary);
            seen.Add(row.InstanceKey, row);
            Rows.Add(row);
        }

        private long CollectionKeyBytes(CatalogRow row)
        {
            // Only the UTF-16 payload of the synthesized key is released.
            // Retain every original field, header and result reservation.
            return releaseInstanceKeys ? 2L * row.InstanceKey.Length : 0L;
        }

        private void Charge(CatalogRow row, bool temporary)
        {
            long keyBytes = CollectionKeyBytes(row);
            snapshotBytes += keyBytes;
            EstimatedBytes += row.Estimate(Plan) - keyBytes;
            if (temporary && row.Dimensions.Count == 0)
                EstimatedBytes -= CatalogRow.FlatDecisionBytes * Plan.Rules[row.Family].Count;
            if (EstimatedBytes > RetainedByteLimit)
                throw new InvalidOperationException("The catalog input exceeds the bounded evidence and decision budget.");
        }
    }

    public sealed class CatalogDecision
    {
        private readonly CatalogLabels labels;
        public PolicyReference Policy { get; private set; }
        public string RuleId { get { return labels.Id; } }
        public string CheckId { get { return labels.CheckId; } }
        public int DefinitionVersion { get { return CatalogLabels.Version; } }
        public string Family { get { return labels.Family; } }
        public string SubjectId { get; private set; }
        public ReadOnlyDictionary<string, string> Dimensions { get; private set; }
        public string EvidenceId { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public string Kind { get { return labels.Kind; } }
        public string Severity { get { return labels.Severity; } }
        public string Guidance { get { return labels.Guidance; } }

        internal CatalogDecision(CatalogRule rule, CatalogRow row, string outcome, string reason,
            string referenceId = null)
        {
            if (rule.UsesPolicy && !row.Conflict && reason != "ConflictingEvidence")
                Policy = row.Policy;
            labels = rule.Labels;
            SubjectId = row.Subject;
            if (row.Dimensions.Count == 0)
                Dimensions = row.Dimensions;
            else
            {
                var selected = new CatalogMap<string>();
                foreach (string name in rule.Dimensions)
                {
                    string value;
                    if (row.Dimensions.TryGetValue(name, out value))
                        selected.Add(name, value);
                }
                Dimensions = selected.Freeze();
            }
            EvidenceId = outcome == "Unknown" ? null : (referenceId ?? row.EvidenceId);
            Outcome = outcome;
            Reason = reason;
        }
    }

    public sealed class CatalogDimensionGap
    {
        public string RuleId { get; private set; }
        public string CheckId { get; private set; }
        public string Family { get; private set; }
        public string SubjectId { get; private set; }
        public ReadOnlyDictionary<string, string> Context { get; private set; }
        public long ExpectedPositions { get; private set; }
        public long ObservedPositions { get; private set; }
        public long MissingPositions { get { return ExpectedPositions - ObservedPositions; } }

        internal CatalogDimensionGap(CatalogRule rule, string subject, CatalogMap<string> context)
        {
            RuleId = rule.Id;
            CheckId = rule.CheckId;
            Family = rule.Family;
            SubjectId = subject;
            Context = context.Freeze();
            ExpectedPositions = Math.Max(1L, rule.ExpectedPositions);
        }

        internal CatalogDimensionGap(CatalogDimensionGap template)
        {
            RuleId = template.RuleId;
            CheckId = template.CheckId;
            Family = template.Family;
            SubjectId = template.SubjectId;
            Context = template.Context;
            ExpectedPositions = template.ExpectedPositions;
        }

        internal void Observe()
        {
            ObservedPositions++;
        }
    }

    public sealed class CatalogPositionCoverage
    {
        public string Reason { get; private set; }
        public long? Expected { get; private set; }
        public long Observed { get; private set; }
        public long? Matched { get; private set; }
        public long? Missing { get { return Expected - Matched; } }
        public long? Unexpected { get { return Observed - Matched; } }
        public long Replayed { get; private set; }

        internal CatalogPositionCoverage(CatalogCoverage population)
        {
            Expected = population.Expected;
            if (Expected.HasValue)
                Matched = 0L;
            Reason = population.Reason == "PopulationRosterMismatch" ? "Complete" : population.Reason;
        }

        internal CatalogPositionCoverage(CatalogEvidence evidence, CatalogRule rule, string blocked)
        {
            Replayed = evidence.Replays(rule.CheckId);
            if (blocked != null)
            {
                Reason = blocked;
                return;
            }
            CatalogCoverage population;
            if (!evidence.Population.TryGetValue(rule.Family, out population) || population.Positions == null)
            {
                Reason = population == null ? "PositionCoverageUnverified" : population.PositionFailure;
                return;
            }
            Expected = population.Positions.Expected[rule.CheckId];
            Matched = 0L;
            string end = evidence.FamilyStatus[rule.Family];
            Reason = end == "Terminal" ? "Complete" : end;
        }

        internal void Observe() { Observed++; }
        internal void Match() { Matched++; }
        internal void Replay() { Replayed++; }
        internal void Seal()
        {
            if (Reason == "Complete" && (Matched != Expected || Matched != Observed))
                Reason = "PositionMismatch";
        }
    }

    public sealed class CatalogResult
    {
        internal readonly Guid EvaluationId;
        internal readonly DateTimeOffset EvaluatedAt;

        // Inventory is positional. Even on a disputed object, an admissible row is not a verdict.
        internal struct InventoryPosition
        {
            internal readonly string Family, Subject, EvidenceId, Reason;
            internal readonly int? Position;

            internal InventoryPosition(CatalogRow row, int ordinal)
            {
                Family = row.Family;
                Reason = row.Conflict ? "ConflictingEvidence" : !row.Qualified ? "UnqualifiedEvidence" :
                    row.UnboundPage ? "PopulationCoverageUnverified" : null;
                Subject = Reason == null ? row.Subject : null;
                EvidenceId = Reason == null ? row.EvidenceId : null;
                Position = Reason == null && row.Dimensions.Count != 0 ? (int?)ordinal : null;
            }
        }

        internal IEnumerable<InventoryPosition> Inventory()
        {
            int position = 0;
            foreach (var row in Evidence.Rows)
                if (Plan.Rules[row.Family].Count == 0)
                    yield return new InventoryPosition(row, ++position);
        }

        public CatalogPlan Plan { get; private set; }
        public CatalogEvidence Evidence { get; private set; }
        public ReadOnlyCollection<CatalogDecision> Decisions { get; private set; }
        public ReadOnlyCollection<CatalogException> ActiveExceptions { get; private set; }
        public ReadOnlyCollection<CatalogDimensionGap> DimensionGaps { get; private set; }
        public ReadOnlyDictionary<string, CatalogPositionCoverage> PositionCoverage { get; private set; }
        public string Status { get; private set; }
        public string PopulationCoverage
        {
            get
            {
                return Evidence.Population.Count == Plan.Families.Count &&
                    Evidence.Population.Values.All(item => item.Reason == "Complete") ? "Complete" : "Limited";
            }
        }

        public ReadOnlyDictionary<string, string> BlockedChecks { get; private set; }

        public long EvaluationScratchBytes { get; private set; }
        public int WithinFamilyOverlaps { get; private set; }
        public int CrossFamilyOverlaps { get; private set; }
        public int OverlappingBatches { get { return WithinFamilyOverlaps + CrossFamilyOverlaps; } }
        public int ReversedOverlaps { get; private set; }

        // One reusable window of references, never a second result graph. The two halves read sealed
        // rows. Positions, membership, exceptions, order and publication stay with the serial owner.
        private sealed class DecisionWindow
        {
            // Include both fact buffers, temporary predicate sets, task overhead and 128 KiB of slots.
            internal const long Reserve = 2L * 1024 * 1024;
            private readonly CatalogDecision[] items = new CatalogDecision[16384];
            private readonly Dictionary<string, object> first = new Dictionary<string, object>(StringComparer.Ordinal);
            private readonly Dictionary<string, object> second = new Dictionary<string, object>(StringComparer.Ordinal);
            private readonly ParallelOptions options;
            private readonly CatalogResult result;
            private readonly DateTimeOffset at;
            private int active, consumed;

            internal DecisionWindow(CatalogResult result, DateTimeOffset at, CancellationToken cancellation)
            {
                this.result = result;
                this.at = at;
                options = new ParallelOptions { MaxDegreeOfParallelism = 2, TaskScheduler = TaskScheduler.Default,
                    CancellationToken = cancellation };
            }

            internal bool TryFill(int start, int end)
            {
                if (end - start < 2)
                    return false;
                var rows = result.Evidence.Rows;
                int split = start + (end - start) / 2;
                bool across = rows[start].Family != rows[end - 1].Family;
                if (across)
                {
                    split = start + 1;
                    while (rows[split].Family == rows[start].Family)
                        split++;
                }
                int count = 0, offset = 0;
                for (int i = start; i < end; i++)
                {
                    if (i == split)
                        offset = count;
                    count += result.Plan.Rules[rows[i].Family].Count;
                    if (count > items.Length)
                        return false;
                }
                if (offset == 0 || offset == count)
                    return false;
                consumed = 0;
                Parallel.Invoke(options, () => Fill(start, split, 0, first, across),
                    () => Fill(split, end, offset, second, across));
                return true;
            }

            private void Fill(int start, int end, int slot, Dictionary<string, object> scratch, bool across)
            {
                bool right = slot != 0;
                if (Interlocked.Increment(ref active) == 2)
                {
                    if (across)
                        result.CrossFamilyOverlaps++;
                    else
                        result.WithinFamilyOverlaps++;
                }
                try
                {
                    for (int i = start; i < end; i++)
                    {
                        var row = result.Evidence.Rows[i];
                        foreach (var rule in result.Plan.Rules[row.Family])
                        {
                            options.CancellationToken.ThrowIfCancellationRequested();
                            items[slot++] = result.Decide(rule, row, scratch, at);
                        }
                    }
                }
                finally
                {
                    if (Interlocked.Decrement(ref active) == 1 && right)
                        result.ReversedOverlaps++;
                }
            }

            internal CatalogDecision Take()
            {
                var item = items[consumed];
                items[consumed++] = null;
                return item;
            }
        }

        private readonly string inventoryOutcome;

        private CatalogDecision Decide(CatalogRule rule, CatalogRow row, Dictionary<string, object> facts,
            DateTimeOffset at)
        {
            string block = null;
            if (BlockedChecks.Count != 0)
                BlockedChecks.TryGetValue(rule.CheckId, out block);
            if (rule.UsesInventoryReview && block == null)
                return new CatalogDecision(rule, row, inventoryOutcome, Evidence.Inventory.Reason, Evidence.Inventory.ReferenceId);
            return rule.Decide(row, facts, false, at, block);
        }

        internal CatalogResult(CatalogEvidence evidence, CancellationToken cancellation, bool overlap)
        {
            Plan = evidence.Plan;
            Evidence = evidence;
            Status = Plan.ActiveChecks.Count == 0 ? "InventoryOnly" : evidence.Observed == 0 ? "Limited" : "Complete";
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var blocked = new CatalogMap<string>();
            var at = default(DateTimeOffset);
            bool inventoryActive = false;
            if (Plan.Domain != null || Plan.ManagedWorker)
            {
                // One time boundary for the evaluation, including replay of an earlier collection.
                at = DateTimeOffset.UtcNow;
                if (Plan.ManagedWorker)
                {
                    EvaluationId = Guid.NewGuid();
                    EvaluatedAt = at;
                }
                inventoryActive = Plan.Domain != null && !evidence.InventoryExpired && at < Plan.Domain.Inventory.ExpiresUtc;
                foreach (CatalogRule rule in Plan.Rules.Values.SelectMany(list => list))
                {
                    string reason = rule.ApprovalFailure(!inventoryActive);
                    if (rule.UsesInventoryReview)
                    {
                        var receipt = evidence.Inventory;
                        if (receipt == null)
                            reason = "ApprovalRequired";
                        else if (receipt.Status == "Unknown")
                            reason = receipt.Reason;
                        else if (evidence.Population["Domain"].Reason != "Complete")
                            reason = "DomainUnverified";
                        else if (String.IsNullOrEmpty(receipt.ReferenceId))
                            reason = "UnqualifiedObservation";
                        else if (rule.Id == InventoryPlan.Identity && receipt.Status == "IdentityMatched")
                            inventoryOutcome = "Observed";
                        else if (rule.Id == InventoryPlan.Dacl && receipt.Status == "ConditionPresent")
                            inventoryOutcome = "Finding";
                        else if (rule.Id == InventoryPlan.Dacl && receipt.Status == "ConditionAbsent")
                            inventoryOutcome = "ScopedNonfinding";
                        else
                            reason = "UnqualifiedObservation";
                    }
                    if (reason != null)
                        blocked.Add(rule.CheckId, reason);
                }
                if (blocked.Count != 0)
                    Status = "Limited";
            }
            BlockedChecks = blocked.Freeze();
            var projectedSubjects = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            int capacity = 0;
            foreach (var row in evidence.Rows)
            {
                cancellation.ThrowIfCancellationRequested();
                seen.Add(row.Family);
                capacity = checked(capacity + Plan.Rules[row.Family].Count);
                if (row.Dimensions.Count == 0)
                    continue;
                HashSet<string> subjects;
                if (!projectedSubjects.TryGetValue(row.Family, out subjects))
                {
                    subjects = new HashSet<string>(StringComparer.Ordinal);
                    projectedSubjects.Add(row.Family, subjects);
                }
                subjects.Add(row.Subject);
            }

            var decisions = new Plan.IntentItems<CatalogDecision>(capacity);
            var annotations = new Dictionary<int, CatalogException>();
            var contexts = new Dictionary<string, CatalogDimensionGap>(StringComparer.Ordinal);
            var coverage = new List<CatalogDimensionGap>();
            var proofs = new CatalogMap<CatalogPositionCoverage>();
            foreach (var pair in Plan.PositionChecks)
            {
                cancellation.ThrowIfCancellationRequested();
                string reason;
                blocked.TryGetValue(pair.Key, out reason);
                proofs.Add(pair.Key, new CatalogPositionCoverage(evidence, pair.Value, reason));
            }
            foreach (var population in evidence.Population.Values)
            {
                var reference = population.Positions;
                if (reference == null)
                    continue;
                foreach (var pair in reference.Groups)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (blocked.ContainsKey(pair.Value.CheckId))
                        continue;
                    // Repeated evaluations never mutate a sealed template.
                    var group = new CatalogDimensionGap(pair.Value);
                    contexts.Add(pair.Key, group);
                    coverage.Add(group);
                }
            }
            var positions = new Dictionary<string, int>(StringComparer.Ordinal);
            DecisionWindow window = null;
            if (overlap && capacity > 1 &&
                evidence.EstimatedResultBytes <= evidence.RetainedByteLimit - DecisionWindow.Reserve)
            {
                EvaluationScratchBytes = DecisionWindow.Reserve;
                window = new DecisionWindow(this, at, cancellation);
            }
            // Evaluate sealed evidence only. Late policy or identity conflicts can
            // change an earlier page. No fact buffer escapes its batch.
            for (int start = 0; start < evidence.Observed; start += Plan.PageSize)
            {
                int end = Math.Min(start + Plan.PageSize, evidence.Observed);
                bool staged = window != null && window.TryFill(start, end);
                var facts = staged ? null : new Dictionary<string, object>(StringComparer.Ordinal);
                for (int i = start; i < end; i++)
                {
                    var row = evidence.Rows[i];
                    cancellation.ThrowIfCancellationRequested();
                    // Include a plain row when another position for this same
                    // subject projects to the same check, in either arrival order.
                    HashSet<string> subjects;
                    bool projected = projectedSubjects.TryGetValue(row.Family, out subjects) &&
                        subjects.Contains(row.Subject);
                    foreach (var rule in Plan.Rules[row.Family])
                    {
                        cancellation.ThrowIfCancellationRequested();
                        var decision = staged ? window.Take() : Decide(rule, row, facts, at);
                        CatalogPositionCoverage proof = null;
                        if (proofs.Count != 0 && rule.HasContext)
                            proofs.TryGetValue(rule.CheckId, out proof);
                        if (projected)
                        {
                            string key = rule.CheckId + "\0" + row.Subject + "\0" +
                                String.Join("\0", decision.Dimensions.Select(d => d.Key + "\0" + d.Value));
                            int prior;
                            if (positions.TryGetValue(key, out prior))
                            {
                                if (proof != null && rule.IsPosition(decision.Dimensions))
                                    proof.Replay();
                                // A matching verdict can describe two different unsupported builds.
                                CatalogException extension;
                                if (rule.Id == DomainEvidence.Lifecycle && annotations.TryGetValue(prior, out extension))
                                {
                                    var current = rule.SupportExtension(row, at);
                                    if (current == null || current.EntryId != extension.LifecycleEntryId)
                                        annotations.Remove(prior);
                                }
                                var first = decisions[prior];
                                if (first.Outcome != decision.Outcome || first.Reason != decision.Reason ||
                                    first.EvidenceId != decision.EvidenceId ||
                                    !PolicyReference.Equivalent(first.Policy, decision.Policy))
                                {
                                    decisions[prior] = new CatalogDecision(rule, row, "Unknown", "ConflictingEvidence");
                                    Status = "Limited";
                                }
                                continue;
                            }
                            positions.Add(key, decisions.Count);
                        }
                        if (rule.ExpectedPositions != 0 || proof != null)
                            rule.RecordPosition(decision, contexts, coverage, proof);
                        if (decision.Outcome == "Unknown" || decision.Outcome == "Diagnostic")
                            Status = "Limited";
                        if (inventoryActive && decision.Outcome == "Finding")
                        {
                            // OS exceptions also require the exact catalog entry and version.
                            var approval = rule.Id == DomainEvidence.Lifecycle
                                ? rule.SupportExtension(row, at) : Plan.Domain.Exceptions.Match(decision, at);
                            if (approval != null)
                                annotations.Add(decisions.Count,
                                    new CatalogException(decision, approval, Plan.Domain.Inventory.ExpiresUtc));
                        }
                        decisions.Add(decision);
                    }
                }
            }
            DimensionGaps = ADAnalyzer.Assessment.Plan.Freeze(coverage.Where(item => item.MissingPositions > 0));
            foreach (var proof in proofs.Values)
            {
                proof.Seal();
                if (proof.Reason != "Complete")
                    Status = "Limited";
            }
            PositionCoverage = proofs.Freeze();
            if (DimensionGaps.Count != 0 || evidence.FamilyStatus.Values.Any(status => status != "Terminal") ||
                Plan.Rules.Any(pair => pair.Value.Count != 0 && !seen.Contains(pair.Key)))
                Status = "Limited";
            Decisions = decisions.AsReadOnly();
            // A later position can replace an earlier finding with a conflict.
            ActiveExceptions = ADAnalyzer.Assessment.Plan.Freeze(annotations.Where(pair =>
                Object.ReferenceEquals(Decisions[pair.Key], pair.Value.Finding)).OrderBy(pair => pair.Key)
                .Select(pair => pair.Value));
        }
    }

    public sealed class CatalogAnalyzer
    {
        public CatalogProfile Assessment { get; private set; }

        // The trusted host supplies managed adapters. PowerShell callbacks remain on their own caller.
        public static CatalogAnalyzer CreateManagedWorker(object definition,
            Func<CatalogPageRequest, CatalogPage> pages,
            Func<CatalogPopulationRequest, CatalogPopulation> populations, object bindings)
        {
            return CreateManagedWorker(definition, pages, populations, bindings, null);
        }

        public static CatalogAnalyzer CreateManagedWorker(object definition,
            Func<CatalogPageRequest, CatalogPage> pages,
            Func<CatalogPopulationRequest, CatalogPopulation> populations, object bindings, InventoryReview review)
        {
            RequireAdapter(pages);
            RequireAdapter(populations);
            if (bindings == null || Object.ReferenceEquals(pages.Target, populations.Target))
                throw CatalogInput.Invalid();
            return new CatalogAnalyzer(definition, pages, CancellationToken.None, populations, bindings, true, review);
        }

        internal static void RequireAdapter<TRequest, TReply>(Func<TRequest, TReply> reader)
        {
            if (reader == null || reader.Target == null || reader.GetInvocationList().Length != 1)
                throw CatalogInput.Invalid();
            var target = reader.Target.GetType();
            var method = reader.Method;
            if (!target.IsClass || !target.IsSealed || !target.IsVisible || target.Assembly.IsDynamic ||
                method.DeclaringType != target || !method.IsPublic || method.IsStatic ||
                method.ReturnType != typeof(TReply) || method.GetParameters().Length != 1 ||
                method.GetParameters()[0].ParameterType != typeof(TRequest))
                throw CatalogInput.Invalid();
        }

        public CatalogAnalyzer(object definition)
            : this(definition, null, CancellationToken.None)
        {
        }

        public CatalogAnalyzer(object definition, Func<CatalogPageRequest, CatalogPage> source,
            CancellationToken cancellation)
            : this(definition, source, cancellation, null, null)
        {
        }

        public CatalogAnalyzer(object definition, Func<CatalogPageRequest, CatalogPage> source,
            CancellationToken cancellation, Func<CatalogPopulationRequest, CatalogPopulation> populationSource,
            object bindings)
            : this(definition, source, cancellation, populationSource, bindings, false)
        {
        }

        private CatalogAnalyzer(object definition, Func<CatalogPageRequest, CatalogPage> source,
            CancellationToken cancellation, Func<CatalogPopulationRequest, CatalogPopulation> populationSource,
            object bindings, bool managedWorker, InventoryReview review = null)
        {
            if ((populationSource == null) != (bindings == null) || (populationSource != null && source == null))
                throw CatalogInput.Invalid();
            var wrapped = definition as System.Management.Automation.PSObject;
            var inputs = (wrapped == null ? definition : wrapped.ImmediateBaseObject) as DomainProfile.Inputs;
            var fields = CatalogInput.Map(inputs == null ? definition : inputs.Definition, 11);
            var allowed = new[] { "ProfileId", "ScopeId", "ReaderViewId", "Families", "Rules",
                "MaximumPageAttempts", "MaximumRetainedBytes", "PolicyAuthority", "MembershipAuthority", "DomainPolicy",
                "CollectionDeadlineMilliseconds" };
            if (fields.Keys.Any(key => !allowed.Contains(key, StringComparer.Ordinal)))
                throw CatalogInput.Invalid();
            int? duration = null;
            if (fields.ContainsKey("CollectionDeadlineMilliseconds"))
            {
                duration = Limit(fields, "CollectionDeadlineMilliseconds", 0);
                if (source == null || duration < 1)
                    throw CatalogInput.Invalid();
            }
            int? attempts = fields.ContainsKey("MaximumPageAttempts")
                ? (int?)Limit(fields, "MaximumPageAttempts", 0) : null;
            int bytes = Limit(fields, "MaximumRetainedBytes",
                source == null ? CatalogPlan.DefaultRetainedBytes : Int32.MaxValue);
            if (source == null && bytes > CatalogPlan.DefaultRetainedBytes)
                throw CatalogInput.Invalid();
            PolicyAuthority authority = null;
            if (fields.ContainsKey("PolicyAuthority"))
            {
                if (source == null)
                    throw CatalogInput.Invalid();
                authority = new PolicyAuthority(fields["PolicyAuthority"]);
            }
            PolicyAuthority membership = null;
            if (fields.ContainsKey("MembershipAuthority"))
            {
                if (source == null)
                    throw CatalogInput.Invalid();
                membership = new PolicyAuthority(fields["MembershipAuthority"]);
            }
            string scope = CatalogInput.Name(CatalogInput.Require(fields, "ScopeId"));
            var declarations = CatalogInput.Require(fields, "Rules") as object[];
            DomainPolicy domain = null;
            if (fields.ContainsKey("DomainPolicy"))
            {
                domain = new DomainPolicy(fields["DomainPolicy"], inputs == null ? null : inputs.Inventory,
                    scope, authority, membership);
                declarations = DomainRoles.WithMembership(domain.Roles, DomainProfile.CopyRules(declarations));
            }
            else if (inputs != null)
                throw CatalogInput.Invalid();

            Assessment = new CatalogProfile(
                CatalogInput.Name(CatalogInput.Require(fields, "ProfileId")), scope,
                CatalogInput.Name(CatalogInput.Require(fields, "ReaderViewId")),
                CatalogInput.Names(CatalogInput.Require(fields, "Families")),
                declarations, source, cancellation, attempts, bytes, authority, membership, domain, populationSource,
                bindings, duration, managedWorker, review);
        }

        private static int Limit(Dictionary<string, object> fields, string key, int defaultValue)
        {
            object value;
            if (!fields.TryGetValue(key, out value))
                return defaultValue;
            if (!(value is int))
                throw CatalogInput.Invalid();
            return (int)value;
        }
    }

    public sealed class CatalogObjectFindings
    {
        public string Family { get; private set; }
        public string SubjectId { get; private set; }
        public ReadOnlyCollection<CatalogDecision> Findings { get; private set; }

        internal CatalogObjectFindings(CatalogDecision first, Plan.IntentItems<CatalogDecision> items)
        {
            Family = first.Family;
            SubjectId = first.SubjectId;
            Findings = items.AsReadOnly();
        }
    }

    public sealed class CatalogObjectDetail
    {
        public string Family { get; private set; }
        public string SubjectId { get; private set; }
        public bool InventoryOnly { get; private set; }
        public CatalogCoverage FamilyPopulation { get; private set; }
        public IEnumerable<CatalogDecision> Decisions { get; private set; }
        public IEnumerable<CatalogException> ActiveExceptions { get; private set; }
        public IEnumerable<CatalogDimensionGap> DimensionGaps { get; private set; }

        internal CatalogObjectDetail(CatalogResult result, string family, string subjectId, int first)
        {
            Family = family;
            SubjectId = subjectId;
            InventoryOnly = first < 0;
            CatalogCoverage population;
            result.Evidence.Population.TryGetValue(family, out population);
            FamilyPopulation = population;

            Decisions = InventoryOnly ? Enumerable.Empty<CatalogDecision>() : StreamDecisions(result.Decisions, first);
            ActiveExceptions = result.ActiveExceptions.Where(e =>
                e.Finding.Family == family && e.Finding.SubjectId == subjectId);
            DimensionGaps = result.DimensionGaps.Where(g => g.Family == family && g.SubjectId == subjectId);
        }

        private static IEnumerable<CatalogDecision> StreamDecisions(ReadOnlyCollection<CatalogDecision> issued, int first)
        {
            // The issued list is frozen. Later positions for this subject need not be contiguous.
            var selected = issued[first];
            yield return selected;
            for (int i = first + 1; i < issued.Count; i++)
            {
                var item = issued[i];
                if (item.Family == selected.Family && item.SubjectId == selected.SubjectId)
                    yield return item;
            }
        }
    }

    public sealed class CatalogReport
    {
        public CatalogResult Evaluation { get; private set; }
        public ReadOnlyCollection<CatalogObjectFindings> FindingsByObject { get; private set; }
        public ReadOnlyDictionary<string, int> Totals { get; private set; }

        public CatalogObjectDetail InspectObject(string family, string subjectId)
        {
            CatalogInput.Name(family);
            CatalogInput.Name(subjectId, 256);
            List<CatalogRule> rules;
            if (!Evaluation.Plan.Rules.TryGetValue(family, out rules))
                return null;

            if (rules.Count == 0)
            {
                // No decision can establish an inventory encounter. Never infer one from a roster.
                bool observed = false;
                foreach (var row in Evaluation.Evidence.Rows)
                {
                    if (row.Family != family || row.Subject != subjectId)
                        continue;
                    if (!row.Qualified || row.Conflict)
                        return null;
                    observed = true;
                }
                return observed ? new CatalogObjectDetail(Evaluation, family, subjectId, -1) : null;
            }

            var issued = Evaluation.Decisions;
            for (int i = 0; i < issued.Count; i++)
            {
                var item = issued[i];
                if (item.Family == family && item.SubjectId == subjectId)
                    return new CatalogObjectDetail(Evaluation, family, subjectId, i);
            }
            return null;
        }

        public ReadOnlyDictionary<string, int> CountFindingsBySeverity()
        {
            var counts = new CatalogMap<int>();
            foreach (var group in FindingsByObject)
            {
                foreach (var finding in group.Findings)
                {
                    int count;
                    counts.TryGetValue(finding.Severity, out count);
                    counts[finding.Severity] = count + 1;
                }
            }
            return counts.Freeze();
        }

        internal CatalogReport(CatalogResult result)
        {
            if (result == null)
                throw new ArgumentNullException("result");
            Evaluation = result;
            var totals = new CatalogMap<int>();
            var groups = new Plan.IntentItems<CatalogObjectFindings>(0);
            var byObject = new Dictionary<Tuple<string, string>, Plan.IntentItems<CatalogDecision>>();
            foreach (var decision in result.Decisions)
            {
                int count;
                totals.TryGetValue(decision.Outcome, out count);
                totals[decision.Outcome] = count + 1;
                if (decision.Outcome != "Finding")
                    continue;

                // Group only final decisions. A later page can invalidate an earlier observation.
                var key = Tuple.Create(decision.Family, decision.SubjectId);
                Plan.IntentItems<CatalogDecision> findings;
                if (!byObject.TryGetValue(key, out findings))
                {
                    findings = new Plan.IntentItems<CatalogDecision>(1);
                    byObject.Add(key, findings);
                    groups.Add(new CatalogObjectFindings(decision, findings));
                }
                findings.Add(decision);
            }
            FindingsByObject = groups.AsReadOnly();
            Totals = totals.Freeze();
        }
    }

    public sealed class CatalogProfile
    {
        private readonly CatalogPlan plan;
        private readonly Func<CatalogPageRequest, CatalogPage> source;
        private readonly Func<CatalogPopulationRequest, CatalogPopulation> populationSource;
        private readonly CancellationToken cancellation;
        private readonly int? deadlineMilliseconds;
        private readonly InventoryReview review;
        private readonly bool managedWorker;

        internal CatalogProfile(string profileId, string scopeId, string readerViewId,
            string[] families, object[] definitions, Func<CatalogPageRequest, CatalogPage> source,
            CancellationToken cancellation, int? maximumPageAttempts, int maximumRetainedBytes,
            PolicyAuthority authority, PolicyAuthority membership, DomainPolicy domain,
            Func<CatalogPopulationRequest, CatalogPopulation> populationSource, object bindings,
            int? deadlineMilliseconds, bool managedWorker = false, InventoryReview review = null)
        {
            this.managedWorker = managedWorker;
            this.deadlineMilliseconds = deadlineMilliseconds;
            plan = new CatalogPlan(profileId, scopeId, readerViewId, families, definitions,
                maximumPageAttempts, maximumRetainedBytes, authority, membership, domain, bindings, managedWorker);
            this.source = source;
            if (plan.InventoryOperation != null && review != null)
            {
                review.RequireManaged(plan, source.Target, populationSource.Target);
                this.review = review;
            }
            this.populationSource = populationSource;
            this.cancellation = cancellation;
        }

        public ScanOperation Start(CatalogPlan issued)
        {
            return Start(issued, false);
        }

        public ScanOperation Start(CatalogPlan issued, bool overlap)
        {
            if (!managedWorker || !Object.ReferenceEquals(plan, issued))
                throw CatalogInput.Invalid();
            return ScanWorker.StartCatalog(this, overlap);
        }

        private ScanOperation Owned(ScanOperation operation)
        {
            if (!managedWorker || operation == null || !Object.ReferenceEquals(this, operation.Owner))
                throw CatalogInput.Invalid();
            return operation;
        }

        public ScanProgress Status(ScanOperation operation)
        {
            return Owned(operation).Snapshot();
        }

        public bool Cancel(ScanOperation operation)
        {
            return Owned(operation).RequestCancellation();
        }

        public ScanProgress Shutdown(ScanOperation operation, TimeSpan timeout)
        {
            return Owned(operation).Shutdown(timeout);
        }

        public CatalogResult GetResult(ScanOperation operation)
        {
            return Owned(operation).GetCatalogResult();
        }

        internal CatalogResult Execute(ScanOperation operation, CancellationToken token, bool overlap, Action beforeExecution)
        {
            Owned(operation).RequireActive();
            Action dispatch = null;
            if (beforeExecution != null)
                dispatch = () =>
                {
                    operation.RequireActive();
                    beforeExecution();
                    operation.RequireActive();
                };
            var evidence = new CatalogEvidence(plan,
                request => operation.ReadCatalog(source, request, false), token,
                request => operation.ReadCatalog(populationSource, request, true), deadlineMilliseconds, dispatch, review, operation);
            operation.BeforeEvaluation();
            return Evaluate(plan, evidence, token, overlap);
        }

        public CatalogEvidence Collect(CatalogPlan issued)
        {
            if (managedWorker || !Object.ReferenceEquals(plan, issued) || source == null)
                throw CatalogInput.Invalid();
            cancellation.ThrowIfCancellationRequested();
            return new CatalogEvidence(issued, source, cancellation, populationSource, deadlineMilliseconds);
        }

        public CatalogReport ScanReport()
        {
            return Reports.ForCatalogScan(Scan(Plan()));
        }

        public CatalogResult Scan(CatalogPlan issued)
        {
            return Evaluate(issued, Collect(issued), cancellation);
        }

        public CatalogProfile(string profileId, string scopeId, string readerViewId,
            string[] families, object[] definitions)
        {
            plan = new CatalogPlan(profileId, scopeId, readerViewId, families, definitions);
        }

        public CatalogPlan Plan()
        {
            return plan;
        }

        public CatalogEvidence Collect(CatalogPlan issued, object[] observations)
        {
            return Collect(issued, observations, CancellationToken.None);
        }

        public CatalogEvidence Collect(CatalogPlan issued, object[] observations, CancellationToken cancellation)
        {
            if (managedWorker || !Object.ReferenceEquals(plan, issued) || plan.PolicyAuthority != null || plan.Membership != null)
                throw CatalogInput.Invalid();
            cancellation.ThrowIfCancellationRequested();
            return new CatalogEvidence(issued, observations, cancellation);
        }

        public CatalogResult Evaluate(CatalogPlan issued, CatalogEvidence evidence)
        {
            return Evaluate(issued, evidence, evidence != null && evidence.PagesAttempted != 0 ?
                cancellation : CancellationToken.None);
        }

        public CatalogResult Evaluate(CatalogPlan issued, CatalogEvidence evidence, CancellationToken cancellation)
        {
            return Evaluate(issued, evidence, cancellation, false);
        }

        private CatalogResult Evaluate(CatalogPlan issued, CatalogEvidence evidence, CancellationToken cancellation,
            bool overlap)
        {
            if (!Object.ReferenceEquals(plan, issued) || evidence == null || !Object.ReferenceEquals(plan, evidence.Plan))
                throw CatalogInput.Invalid();
            cancellation.ThrowIfCancellationRequested();
            return new CatalogResult(evidence, cancellation, overlap);
        }

        public CatalogResult Scan(CatalogPlan issued, object[] observations)
        {
            return Scan(issued, observations, CancellationToken.None);
        }

        public CatalogResult Scan(CatalogPlan issued, object[] observations, CancellationToken cancellation)
        {
            return Evaluate(issued, Collect(issued, observations, cancellation), cancellation);
        }
    }

    // A catalog is passive data. Read once, refuse ambiguous keys before building
    // dictionaries and leave role, approval and evidence admission to the Plan.
    internal static class CatalogFile
    {
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        private static InvalidDataException Invalid(string reason)
        {
            return new InvalidDataException("Invalid ADEnvironment catalog: " + reason + ".");
        }

        private static FileStream Open(string path)
        {
            bool windows = Environment.OSVersion.Platform == PlatformID.Win32NT;
            if (String.IsNullOrEmpty(path) || !path.EndsWith(".json", StringComparison.Ordinal) ||
                !(windows ? Regex.IsMatch(path, @"\A[A-Za-z]:[\\/][^:]+\z") :
                    path.StartsWith("/", StringComparison.Ordinal) && !path.StartsWith("//", StringComparison.Ordinal)))
                throw Invalid("expected an absolute local .json path");
            path = Path.GetFullPath(path);
            if (windows)
                return ApprovedLocalFile.Open(path);
            string component = "/";
            foreach (string part in path.Substring(1).Split('/'))
            {
                component = Path.Combine(component, part);
                if (LocalFileAdmission.IsReparsePoint(File.GetAttributes(component)))
                    throw Invalid("symbolic link");
            }
            if (!LocalFileAdmission.IsOrdinaryFile(File.GetAttributes(path)))
                throw Invalid("expected an ordinary file");
            return File.OpenRead(path);
        }

        private static Hashtable Read(string path)
        {
            byte[] bytes;
            using (var stream = Open(path))
            using (var input = new BinaryReader(stream))
            {
                long size = stream.Length;
                if (size == 0 || size > 1024 * 1024)
                    throw Invalid("expected 1 to 1048576 bytes");
                int length = (int)size;
                bytes = input.ReadBytes(length);
                if (bytes.Length != length || stream.ReadByte() != -1)
                    throw Invalid("length changed during read");
            }
            var quotas = new XmlDictionaryReaderQuotas {
                MaxDepth = 32, MaxStringContentLength = 4096, MaxNameTableCharCount = 65536
            };
            try
            {
                int start = bytes.Length >= 3 && bytes[0] == 239 && bytes[1] == 187 && bytes[2] == 191 ? 3 : 0;
                int length = bytes.Length - start;
                Utf8.GetCharCount(bytes, start, length);
                // The framework reader can stop at the first object or accept a trailing comma.
                int depth = 0;
                bool quoted = false;
                byte previous = 0;
                for (int i = start; i < bytes.Length; i++)
                {
                    byte b = bytes[i];
                    if (quoted && b == '\\') { i++; continue; }
                    if (quoted && b < 32) throw Invalid("control character");
                    if (b == '"') quoted = !quoted;
                    if (quoted || b == ' ' || b == 9 || b == 10 || b == 13) continue;
                    if (depth == 0 && (previous != 0 || b != '{')) throw Invalid("expected one object");
                    if (b == '{' || b == '[') depth++;
                    if (b == '}' || b == ']')
                    {
                        if (previous == ',') throw Invalid("trailing comma");
                        depth--;
                    }
                    previous = b;
                }
                if (depth != 0 || quoted || previous != '}') throw Invalid("incomplete object");
                using (var reader = JsonReaderWriterFactory.CreateJsonReader(bytes, start, length, Utf8, quotas, null))
                {
                    reader.MoveToContent();
                    int remaining = 524288;
                    var root = Value(reader, ref remaining) as Hashtable;
                    if (root == null || reader.MoveToContent() != XmlNodeType.None) throw Invalid("expected one object");
                    return root;
                }
            }
            catch (XmlException) { throw Invalid("malformed or over-limit JSON"); }
            catch (EncoderFallbackException) { throw Invalid("unpaired Unicode surrogate"); }
            catch (DecoderFallbackException) { throw Invalid("invalid UTF-8"); }
        }

        private static object Value(XmlDictionaryReader reader, ref int remaining)
        {
            if (--remaining < 0 || reader.NamespaceURI.Length != 0 || reader.AttributeCount != 1)
                throw Invalid("unexpected property or excessive input");
            string type = reader.GetAttribute("type");
            if (type == "object")
            {
                var map = new Hashtable(StringComparer.Ordinal);
                var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                reader.ReadStartElement();
                while (reader.MoveToContent() == XmlNodeType.Element)
                {
                    string key = CatalogInput.Name(reader.LocalName);
                    if (!keys.Add(key) || keys.Count > 256) throw Invalid("duplicate or excessive properties");
                    map.Add(key, Value(reader, ref remaining));
                }
                reader.ReadEndElement();
                return map;
            }
            if (type == "array")
            {
                var items = new List<object>();
                reader.ReadStartElement();
                while (reader.MoveToContent() == XmlNodeType.Element)
                {
                    if (items.Count == 4096) throw Invalid("excessive list");
                    items.Add(Value(reader, ref remaining));
                }
                reader.ReadEndElement();
                return items.ToArray();
            }
            string value = reader.ReadElementContentAsString();
            if (type == "string" && value.Length <= 4096)
            {
                Utf8.GetByteCount(value);
                return value;
            }
            if (type == "boolean" && (value == "true" || value == "false")) return value == "true";
            if (type == "null") return null;
            int number;
            if (type == "number" && Int32.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out number)
                && number.ToString(CultureInfo.InvariantCulture) == value) return number;
            throw Invalid("expected a string, Boolean, null or 32-bit integer");
        }

        private static object[] List(object input)
        {
            var items = input as object[];
            if (items == null || items.Length == 0) throw Invalid("expected a nonempty list");
            return items;
        }

        internal static HashSet<string> PolicyInputs(Hashtable rule, RulePredicate applies, RulePredicate when)
        {
            var inputs = new HashSet<string>(applies.Parameters, StringComparer.Ordinal);
            inputs.UnionWith(when.Parameters);
            if (rule.ContainsKey("disabledWhen"))
                inputs.UnionWith(RulePredicate.Compile(rule["disabledWhen"]).Parameters);
            return inputs;
        }

        internal static object[] Load(string path, Dictionary<string, Hashtable> overrides)
        {
            var root = Read(path);
            if (root.Count != 3 || !"ADEnvironment".Equals(root["catalog"]) || !CatalogLabels.Version.Equals(root["version"]))
                throw Invalid("expected ADEnvironment version 1 and families");
            var result = new List<object>();
            var families = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (object block in List(root["families"]))
            {
                var group = CatalogInput.Map(block, 4);
                string family = CatalogInput.Name(CatalogInput.Require(group, "family"));
                string guidance = CatalogInput.Name(CatalogInput.Require(group, "guidance"), 1024);
                if (!families.Add(family) || families.Count > 128 ||
                    group.Keys.Any(k => k != "family" && k != "guidance" && k != "each" && k != "checks"))
                    throw Invalid("unknown field or duplicate family");
                if (group.ContainsKey("each")) CatalogInput.Names(group["each"]);
                foreach (object item in List(CatalogInput.Require(group, "checks")))
                {
                    var rule = item as Hashtable;
                    if (rule == null || rule.Keys.Cast<string>().Any(k => !Allowed.Contains(k)))
                        throw Invalid("unknown check field");
                    string id = CatalogInput.Name(rule["id"]);
                    if (!ids.Add(id) || ids.Count > 4096) throw Invalid("duplicate or excessive checks");
                    rule.Add("catalog", "ADEnvironment");
                    rule.Add("definitionVersion", CatalogLabels.Version);
                    rule.Add("family", family);
                    rule.Add("configuredCheckId", id);
                    rule.Add("needsBinding", new object[0]);
                    if (!rule.ContainsKey("enabled")) rule.Add("enabled", true);
                    if (!rule.ContainsKey("kind")) rule.Add("kind", "decision");
                    if (!rule.ContainsKey("severity")) rule.Add("severity", "Defect");
                    if (!rule.ContainsKey("guidance")) rule.Add("guidance", guidance);
                    if (!rule.ContainsKey("each") && group.ContainsKey("each")) rule.Add("each", ((object[])group["each"]).Clone());
                    if (rule.ContainsKey("unit")) CatalogInput.Name(rule["unit"]);
                    if (rule.ContainsKey("evidenceGate")) CatalogInput.Name(rule["evidenceGate"], 1024);
                    CatalogInput.Names(rule["requires"]);
                    var applies = RulePredicate.Compile(rule["applies"]);
                    var when = RulePredicate.Compile(rule["when"]);
                    var fields = new SortedSet<string>(applies.Fields, StringComparer.Ordinal);
                    fields.UnionWith(when.Fields);
                    if (rule.ContainsKey("extraFacts"))
                    {
                        fields.UnionWith(CatalogInput.Names(rule["extraFacts"]));
                        rule.Remove("extraFacts");
                    }
                    rule.Add("facts", fields.ToArray());
                    var operands = PolicyInputs(rule, applies, when);
                    if (rule.ContainsKey("options"))
                    {
                        var selected = CatalogInput.Map(rule["options"], 64);
                        if (overrides == null || rule.ContainsKey("parameters") || selected.Count == 0 ||
                            !operands.IsSupersetOf(selected.Keys))
                            throw Invalid("expected only referenced options in a selected profile");
                        rule.Add("parameters", rule["options"]);
                        overrides.Add(id, (Hashtable)rule["options"]);
                        rule.Remove("options");
                    }
                    if (!rule.ContainsKey("parameters")) rule.Add("parameters", new Hashtable(StringComparer.Ordinal));
                    // Some policy inputs feed evidence projection before the predicate runs.
                    if (fields.Contains("privilegedGroup.count") || fields.Contains("privilegeResolution") ||
                        id == "group.privileged.foreign.member") operands.Add("Policy.PrivilegedSids");
                    if (id.StartsWith("gpo.right.", StringComparison.Ordinal)) operands.Add("Policy.AllowedUserRightSids");
                    if (!operands.SetEquals(CatalogInput.Map(rule["parameters"], 64).Keys))
                        throw Invalid("missing or unrecognized policy parameter");

                    // Validate before starter defaults can mask malformed input, even when disabled.
                    if (!(rule["enabled"] is bool)) throw Invalid("enabled must be Boolean");
                    bool enabled = (bool)rule["enabled"];
                    rule["enabled"] = true;
                    new CatalogRule(rule);
                    rule["enabled"] = enabled;
                    result.Add(rule);
                }
            }
            return result.ToArray();
        }

        private static readonly HashSet<string> Allowed = new HashSet<string>(StringComparer.Ordinal) {
            "id", "when", "applies", "requires", "disabledWhen", "unit", "parameters", "options", "extraFacts",
            "each", "severity", "kind", "guidance", "enabled", "evidenceGate"
        };
    }

    // Starter expansion is explicit. Opening an existing profile never reapplies defaults.
    public static class DomainProfile
    {
        public static object[] ReadTemplates(string catalogPath)
        {
            return CatalogFile.Load(catalogPath, null);
        }

        public static Hashtable FromCatalog(string profileId, string scopeId, string readerViewId, string catalogPath)
        {
            var options = new Dictionary<string, Hashtable>(StringComparer.Ordinal);
            var profile = Create(profileId, scopeId, readerViewId, CatalogFile.Load(catalogPath, options));
            foreach (Hashtable rule in (object[])profile["Rules"])
            {
                string id = (string)rule["id"];
                // Domain defaults can replace a predicate while leaving its old parameter in the map.
                var applies = RulePredicate.Compile(rule["applies"]);
                var when = RulePredicate.Compile(rule["when"]);
                var used = CatalogFile.PolicyInputs(rule, applies, when);
                var targets = (Hashtable)rule["parameters"];
                var fields = CatalogInput.Names(rule["facts"]);
                if (used.Any(key => !targets.ContainsKey(key)) ||
                    applies.Fields.Concat(when.Fields).Except(fields, StringComparer.Ordinal).Any())
                    throw new ArgumentException("Missing catalog input after domain defaults.");
                Hashtable changes;
                if (!options.TryGetValue(id, out changes)) continue;
                foreach (DictionaryEntry change in changes)
                {
                    string name = (string)change.Key;
                    if (!used.Contains(name))
                        throw new ArgumentException("Catalog option is unused after domain defaults.");
                    if (!targets.ContainsKey(name) || DomainInventory.IsExternal(id, name))
                        throw new ArgumentException("Unknown or externally approved catalog option.");
                    targets[name] = CatalogRule.PolicyValue(id, name, change.Value);
                }
            }
            return profile;
        }

        public static Hashtable Create(string profileId, string scopeId, string readerViewId, object[] templates)
        {
            var rules = CopyRules(templates);
            var families = new List<string>();
            foreach (Hashtable rule in rules)
            {
                DomainDefaults.Apply(rule);
                var parameters = (Hashtable)rule["parameters"];
                string id = CatalogInput.Name(rule["id"]);
                foreach (string key in parameters.Keys.Cast<string>().ToArray())
                {
                    if (DomainInventory.IsExternal(id, key))
                        parameters[key] = null;
                }
                rule.Remove("bindings");
                string family = CatalogInput.Name(rule["family"]);
                if (!families.Contains(family))
                    families.Add(family);
            }
            return new Hashtable(StringComparer.Ordinal)
            {
                { "ProfileId", CatalogInput.Name(profileId) },
                { "ScopeId", CatalogInput.Name(scopeId) },
                { "ReaderViewId", CatalogInput.Name(readerViewId) },
                { "Families", families.ToArray() },
                { "Rules", rules },
                { "DomainPolicy", new Hashtable(StringComparer.Ordinal) {
                    { "Version", 1 }, { "DomainId", scopeId }
                } }
            };
        }

        public static Hashtable IdentityObservation(bool enabled)
        {
            return InventoryRule(InventoryPlan.Identity, "stateObservation", enabled,
                "Confirm the current approved identity and reader for this domain. Review a replacement separately.");
        }

        public static Hashtable DaclInheritance(bool enabled)
        {
            return InventoryRule(InventoryPlan.Dacl, "decision", enabled,
                "Review inheritance on the approved AdminSDHolder object with the domain owner.");
        }

        private static Hashtable InventoryRule(string operation, string kind, bool enabled, string guidance)
        {
            return new Hashtable(StringComparer.Ordinal)
            {
                { "catalog", "Domain" }, { "family", "Domain" }, { "kind", kind },
                { "id", operation }, { "configuredCheckId", operation },
                { "definitionVersion", CatalogLabels.Version }, { "enabled", enabled },
                { "severity", "Review" }, { "parameters", new Hashtable() },
                { "guidance", guidance }
            };
        }

        // A caller must explicitly select these rules and supply the domain's interval.
        public static object[] ManagedAccountChecks(int rotationDays)
        {
            if (rotationDays <= 0)
                throw CatalogInput.Invalid();
            return new object[]
            {
                Managed(DomainEvidence.Rotation, "managedRotationDays", "ne",
                    new Hashtable { { "parameter", "requiredRotationDays" } },
                    new Hashtable { { "requiredRotationDays", rotationDays } },
                    "Verify the configured rotation interval for this managed identity."),
                Managed(DomainEvidence.Readers, "domainReadersApproved", "eq", false, new Hashtable(),
                    "Review the principals authorized to retrieve this managed password.")
            };
        }

        private static Hashtable Managed(string id, string fact, string op, object value,
            Hashtable targets, string guidance)
        {
            return new Hashtable(StringComparer.Ordinal)
            {
                { "catalog", "Domain" },
                { "id", id },
                { "configuredCheckId", id },
                { "family", "User" },
                { "kind", "decision" },
                { "enabled", true },
                { "severity", "Review" },
                { "guidance", guidance },
                { "definitionVersion", 1 },
                { "parameters", targets },
                { "needsBinding", new string[0] },
                { "facts", new[] { DomainDefaults.CredentialField, fact } },
                { "applies", new Hashtable {
                    { "field", DomainDefaults.CredentialField }, { "op", "eq" }, { "value", "Managed" }
                } },
                { "when", new Hashtable { { "field", fact }, { "op", op }, { "value", value } } }
            };
        }

        // The inventory is an independent host input. It is never serialized into
        // the profile or learned from the population being assessed.
        internal sealed class Inputs
        {
            internal readonly object Definition, Inventory;

            internal Inputs(object definition, object inventory)
            {
                Definition = definition;
                Inventory = inventory;
            }
        }

        public static object WithInventory(object definition, object inventory)
        {
            return new Inputs(definition, inventory);
        }

        internal static object[] CopyRules(object[] rules)
        {
            if (rules == null || rules.Length == 0 || rules.Length > 4096)
                throw CatalogInput.Invalid();
            var copy = new object[rules.Length];
            int left = 524288;
            for (int i = 0; i < copy.Length; i++)
            {
                copy[i] = Copy(rules[i], 0, ref left);
                if (!(copy[i] is Hashtable))
                    throw CatalogInput.Invalid();
            }
            return copy;
        }

        internal static object[] CopyInputs(object[] inputs)
        {
            int left = 524288;
            var result = new object[inputs.Length];
            for (int i = 0; i < inputs.Length; i++)
                result[i] = Copy(inputs[i], 0, ref left);
            return result;
        }

        // Reject computed properties and cyclic graphs without enumerating arbitrary objects.
        private static object Copy(object input, int depth, ref int left)
        {
            if (depth > 32 || --left < 0)
                throw CatalogInput.Invalid();
            if (input != null && input.GetType() == typeof(System.Management.Automation.PSObject))
                input = ((System.Management.Automation.PSObject)input).ImmediateBaseObject;
            if (input != null && (input.GetType() == typeof(Hashtable) || input.GetType() == typeof(OrderedDictionary)))
            {
                var copy = new Hashtable(StringComparer.Ordinal);
                foreach (var pair in CatalogInput.Map(input, 256))
                    copy.Add(pair.Key, Copy(pair.Value, depth + 1, ref left));
                return copy;
            }
            var array = input as object[];
            if (array == null)
                return CatalogInput.CopyValue(input);
            if (array.Length > 4096 || array.Length > left)
                throw CatalogInput.Invalid();
            var items = new object[array.Length];
            for (int i = 0; i < items.Length; i++)
                items[i] = Copy(array[i], depth + 1, ref left);
            return items;
        }
    }

    internal sealed class DomainPolicy
    {
        internal readonly DomainInventory Inventory;
        internal readonly DomainExceptions Exceptions;
        internal readonly string DomainId;
        internal object[] Roles;

        internal DomainPolicy(object input, object inventory, string scope, PolicyAuthority policy, PolicyAuthority membership)
        {
            var fields = CatalogInput.Map(input, 5);
            var allowed = new[] { "Version", "DomainId", "InventorySourceId", "InventoryVersion", "Roles" };
            if (fields.Keys.Any(key => !allowed.Contains(key)) || !Int32.Equals(1, CatalogInput.Require(fields, "Version")))
                throw CatalogInput.Invalid();
            DomainId = CatalogInput.Name(CatalogInput.Require(fields, "DomainId"));
            if ((policy != null && policy.DomainId != DomainId) ||
                (membership != null && membership.DomainId != DomainId))
                throw CatalogInput.Invalid();

            if (fields.ContainsKey("Roles"))
            {
                var roles = CatalogInput.Require(fields, "Roles") as object[];
                if (roles == null || roles.Length > 128)
                    throw CatalogInput.Invalid();
                if (roles.Length != 0)
                    Roles = DomainProfile.CopyRules(roles);
            }
            Inventory = new DomainInventory(inventory, scope, DomainId, DateTimeOffset.UtcNow);
            if (fields.ContainsKey("InventorySourceId") || fields.ContainsKey("InventoryVersion"))
            {
                object version = CatalogInput.Require(fields, "InventoryVersion");
                if (!(version is int) || (int)version < 1)
                    throw CatalogInput.Invalid();
                Inventory.RequireSource(CatalogInput.Name(CatalogInput.Require(fields, "InventorySourceId")), (int)version);
            }
            Exceptions = new DomainExceptions(Inventory.Section("Exceptions"), DomainId, scope);
        }
    }

    // Run only on private copies when creating a new profile. All targets and
    // predicates remain in the editable declarations that the operator receives.
    internal static class DomainDefaults
    {
        internal const string CredentialField = "domainCredentialClass";

        private static Hashtable Test(string field, string operation, object value)
        {
            return new Hashtable { { "field", field }, { "op", operation }, { "value", value } };
        }

        private static Hashtable Against(string field, string operation, string parameter)
        {
            return Test(field, operation, new Hashtable { { "parameter", parameter } });
        }

        private static Hashtable All(params object[] terms)
        {
            return new Hashtable { { "all", terms } };
        }

        private static Hashtable Any(params object[] terms)
        {
            return new Hashtable { { "any", terms } };
        }

        private static Hashtable Credential(string kind)
        {
            return Test(CredentialField, "eq", kind);
        }

        private static void AddFact(Hashtable rule, string name)
        {
            string[] current = CatalogInput.Names(rule["facts"]);
            if (!current.Contains(name))
                rule["facts"] = current.Concat(new[] { name }).ToArray();
        }

        private static void PasswordTarget(Hashtable rule, string field, string comparison,
            string humanParameter, int humanLimit, string manualParameter, int manualLimit)
        {
            AddFact(rule, CredentialField);
            var targets = (Hashtable)rule["parameters"];
            targets[humanParameter] = humanLimit;
            targets[manualParameter] = manualLimit;
            rule["applies"] = Any(Credential("Human"), Credential("Manual"));
            rule["when"] = Any(
                All(Credential("Human"), Against(field, comparison, humanParameter)),
                All(Credential("Manual"), Against(field, comparison, manualParameter)));
        }

        internal static void Apply(Hashtable rule)
        {
            var targets = rule["parameters"] as Hashtable;
            if (targets == null)
                throw CatalogInput.Invalid();

            switch (CatalogInput.Name(rule["id"]))
            {
                case DomainEvidence.Lifecycle:
                    rule["kind"] = "decision";
                    rule["severity"] = "Review";
                    rule["guidance"] = "Verify the exact build against the approved catalog and review any active extension.";
                    rule["facts"] = new[] { "enabled", "domainLifecycleSupported" };
                    rule["when"] = Test("domainLifecycleSupported", "eq", false);
                    targets["catalogVersion"] = 1;
                    break;
                case "policy.password.minimum.length":
                case "gpo.account.password.minimum.length":
                    targets["Policy.MinimumPasswordLength"] = 15;
                    break;
                case "policy.password.history":
                case "gpo.account.password.history":
                    targets["Policy.PasswordHistorySize"] = 24;
                    break;
                case "policy.lockout.duration":
                case "gpo.account.lockout.duration":
                    // A stored administrator-only sentinel cannot satisfy a timed minimum.
                    rule["when"] = Against("property.setting.value", "lt", "Policy.LockoutDurationMinutes");
                    break;
                case "resultant.length":
                case "playbook.password.policy.length":
                    PasswordTarget(rule, "resultant.minimumLengthCharacters", "lt",
                        "minimumCharacters", 15, "manualMinimumCharacters", 25);
                    break;
                case "resultant.history":
                case "playbook.password.policy.history":
                    targets["minimumHistory"] = 24;
                    break;
                case "resultant.age.maximum":
                    PasswordTarget(rule, "resultant.maximumAgeDays", "gt",
                        "maximumDays", 90, "manualMaximumDays", 365);
                    rule["when"] = Any(rule["when"],
                        All(Test("resultant.maximumAgeDays", "eq", 0),
                            Test("parameters.allowNeverExpires", "eq", false)));
                    break;
                case "playbook.hygiene.password.age":
                    PasswordTarget(rule, "passwordAgeDays", "gt",
                        "limitDays", 90, "manualMaximumDays", 365);
                    break;
                case "account.expiry.flag":
                    AddFact(rule, CredentialField);
                    // Keep missing or conflicting classification unknown even on a general flag check.
                    rule["applies"] = All(rule["applies"],
                        Any(Credential("Human"), Credential("Manual"), Credential("Managed")));
                    break;
                case "user.personal.password.expiration.flag":
                case "user.personal.password.age":
                case "user.personal.expiration.remaining.1":
                case "user.personal.expiration.remaining.2":
                case "user.personal.expiration.remaining.7":
                case "user.personal.expiration.remaining.21":
                    AddFact(rule, CredentialField);
                    rule["applies"] = All(Test("enabled", "eq", true), Credential("Human"));
                    break;
                case "user.service.password.expiration.flag":
                case "user.service.password.age":
                case "user.service.expiration.remaining.1.30":
                case "user.service.expiration.remaining.31.60":
                case "user.service.expiration.remaining.61.90":
                    AddFact(rule, CredentialField);
                    rule["applies"] = All(Test("enabled", "eq", true),
                        Any(Credential("Manual"), Credential("Managed")));
                    if ("user.service.password.expiration.flag".Equals(rule["id"]))
                        rule["when"] = Test("passwordNeverExpires", "eq", true);
                    break;
                case "resultant.lockout.duration":
                    targets["allowAdministratorOnly"] = false;
                    break;
                case "playbook.hygiene.lockout.threshold":
                    rule["when"] = Any(Test("resultant.lockoutThreshold", "lt", 1),
                        Against("resultant.lockoutThreshold", "gt", "expectedAttempts"));
                    break;
                case "playbook.hygiene.lockout.auto.unlock":
                    rule["when"] = Any(Test("resultant.unlockMode", "eq", "AdministratorOnly"),
                        All(Test("resultant.unlockMode", "eq", "Timed"),
                            Against("resultant.durationMinutes", "lt", "expectedMinutes")));
                    break;
                case "user.inactivity.logon":
                    targets["Policy.UserInactivityDays"] = 90;
                    break;
                case "computer.inactivity.logon":
                case "computer.inactivity.password":
                    targets["Policy.ComputerInactivityDays"] = 90;
                    break;
                case "playbook.hygiene.dormant.user":
                case "playbook.hygiene.dormant.computer":
                    AddFact(rule, "enabled");
                    rule["applies"] = Test("enabled", "eq", true);
                    rule["when"] = Against("confirmedInactivityLowerBoundDays", "gte", "limitDays");
                    break;
            }
        }

        // Non-personal alone cannot distinguish a managed identity from a manual one.
        // No reader-supplied credential class or name can authorize this projection.
        internal static string CredentialClass(Dictionary<string, object> facts)
        {
            object type, manual, managed;
            facts.TryGetValue("acctType", out type);
            if ((facts.TryGetValue("manualServiceIdentity", out manual) && !(manual is bool)) ||
                (facts.TryGetValue("managedServiceIdentity", out managed) && !(managed is bool)))
                return null;

            bool human = "personal".Equals(type);
            if (true.Equals(manual))
                return human || true.Equals(managed) ? null : "Manual";
            if (true.Equals(managed))
                return human ? null : "Managed";
            return human ? "Human" : null;
        }
    }

    // This target can describe only the selected domain's canonical object.
    public sealed class DaclTarget
    {
        public Guid DomainGuid { get; private set; }
        public string DirectoryHost { get; private set; }
        public string NamingContext { get; private set; }
        public string DistinguishedName { get; private set; }
        public string SearchScope { get { return "Base"; } }
        public string DescriptorSections { get { return "Dacl"; } }
        public bool FollowReferrals { get { return false; } }
        public bool RequiresVisibility { get { return true; } }
        public bool RequiresCompleteResponse { get { return true; } }
        public ReadOnlyCollection<string> Fields { get; private set; }

        internal DaclTarget(InventoryPlan plan)
        {
            var id = CatalogInput.Require(plan.Selection, "DomainGuid");
            DirectoryHost = CatalogInput.Name(CatalogInput.Require(plan.Selection, "DirectoryHost"), 253);
            if (!(id is Guid) || (Guid)id == Guid.Empty || !IsDnsName(plan.DomainId) ||
                !IsDnsName(DirectoryHost) || !DirectoryHost.EndsWith("." + plan.DomainId, StringComparison.OrdinalIgnoreCase))
                throw CatalogInput.Invalid();
            DomainGuid = (Guid)id;
            NamingContext = "DC=" + plan.DomainId.Replace(".", ",DC=");
            DistinguishedName = "CN=AdminSDHolder,CN=System," + NamingContext;
            Fields = Plan.Freeze(new[] { "objectGUID", "distinguishedName", "nTSecurityDescriptor" });
        }

        private static bool IsDnsName(string name)
        {
            return name.Split('.').All(label => label.Length > 0 && label.Length <= 63 &&
                label[0] != '-' && label[label.Length - 1] != '-' &&
                label.All(c => c == '-' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'));
        }

        internal bool Matches(InventoryRequest request, object binding)
        {
            var fields = CatalogInput.Map(binding, 8);
            return fields.Count == 8 && true.Equals(CatalogInput.Require(fields, "Authenticated")) &&
                DirectoryHost.Equals(CatalogInput.Require(fields, "DirectoryHost")) &&
                DomainGuid.Equals(CatalogInput.Require(fields, "DomainGuid")) &&
                NamingContext.Equals(CatalogInput.Require(fields, "NamingContext")) &&
                request.SourceId.Equals(CatalogInput.Require(fields, "SourceId")) &&
                request.ReaderId.Equals(CatalogInput.Require(fields, "ReaderId")) &&
                request.ReaderViewId.Equals(CatalogInput.Require(fields, "ReaderViewId")) &&
                request.RequestId.Equals(CatalogInput.Require(fields, "RequestId"));
        }
    }

    // One trusted host transport per dispatch. The engine owns the query and
    // closes the transport even when its binding fails before the first read.
    public sealed class DaclSession
    {
        private readonly object binding;
        private readonly Func<InventoryRequest, object> search;
        private readonly Action close;
        private int claimed;

        public DaclSession(object binding, Func<InventoryRequest, object> search, Action close)
        {
            if (search == null || close == null || search.GetInvocationList().Length != 1 ||
                close.GetInvocationList().Length != 1)
                throw CatalogInput.Invalid();
            this.binding = binding;
            this.search = search;
            this.close = close;
        }

        internal InventoryResult Read(InventoryRequest request, Guid expected)
        {
            if (Interlocked.Exchange(ref claimed, 1) != 0)
                return new InventoryResult("SourceUnverified", 1);
            InventoryResult result = null;
            try
            {
                if (!request.Target.Matches(request, binding))
                    return new InventoryResult("SourceUnverified", 1);
                request.Cancellation.ThrowIfCancellationRequested();
                if (request.Remaining <= TimeSpan.Zero)
                    return new InventoryResult("ObservationExpired", 1);
                var start = DateTimeOffset.UtcNow;
                var reply = CatalogInput.Map(search(request), 7);
                request.Cancellation.ThrowIfCancellationRequested();
                result = Decide(request, expected, start, reply);
            }
            finally
            {
                try { close(); }
                catch (PipelineStoppedException) { throw; }
                catch (OperationCanceledException) { throw; }
                catch (OutOfMemoryException) { throw; }
                catch (AccessViolationException) { throw; }
                catch (Exception)
                {
                    // A transport failure must not hide cancellation or the primary error.
                    if (result != null) result = new InventoryResult("CleanupFailed", 1);
                }
            }
            return result;
        }

        private static InventoryResult Decide(InventoryRequest request, Guid expected, DateTimeOffset start,
            Dictionary<string, object> reply)
        {
            if (!request.Fresh(reply, DateTimeOffset.UtcNow) || (DateTimeOffset)reply["ObservedAt"] < start ||
                !true.Equals(CatalogInput.Require(reply, "Visible")) || !true.Equals(CatalogInput.Require(reply, "Complete")))
                return new InventoryResult("UnqualifiedObservation", 1);
            var bytes = CatalogInput.Require(reply, "ObjectGuid") as byte[];
            if (bytes == null || bytes.Length != 16 ||
                new Guid(bytes) != expected || !request.Target.DistinguishedName.Equals(CatalogInput.Require(reply, "DistinguishedName")))
                return new InventoryResult("IdentityChanged", 1);

            object raw;
            bool protect;
            if (!reply.TryGetValue("SecurityDescriptor", out raw) || !TryProtection(raw as byte[], out protect))
                return new InventoryResult("DaclUnreadable", 1);
            return new InventoryResult(protect ? "DaclProtected" : "InheritanceEnabled", 1,
                (DateTimeOffset)reply["ObservedAt"], request.RequestId.ToString("D"),
                protect ? "ConditionAbsent" : "ConditionPresent");
        }

        private static int Word(byte[] data, int offset)
        {
            return data[offset] | data[offset + 1] << 8;
        }

        // Strict self-relative, DACL-only projection. Unknown layouts are not
        // evidence of protection. A present empty ACL is different from a null DACL.
        private static bool TryProtection(byte[] source, out bool protect)
        {
            protect = false;
            if (source == null || source.Length < 28 || source.Length > 20 + UInt16.MaxValue)
                return false;
            var sd = (byte[])source.Clone();
            const int selfRelative = 0x8000, daclPresent = 4, saclPresent = 16, daclProtected = 0x1000;
            if (sd[0] != 1 || sd[1] != 0 ||
                (Word(sd, 2) & (selfRelative | saclPresent | daclPresent)) != (selfRelative | daclPresent) ||
                sd[16] != 20 || sd[17] != 0 || sd[18] != 0 || sd[19] != 0)
                return false;
            for (int i = 4; i < 16; i++)
                if (sd[i] != 0) return false;
            if ((sd[20] != 2 && sd[20] != 4) || sd[21] != 0 || Word(sd, 22) != sd.Length - 20 || Word(sd, 26) != 0)
                return false;

            int offset = 28;
            int count = Word(sd, 24);
            for (int i = 0; i < count; i++)
            {
                if (sd.Length - offset < 16) return false;
                int size = Word(sd, offset + 2);
                if (size < 16 || size > sd.Length - offset || (sd[offset + 1] & 0xe0) != 0) return false;
                int sid = offset + 8;
                int type = sd[offset];
                if (type == 5 || type == 6)
                {
                    // Object ACEs add a flags word and up to two optional GUIDs.
                    if (sd[20] != 4 || sd[sid] > 3 || sd[sid + 1] != 0 || Word(sd, sid + 2) != 0)
                        return false;
                    sid += 4 + ((sd[sid] & 1) != 0 ? 16 : 0) + ((sd[sid] & 2) != 0 ? 16 : 0);
                }
                else if (type != 0 && type != 1) return false;
                offset += size;
                if (sid + 8 > offset || sd[sid] != 1 || sd[sid + 1] > 15 || sid + 8 + 4 * sd[sid + 1] != offset)
                    return false;
            }
            if (offset != sd.Length) return false;
            protect = (Word(sd, 2) & daclProtected) != 0;
            return true;
        }
    }

    // A plan pins the independent onboarding record. It never grants permission to read.
    public sealed class InventoryPlan
    {
        internal const string Identity = "AdminSDHolder.Identity";
        internal const string Dacl = "AdminSDHolder.DaclInheritance";
        public DaclTarget Target { get; private set; }
        public Guid? ObjectId { get { return Target == null || Enrollment == null ? (Guid?)null : (Guid)Enrollment["ObjectId"]; } }
        internal readonly Dictionary<string, object> Selection;
        internal readonly Dictionary<string, object> Enrollment;
        internal readonly DateTimeOffset Expires;
        internal readonly TimeSpan Duration;
        public string DomainId { get { return (string)Selection["DomainId"]; } }
        public string ScopeId { get { return (string)Selection["ScopeId"]; } }
        public string Operation { get { return (string)Selection["Operation"]; } }
        public string SourceId { get { return (string)Selection["SourceId"]; } }
        public string ReaderId { get { return (string)Selection["ReaderId"]; } }
        public string ReaderViewId { get { return (string)Selection["ReaderViewId"]; } }

        internal InventoryPlan(object selection, object inventory)
        {
            Selection = CatalogInput.Map(selection, 10);
            foreach (string key in new[] { "DomainId", "ScopeId", "SourceId", "AuthorityId", "ReaderId", "ReaderViewId" })
                CatalogInput.Name(CatalogInput.Require(Selection, key));
            if (Dacl.Equals(CatalogInput.Require(Selection, "Operation")))
                Target = new DaclTarget(this);
            else if (!Identity.Equals(Selection["Operation"]) || Selection.Count != 8)
                throw CatalogInput.Invalid();
            if (!(CatalogInput.Require(Selection, "Version") is int) || (int)Selection["Version"] < 1)
                throw CatalogInput.Invalid();

            if (inventory == null)
                return;
            int length = Selection.Count + 5;
            var record = CatalogInput.Map(inventory, length);
            if (record.Count != length || !Matches(Selection, record) ||
                !(CatalogInput.Require(record, "Approved") is bool) ||
                !(CatalogInput.Require(record, "ObjectId") is Guid) || (Guid)record["ObjectId"] == Guid.Empty ||
                !(CatalogInput.Require(record, "ExpiresUtc") is DateTimeOffset) ||
                !(CatalogInput.Require(record, "MaximumDuration") is TimeSpan))
                throw CatalogInput.Invalid();
            CatalogInput.Name(CatalogInput.Require(record, "ApprovalId"));
            Expires = (DateTimeOffset)record["ExpiresUtc"];
            Duration = (TimeSpan)record["MaximumDuration"];
            if (Duration <= TimeSpan.Zero || Duration > TimeSpan.FromSeconds(30))
                throw CatalogInput.Invalid();
            if ((bool)record["Approved"])
                Enrollment = record;
        }

        internal static bool Matches(Dictionary<string, object> expected, Dictionary<string, object> actual)
        {
            foreach (var pair in expected)
            {
                object value;
                if (!actual.TryGetValue(pair.Key, out value) || !pair.Value.Equals(value))
                    return false;
            }
            return true;
        }
    }

    // The source never receives the expected GUID or the approval. Each call must
    // independently attest the identity it observed during this request.
    public sealed class InventoryRequest
    {
        public Guid RequestId { get; private set; }
        public string Operation { get; private set; }
        public string DomainId { get; private set; }
        public string ScopeId { get; private set; }
        public string SourceId { get; private set; }
        public string AuthorityId { get; private set; }
        public string ReaderId { get; private set; }
        public string ReaderViewId { get; private set; }
        public DateTimeOffset StartedAt { get; private set; }
        private readonly Stopwatch timer;
        private readonly TimeSpan budget;
        public DaclTarget Target { get; private set; }
        public TimeSpan Remaining
        {
            get
            {
                if (timer == null) return budget;
                var left = budget - timer.Elapsed;
                var wall = budget - (DateTimeOffset.UtcNow - StartedAt);
                return wall < left ? wall : left;
            }
        }
        public CancellationToken Cancellation { get; private set; }

        internal InventoryRequest(InventoryPlan plan, Stopwatch watch, CancellationToken cancellation,
            CatalogDeadline deadline, CatalogCoverage.ReferenceWindow window)
        {
            RequestId = Guid.NewGuid();
            Operation = plan.Operation;
            DomainId = plan.DomainId;
            ScopeId = plan.ScopeId;
            SourceId = plan.SourceId;
            AuthorityId = (string)plan.Selection["AuthorityId"];
            ReaderId = plan.ReaderId;
            ReaderViewId = plan.ReaderViewId;
            Cancellation = cancellation;
            Target = plan.Target;
            if (Target != null) timer = Stopwatch.StartNew();
            StartedAt = DateTimeOffset.UtcNow;
            budget = plan.Duration - watch.Elapsed;
            int? left = deadline == null ? null : deadline.Remaining;
            if (left.HasValue && budget > TimeSpan.FromMilliseconds(left.Value))
                budget = TimeSpan.FromMilliseconds(left.Value);
            if (window != null && budget > window.Until - StartedAt)
                budget = window.Until - StartedAt;
            if (budget > plan.Expires - StartedAt)
                budget = plan.Expires - StartedAt;
        }

        internal bool Fresh(Dictionary<string, object> fields, DateTimeOffset finished)
        {
            object id, time;
            return fields.TryGetValue("RequestId", out id) && RequestId.Equals(id) &&
                fields.TryGetValue("ObservedAt", out time) && time is DateTimeOffset &&
                (DateTimeOffset)time >= StartedAt && (DateTimeOffset)time <= finished;
        }
    }

    public sealed class InventoryResult
    {
        public string Status { get; private set; }
        public string Reason { get; private set; }
        public int ReadAttempts { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }

        internal readonly string ReferenceId;

        public string EvidenceId { get { return ReferenceId; } }

        internal InventoryResult(string reason, int attempts, DateTimeOffset? observed = null, string reference = null,
            string status = "IdentityMatched")
        {
            ReferenceId = reference;
            Status = observed.HasValue ? status : "Unknown";
            Reason = reason;
            ReadAttempts = attempts;
            ObservedAt = observed;
        }
    }

    public sealed class InventoryReview
    {
        private readonly InventoryPlan plan;
        private readonly Func<InventoryRequest, object> current, read;

        public InventoryReview(object selection, object inventory, Func<InventoryRequest, object> currentApproval,
            Func<InventoryRequest, object> recordSource)
        {
            if (currentApproval == null || recordSource == null || currentApproval.Equals(recordSource))
                throw CatalogInput.Invalid();
            plan = new InventoryPlan(selection, inventory);
            // A multicast delegate executes every target but returns only the last reply.
            if (plan.Target != null && (currentApproval.GetInvocationList().Length != 1 ||
                recordSource.GetInvocationList().Length != 1))
                throw CatalogInput.Invalid();
            current = currentApproval;
            read = recordSource;
        }

        internal void RequireManaged(CatalogPlan owner, object pages, object populations)
        {
            CatalogAnalyzer.RequireAdapter(current);
            CatalogAnalyzer.RequireAdapter(read);
            if (plan.Operation != owner.InventoryOperation || plan.DomainId != owner.Domain.DomainId || plan.ScopeId != owner.ScopeId ||
                !plan.Selection["ReaderViewId"].Equals(owner.ReaderViewId) ||
                Object.ReferenceEquals(current.Target, read.Target) ||
                Object.ReferenceEquals(current.Target, pages) || Object.ReferenceEquals(current.Target, populations) ||
                Object.ReferenceEquals(read.Target, pages) || Object.ReferenceEquals(read.Target, populations))
                throw CatalogInput.Invalid();
        }

        private object ReadRecord(InventoryRequest request)
        {
            object raw = read(request);
            if (plan.Target == null) return raw;
            var wrapped = raw as PSObject;
            var session = (wrapped == null ? raw : wrapped.ImmediateBaseObject) as DaclSession;
            if (session == null) return new InventoryResult("SourceUnverified", 1);
            return session.Read(request, plan.ObjectId.Value);
        }

        public InventoryPlan Plan() { return plan; }

        public InventoryResult Scan(InventoryPlan selected)
        {
            return Scan(selected, CancellationToken.None);
        }

        public InventoryResult Scan(InventoryPlan selected, CancellationToken cancellation)
        {
            if (!Object.ReferenceEquals(selected, plan))
                throw CatalogInput.Invalid();
            return Observe(null, null, cancellation);
        }

        internal InventoryResult Observe(ScanOperation worker, CatalogDeadline deadline, CancellationToken cancellation,
            CatalogCoverage.ReferenceWindow window = null)
        {
            cancellation.ThrowIfCancellationRequested();
            if (plan.Enrollment == null)
                return new InventoryResult("ApprovalRequired", 0);
            var watch = Stopwatch.StartNew();
            int attempts = 0;
            try
            {
                var challenge = new InventoryRequest(plan, watch, cancellation, deadline, window);
                if (window != null && (challenge.StartedAt < window.From || challenge.StartedAt >= window.Until))
                    return new InventoryResult("DomainUnverified", 0);
                if (deadline != null && deadline.Expired)
                    return new InventoryResult("DeadlineExceeded", 0);
                if (challenge.Remaining <= TimeSpan.Zero)
                    return new InventoryResult("ApprovalExpired", 0);
                int grantLength = plan.Enrollment.Count + 2;
                var grant = CatalogInput.Map(worker == null ? current(challenge) :
                    worker.ReadInventory(current, challenge, true), grantLength);
                cancellation.ThrowIfCancellationRequested();
                if (grant.Count != grantLength || !challenge.Fresh(grant, DateTimeOffset.UtcNow) ||
                    !InventoryPlan.Matches(plan.Enrollment, grant))
                    return new InventoryResult("ApprovalNotCurrent", 0);

                var request = new InventoryRequest(plan, watch, cancellation, deadline, window);
                if (window != null && (request.StartedAt < window.From || request.StartedAt >= window.Until))
                    return new InventoryResult("DomainUnverified", 0);
                if (deadline != null && deadline.Expired)
                    return new InventoryResult("DeadlineExceeded", 0);
                if (request.Remaining <= TimeSpan.Zero || request.StartedAt < (DateTimeOffset)grant["ObservedAt"])
                    return new InventoryResult("ApprovalExpired", 0);
                cancellation.ThrowIfCancellationRequested();
                attempts++;
                object raw = worker == null ? ReadRecord(request) : worker.ReadInventory(ReadRecord, request, false);
                cancellation.ThrowIfCancellationRequested();
                var finished = DateTimeOffset.UtcNow;
                if (deadline != null && deadline.Expired)
                    return new InventoryResult("DeadlineExceeded", attempts);
                if (finished >= plan.Expires || watch.Elapsed >= plan.Duration)
                    return new InventoryResult("ObservationExpired", attempts);
                if (plan.Target != null)
                    return request.Remaining <= TimeSpan.Zero ? new InventoryResult("ObservationExpired", attempts) :
                        (InventoryResult)raw;
                var reply = CatalogInput.Map(raw, 13);
                if (reply.Count != 13 || !request.Fresh(reply, finished) || !InventoryPlan.Matches(plan.Selection, reply) ||
                    !(CatalogInput.Require(reply, "ObjectId") is Guid) || (Guid)reply["ObjectId"] == Guid.Empty ||
                    !true.Equals(CatalogInput.Require(reply, "Visible")) || !true.Equals(CatalogInput.Require(reply, "Complete")))
                    return new InventoryResult("UnqualifiedObservation", attempts);
                if (!plan.Enrollment["ObjectId"].Equals(CatalogInput.Require(reply, "ObjectId")))
                    return new InventoryResult("IdentityChanged", attempts);
                return new InventoryResult("ApprovedIdentityObserved", attempts, (DateTimeOffset)reply["ObservedAt"],
                    request.RequestId.ToString("D"));
            }
            catch (PipelineStoppedException) { throw; }
            catch (OperationCanceledException) { throw; }
            catch (OutOfMemoryException) { throw; }
            catch (AccessViolationException) { throw; }
            catch (Exception)
            {
                cancellation.ThrowIfCancellationRequested();
                return new InventoryResult(attempts == 0 ? "ApprovalUnavailable" : "RecordUnavailable", attempts);
            }
        }
    }
}
