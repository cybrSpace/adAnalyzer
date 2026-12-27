using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;

namespace ADAnalyzer.Assessment
{
    // Only alternate targets for the same approved check are compiled here.
    // The original rule still owns applicability, evidence and the decision.
    internal sealed class DomainRoles
    {
        internal const string Groups = "role.groupIds", Complete = "role.groupsComplete";
        private const string Membership = "domain.group.membership";
        private readonly CatalogRule fallback;
        private readonly List<Target> targets = new List<Target>();
        internal readonly HashSet<string> Fields = new HashSet<string>(StringComparer.Ordinal);

        internal bool NeedsInventory { get; private set; }
        internal string BlockReason { get; private set; }

        private DomainRoles(CatalogRule rule)
        {
            fallback = rule;
        }

        private static string Required(Dictionary<string, object> map, string key)
        {
            return CatalogInput.Name(CatalogInput.Require(map, key));
        }

        private static string Identifier(string text)
        {
            if (text == null)
                return null;
            Guid id;
            return Guid.TryParseExact(text, "D", out id) && id != Guid.Empty ? id.ToString("D") : null;
        }

        // Without an authority these are qualified normalized inputs. With a
        // membership authority only the admitted graph can fill these columns.
        private static bool? Member(CatalogRow row, string group)
        {
            object raw, complete;
            if (group == null || !row.TryRead(Groups, out raw) || !(raw is string[]) ||
                !row.TryRead(Complete, out complete) || !(complete is bool))
                return null;
            bool found = false;
            foreach (string value in (string[])raw)
            {
                Guid id;
                if (!Guid.TryParseExact(value, "D", out id) || id == Guid.Empty)
                    return null;
                if (String.Equals(group, value, StringComparison.OrdinalIgnoreCase))
                    found = true;
            }
            if (found)
                return true;
            return (bool)complete ? (bool?)false : null;
        }

        private sealed class Role
        {
            internal readonly string Id, Family, Field;
            internal readonly object Expected;

            internal Role(string family)
            {
                Id = "class default";
                Family = family;
            }

            internal Role(Dictionary<string, object> role, DomainInventory inventory)
            {
                Id = Required(role, "Id");
                Family = Required(role, "Family");
                var selector = CatalogInput.Map(CatalogInput.Require(role, "Selector"), 2);
                if (selector.Count == 2)
                {
                    string key = Required(selector, "Attribute");
                    if (key.Length > 100 || key.Any(c => !Char.IsLetterOrDigit(c) && c != '-' && c != '_'))
                        throw CatalogInput.Invalid();
                    Field = "role.attribute." + key;
                    Expected = CatalogInput.Require(selector, "Equals");
                    if (!(Expected is bool) && !(Expected is int))
                        CatalogInput.Name(Expected);
                }
                else if (selector.ContainsKey("NamePrefix"))
                {
                    Field = "role.name";
                    Expected = Required(selector, "NamePrefix");
                }
                else
                {
                    string kind = selector.ContainsKey("Group") ? "Group" : "Ou";
                    if (!true.Equals(CatalogInput.Require(selector, kind)))
                        throw CatalogInput.Invalid();
                    Field = kind == "Group" ? Groups : "role.ouId";
                    Expected = Identifier(inventory == null ? null : inventory.ResolveRole(Id, kind));
                }
            }

            internal bool? Matches(CatalogRow row)
            {
                if (Field == Groups)
                    return Member(row, (string)Expected);
                object raw;
                if (Expected == null || !row.TryRead(Field, out raw))
                    return null;
                if (!(Expected is string))
                    return raw != null && raw.GetType() == Expected.GetType() ? (bool?)Expected.Equals(raw) : null;
                var value = raw as string;
                if (String.IsNullOrWhiteSpace(value) || value.Length > 256 || value != value.Trim() ||
                    value.Any(Char.IsControl))
                    return null;
                if (Field == "role.name")
                    return value.StartsWith((string)Expected, StringComparison.OrdinalIgnoreCase);
                if (Field == "role.ouId")
                {
                    Guid id;
                    if (!Guid.TryParseExact(value, "D", out id) || id == Guid.Empty)
                        return null;
                }
                return String.Equals(value, (string)Expected, StringComparison.OrdinalIgnoreCase);
            }

            // A class default does not apply to a scope already overridden by
            // the same role or a proven superset of that role.
            internal bool Covers(Role other)
            {
                if (this == other)
                    return true;
                if (Field != other.Field || Expected == null || other.Expected == null)
                    return false;
                if (Field == "role.name")
                    return ((string)other.Expected).StartsWith((string)Expected, StringComparison.OrdinalIgnoreCase);
                return Expected is string && other.Expected is string
                    ? String.Equals((string)Expected, (string)other.Expected, StringComparison.OrdinalIgnoreCase)
                    : Expected.Equals(other.Expected);
            }

            // A single normalized attribute or immediate parent has one value.
            // Different groups never prove disjointness, even with a complete list.
            internal bool Disjoint(Role other)
            {
                if (Field != other.Field || Field == Groups || Expected == null || other.Expected == null)
                    return false;
                return !Covers(other) && !other.Covers(this);
            }
        }

        // Interpret the admitted comparison, never a separate caller claim about
        // which setting an override affects. Only scalar targets are editable.
        private sealed class Target
        {
            internal Role Role;
            internal CatalogRule Rule;
            internal string Field, Parameter, Group, GroupKey, Credential;
            internal bool RequireMember;
            internal long Minimum = Int64.MinValue, Maximum = Int64.MaxValue;

            internal void Compare(object expression, object value, string branch = null)
            {
                if (expression is bool)
                    return;
                var node = CatalogInput.Map(expression, 3);
                if (!node.ContainsKey("field"))
                {
                    object terms;
                    bool conjunction = node.TryGetValue("all", out terms);
                    if (conjunction || node.TryGetValue("any", out terms))
                    {
                        if (conjunction)
                        {
                            foreach (object child in (object[])terms)
                            {
                                if (child is bool)
                                    continue;
                                var guard = CatalogInput.Map(child, 3);
                                object field;
                                if (guard.TryGetValue("field", out field) && DomainDefaults.CredentialField.Equals(field) &&
                                    "eq".Equals(guard["op"]) && guard["value"] is string)
                                    branch = (string)guard["value"];
                            }
                        }
                        foreach (object child in (object[])terms)
                            Compare(child, value, branch);
                    }
                    return;
                }
                object operand = node["value"];
                if (!(operand is IDictionary))
                    return;
                object key;
                if (!CatalogInput.Map(operand, 1).TryGetValue("parameter", out key) || (string)key != Parameter)
                    return;
                string setting = Required(node, "field");
                // Distinct stored policy settings share a cell. Inactivity checks
                // compare both creation and activity times against one threshold.
                if (setting == "property.setting.value" || Parameter == "Policy.UserInactivityDays" ||
                    Parameter == "Policy.ComputerInactivityDays" || Parameter == "deliveryDeadlineSeconds")
                    setting = Parameter;
                if (setting == "resultant.minimumAgeDays" || setting == "resultant.maximumAgeDays")
                    setting = "resultant.passwordAgeDays";
                if (setting == "Policy.MinimumPasswordAgeDays" || setting == "Policy.MaximumPasswordAgeDays")
                    setting = "Policy.PasswordAgeDays";
                string op = Required(node, "op");
                if (Field != null && (Field != setting || Credential != branch))
                    throw CatalogInput.Invalid();
                Field = setting;
                Credential = branch;
                if (value is bool && op == "ne")
                    Minimum = Maximum = (bool)value ? 1 : 0;
                else if (value is int)
                {
                    long n = (int)value;
                    if ((Rule.Id == "playbook.hygiene.lockout.threshold" && Parameter == "expectedAttempts" &&
                            (n == 0 || n > 65535)) ||
                        (Rule.Id == "resultant.age.maximum" && n == 0 && !Rule.AllowsUnlimitedAge))
                        throw new ArgumentException("An impossible target was specified for " + Rule.CheckId +
                            " in " + Role.Id + " on " + Parameter + ".");
                    // A zero maximum can represent unlimited age only under an explicit exemption.
                    if (Rule.Id == "resultant.age.maximum" && Rule.AllowsUnlimitedAge && n == 0)
                        return;
                    switch (op)
                    {
                        case "lt": Minimum = n; break;
                        case "lte": Minimum = n + 1; break;
                        case "gt": Maximum = n; break;
                        case "gte": Maximum = n - 1; break;
                        case "ne": Minimum = Maximum = n; break;
                        default: throw CatalogInput.Invalid();
                    }
                }
                else
                    throw CatalogInput.Invalid();
            }

            internal void Check(Target other)
            {
                if (Role.Family != other.Role.Family || Role.Disjoint(other.Role) ||
                    (Credential != null && other.Credential != null && Credential != other.Credential))
                    return;
                if (Field == Membership && other.Field == Membership)
                {
                    if (RequireMember == other.RequireMember ||
                        (Group != null && other.Group != null && Group != other.Group))
                        return;
                }
                else if (Field != other.Field || (Minimum <= other.Maximum && other.Minimum <= Maximum))
                    return;
                if (Role.Field == null && Rule.RoleOverrides != null &&
                    Rule.RoleOverrides.targets.Any(t => t.Parameter == Parameter && t.Role.Covers(other.Role)))
                    return;
                throw new ArgumentException("Potentially overlapping roles " + other.Role.Id + " (" +
                    other.Rule.CheckId + ") and " + Role.Id + " (" + Rule.CheckId +
                    ") contradict each other on " + Field + ". Resolve the domain profile before scanning.");
            }
        }

        private static object[] Overrides(Dictionary<string, object> role)
        {
            var values = CatalogInput.Require(role, "Overrides") as object[];
            if (values == null || values.Length == 0 || values.Length > 128)
                throw CatalogInput.Invalid();
            return values;
        }

        // Give each membership check a normal configured ID, position, coverage,
        // budget and report. No role is applicable until its selector matches.
        internal static object[] WithMembership(object[] roles, object[] declarations)
        {
            if (roles == null || roles.Length == 0)
                return declarations;
            if (roles.Length > 128 || declarations == null || declarations.Length > 4096)
                throw CatalogInput.Invalid();
            var result = new List<object>(declarations);
            var added = new HashSet<string>(StringComparer.Ordinal);
            int remaining = 512;
            foreach (object raw in roles)
            {
                var role = CatalogInput.Map(raw, 4);
                foreach (object item in Overrides(role))
                {
                    if (--remaining < 0)
                        throw CatalogInput.Invalid();
                    var change = CatalogInput.Map(item, 3);
                    if (!change.ContainsKey("Membership"))
                        continue;
                    string check = Required(change, "CheckId");
                    if (added.Add(check))
                    {
                        result.Add(new Hashtable(StringComparer.Ordinal)
                        {
                            { "catalog", "ResultantPolicy" }, { "id", Membership },
                            { "family", Required(role, "Family") }, { "configuredCheckId", check },
                            { "kind", "decision" }, { "severity", "Review" },
                            { "guidance", "Review the required group membership for the assigned role." },
                            { "definitionVersion", 1 }, { "enabled", true },
                            { "applies", false }, { "when", false },
                            { "facts", new[] { Groups, Complete } },
                            { "parameters", new Hashtable() }, { "needsBinding", new string[0] }
                        });
                    }
                }
            }
            return result.ToArray();
        }

        internal static void Bind(object[] roles, object[] declarations, IEnumerable<CatalogRule> active,
            DomainInventory inventory, bool requirePolicyIds, bool requireGraph, DomainEvidence evidence)
        {
            var rules = active.ToDictionary(rule => rule.CheckId, StringComparer.Ordinal);
            var sources = declarations.Select(item => CatalogInput.Map(item, 24))
                .ToDictionary(item => Required(item, "configuredCheckId"), StringComparer.Ordinal);
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var all = new List<Target>();
            foreach (object raw in roles ?? new object[0])
            {
                var spec = CatalogInput.Map(raw, 4);
                var role = new Role(spec, inventory);
                if (!names.Add(role.Id))
                    throw CatalogInput.Invalid();
                foreach (object item in Overrides(spec))
                {
                    var change = CatalogInput.Map(item, 3);
                    CatalogRule rule;
                    if (!rules.TryGetValue(Required(change, "CheckId"), out rule) ||
                        rule.Family != role.Family || rule.Kind != "decision")
                        throw CatalogInput.Invalid();
                    if (rule.RoleOverrides == null)
                        rule.RoleOverrides = new DomainRoles(rule);
                    DomainRoles owner = rule.RoleOverrides;
                    var target = new Target { Role = role, Rule = rule };
                    if (rule.Id == Membership)
                    {
                        string op = Required(change, "Membership");
                        if (op != "Require" && op != "Prohibit")
                            throw CatalogInput.Invalid();
                        target.Field = Membership;
                        target.GroupKey = Required(change, "Target");
                        target.Group = Identifier(inventory == null ? null :
                            inventory.ResolveRole(target.GroupKey, "Group"));
                        target.RequireMember = op == "Require";
                    }
                    else
                    {
                        var source = sources[rule.CheckId];
                        var parameters = CatalogInput.Map(source["parameters"], 64);
                        string key = Required(change, "Parameter");
                        object value = CatalogInput.Require(change, "Value");
                        object original = CatalogInput.Require(parameters, key);
                        if (rule.Id == DomainEvidence.Lifecycle || rule.Id == DomainEvidence.Readers ||
                            value.GetType() != original.GetType() || !(value is int || value is bool) ||
                            (value is int && (int)value < 0) || DomainInventory.IsExternal(rule.Id, key) ||
                            key.StartsWith("approved", StringComparison.OrdinalIgnoreCase) ||
                            rule.Dimensions.Contains(key))
                            throw CatalogInput.Invalid();
                        target.Parameter = key;
                        target.Compare(source["when"], value);
                        if (target.Field == null)
                            throw CatalogInput.Invalid();
                        if (rule.BlockReason == null || rule.BlockReason == "PolicyAuthorityMissing")
                        {
                            parameters[key] = value;
                            var variant = new Hashtable(source, StringComparer.Ordinal);
                            variant["parameters"] = new Hashtable(parameters, StringComparer.Ordinal);
                            target.Rule = new CatalogRule(variant, true, null, requirePolicyIds, requireGraph, evidence);
                            if (requirePolicyIds)
                                target.Rule.BindPolicy();
                            CatalogRule.ValidateResultantBounds(new[] { target.Rule }, true);
                            if (!target.Rule.Active || target.Rule.BlockReason != rule.BlockReason ||
                                !target.Rule.Fields.SetEquals(rule.Fields))
                                throw CatalogInput.Invalid();
                        }
                    }
                    foreach (var other in all)
                        target.Check(other);
                    if (owner.targets.Any(other => (other.Role == role && other.Parameter == target.Parameter) ||
                        (other.Parameter != target.Parameter && (other.Credential == null || target.Credential == null ||
                        other.Credential == target.Credential)) || other.GroupKey != target.GroupKey))
                        throw CatalogInput.Invalid();
                    all.Add(target);
                    owner.targets.Add(target);
                    owner.Fields.Add(role.Field);
                    if (role.Field == Groups)
                        owner.Fields.Add(Complete);
                    if (role.Field == Groups || role.Field == "role.ouId" || target.Field == Membership)
                        owner.NeedsInventory = true;
                    if (requireGraph && role.Family != "User" && (role.Field == Groups || target.Field == Membership))
                        owner.BlockReason = "MembershipGraphUnavailable";
                    if (role.Expected == null || (target.Field == Membership && target.Group == null))
                        owner.BlockReason = (inventory == null ? null : inventory.Reason) ?? "RoleMappingUnavailable";
                }
            }
            CheckDefaults(rules.Values, sources, all);
        }

        private static void CheckDefaults(IEnumerable<CatalogRule> active,
            Dictionary<string, Dictionary<string, object>> sources, List<Target> overrides)
        {
            var defaults = new List<Target>();
            foreach (var rule in active)
            {
                if (rule.Kind != "decision" || rule.Id == Membership)
                    continue;
                var source = sources[rule.CheckId];
                var role = new Role(rule.Family);
                foreach (var pair in CatalogInput.Map(source["parameters"], 64))
                {
                    if (!(pair.Value is int || pair.Value is bool) || DomainInventory.IsExternal(rule.Id, pair.Key))
                        continue;
                    var bound = new Target { Role = role, Rule = rule, Parameter = pair.Key };
                    bound.Compare(source["when"], pair.Value);
                    if (bound.Field == null)
                        continue;
                    foreach (var previous in defaults)
                        bound.Check(previous);
                    defaults.Add(bound);
                    foreach (var other in overrides)
                        if (other.Rule.CheckId != rule.CheckId)
                            bound.Check(other);
                }
            }

            var required = overrides.Where(t => t.RequireMember && t.Group != null && t.Role.Family == "User").ToArray();
            int budget = 8 * 1024 * 1024;
            foreach (var limit in defaults.Concat(overrides))
            {
                if (limit.Rule.Id != "playbook.hygiene.membership.threshold" || limit.Role.Family != "User" ||
                    limit.Field != "distinctQualifyingGroupLowerBound" || limit.Maximum >= required.Length)
                    continue;
                var replacements = limit.Role.Field == null ? limit.Rule.RoleOverrides : null;
                var possible = required.Where(t => !limit.Role.Disjoint(t.Role) &&
                    (replacements == null || !replacements.targets.Any(r => r.Role.Covers(t.Role)))).ToArray();
                CheckGroupLimit(limit, possible, ref budget);
            }
        }

        private static void CheckGroupLimit(Target limit, Target[] possible, ref int budget)
        {
            if (possible.Length <= limit.Maximum)
                return;
            var groups = possible.GroupBy(t => t.Group).Select(g => g.First()).ToArray();
            if (groups.Length <= limit.Maximum)
                return;
            // Bound planning even for adversarial combinations of independently disjoint selectors.
            budget -= possible.Length + groups.Length * groups.Length;
            if (budget < 0)
                throw new ArgumentException("Cannot establish membership overlap within the planning limit for " +
                    limit.Rule.CheckId + ". Simplify its role selectors.");
            foreach (var group in groups)
            {
                var scope = group.Role;
                if (!groups.Any(t => scope.Disjoint(t.Role)))
                    continue;
                // Split on this selector. Keep alternative roles for each GUID in both branches.
                CheckGroupLimit(limit, possible.Where(t => !scope.Disjoint(t.Role)).ToArray(), ref budget);
                CheckGroupLimit(limit, possible.Where(t => !scope.Covers(t.Role)).ToArray(), ref budget);
                return;
            }
            throw new ArgumentException("Potentially overlapping roles " +
                String.Join(", ", groups.Select(t => t.Role.Id + " (" + t.Rule.CheckId + ")")) +
                " require more distinct groups than " + limit.Role.Id + " (" + limit.Rule.CheckId +
                ") permits on maximumGroups. Resolve the domain profile before scanning.");
        }

        internal CatalogDecision Decide(CatalogRow row, Dictionary<string, object> scratch)
        {
            // A variant can reuse and clear scratch. Capture the existing
            // credential classifier's result before evaluating any variant.
            object credential;
            scratch.TryGetValue(DomainDefaults.CredentialField, out credential);
            CatalogDecision result = null;
            foreach (var target in targets)
            {
                if (target.Credential != null && !target.Credential.Equals(credential))
                    continue;
                bool? selected = target.Role.Matches(row);
                if (!selected.HasValue)
                {
                    if (target.Field != Membership)
                    {
                        var original = fallback.Decide(row, scratch, true);
                        if (original.Outcome == "NotApplicable")
                            return original;
                    }
                    return new CatalogDecision(fallback, row, "Unknown",
                        "RoleUnverified/" + target.Role.Id + "/" + target.Role.Field);
                }
                if (!selected.Value)
                    continue;
                if (target.Field == Membership)
                {
                    bool? member = Member(row, target.Group);
                    if (!member.HasValue)
                        return new CatalogDecision(fallback, row, "Unknown", "MembershipIncomplete");
                    bool satisfied = member.Value == target.RequireMember;
                    result = new CatalogDecision(fallback, row, satisfied ? "ScopedNonfinding" : "Finding",
                        satisfied ? "MembershipAsRequired" : "MembershipMismatch");
                }
                else
                {
                    var decision = target.Rule.Decide(row, scratch, true);
                    if (result == null || decision.Outcome == "Unknown" ||
                        (result.Outcome != "Unknown" && decision.Outcome == "Finding"))
                        result = decision;
                }
            }
            return result ?? fallback.Decide(row, scratch, true);
        }
    }
}
