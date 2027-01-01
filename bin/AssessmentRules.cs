using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;

namespace ADAnalyzer.Assessment
{
    // Only the approved effective SID set belongs to the Plan. The normalized
    // observations and the traversal are local to a single qualified user.
    internal sealed class CatalogMembership
    {
        private HashSet<string> privileged;

        internal void Bind(string[] values)
        {
            if (values == null || values.Length == 0 || values.Length > 4096)
                throw CatalogInput.Invalid();
            var approved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string sid in values)
            {
                if (!UserRightPolicy.ValidSid(sid) || !approved.Add(sid))
                    throw CatalogInput.Invalid();
            }
            if (privileged == null)
                privileged = approved;
            else if (!privileged.SetEquals(approved))
                throw CatalogInput.Invalid();
        }

        internal static bool IsField(string name)
        {
            return name == DomainRoles.Groups || name == DomainRoles.Complete ||
                name == "distinctQualifyingGroupLowerBound" || name == "membershipComplete" ||
                name == "privilegedGroup.count" || name == "privilegeResolution";
        }

        // Return closure independently of which membership facts the rules request.
        internal bool Project(CatalogPageRequest request, CatalogRow row, object input,
            Dictionary<string, object> facts, out Paths paths)
        {
            paths = null;
            // A missing or untrusted graph must not expose a scalar fallback.
            foreach (string name in request.RequiredFacts)
            {
                if (IsField(name))
                    facts.Remove(name);
            }
            if (input == null || row.Family != "User" || !row.Qualified)
                return false;
            try
            {
                var fields = CatalogInput.Map(input, 18);
                if (!request.MembershipAuthority.Matches(fields, request, row))
                    return false;
                var graph = new Graph(request.CancellationToken);
                graph.Read(fields, privileged);
                paths = graph.Paths;
                foreach (string name in request.RequiredFacts)
                {
                    switch (name)
                    {
                        case DomainRoles.Groups:
                            facts[name] = paths.Groups.Keys.Select(id => id.ToString("D"))
                                .OrderBy(id => id, StringComparer.Ordinal).ToArray();
                            break;
                        case DomainRoles.Complete:
                            facts[name] = graph.Complete;
                            break;
                        case "distinctQualifyingGroupLowerBound":
                            facts[name] = graph.Count;
                            break;
                        case "membershipComplete":
                            facts[name] = graph.Complete;
                            break;
                        case "privilegedGroup.count":
                            if (privileged != null)
                                facts[name] = graph.Matches;
                            break;
                        case "privilegeResolution":
                            if (privileged != null)
                                facts[name] = graph.Complete ? "Complete" : "Incomplete";
                            break;
                    }
                }
                return graph.Complete;
            }
            catch (ArgumentException)
            {
                // Discard this association only. Independent account facts stand.
                return false;
            }
        }

        // A sibling or later page can disprove a GUID-to-SID association.
        // Keep only reachable identities and edges until collection is sealed.
        internal sealed class Bindings
        {
            private readonly Dictionary<Guid, string> sids = new Dictionary<Guid, string>();
            private readonly Dictionary<string, Guid> ids = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);

            internal void Observe(Paths paths)
            {
                if (paths == null)
                    return;
                foreach (var pair in paths.Groups)
                {
                    Record(pair.Key, pair.Value);
                    Reverse(pair.Value, pair.Key);
                }
            }

            private void Record(Guid id, string sid)
            {
                string known;
                sids[id] = sids.TryGetValue(id, out known) &&
                    !String.Equals(known, sid, StringComparison.OrdinalIgnoreCase) ? null : sid;
            }

            private void Reverse(string sid, Guid id)
            {
                Guid known;
                ids[sid] = ids.TryGetValue(sid, out known) && known != id ? Guid.Empty : id;
            }

            internal bool Agrees(Guid id, string sid)
            {
                return String.Equals(sids[id], sid, StringComparison.OrdinalIgnoreCase) && ids[sid] == id;
            }

            internal long TableBytes { get { return 128L * sids.Count + 576L * ids.Count; } }

            internal long Reservation(Bindings page)
            {
                return 128L * page.sids.Keys.Count(id => !sids.ContainsKey(id)) +
                    576L * page.ids.Keys.Count(sid => !ids.ContainsKey(sid));
            }

            internal void Admit(Bindings page)
            {
                foreach (var pair in page.sids)
                    Record(pair.Key, pair.Value);
                foreach (var pair in page.ids)
                    Reverse(pair.Key, pair.Value);
            }
        }

        internal sealed class Paths
        {
            internal readonly Dictionary<Guid, string> Groups = new Dictionary<Guid, string>();
            private readonly Dictionary<Guid, HashSet<Guid>> parents = new Dictionary<Guid, HashSet<Guid>>();
            private int edges;

            internal long Estimate()
            {
                return 768L + 832L * Groups.Count + 96L * edges;
            }

            internal void Add(Guid from, Guid to)
            {
                HashSet<Guid> values;
                if (!parents.TryGetValue(from, out values))
                {
                    values = new HashSet<Guid>();
                    parents.Add(from, values);
                }
                if (values.Add(to))
                    edges++;
            }

            internal bool Equivalent(Paths other)
            {
                return other != null && parents.Count == other.parents.Count &&
                    parents.All(pair => other.parents.ContainsKey(pair.Key) && other.parents[pair.Key].SetEquals(pair.Value));
            }

            // Never count an ancestor reachable solely through an ambiguous identity.
            // A null result means the original projection still stands.
            internal HashSet<Guid> Recount(Bindings bindings, CatalogMembership membership,
                CancellationToken cancellation, out int matches)
            {
                matches = 0;
                if (Groups.All(pair => bindings.Agrees(pair.Key, pair.Value)))
                    return null;
                var pending = new Queue<Guid>();
                var reachable = new HashSet<Guid>();
                pending.Enqueue(Guid.Empty);
                while (pending.Count > 0)
                {
                    cancellation.ThrowIfCancellationRequested();
                    HashSet<Guid> next;
                    if (!parents.TryGetValue(pending.Dequeue(), out next))
                        continue;
                    foreach (var id in next)
                    {
                        string sid;
                        if (!Groups.TryGetValue(id, out sid) || !bindings.Agrees(id, sid) || !reachable.Add(id))
                            continue;
                        if (membership.privileged != null && membership.privileged.Contains(sid))
                            matches++;
                        pending.Enqueue(id);
                    }
                }
                return reachable;
            }
        }

        private sealed class Graph
        {
            private readonly CancellationToken cancellation;
            private readonly Queue<Guid> pending = new Queue<Guid>();
            private readonly HashSet<Guid> visited = new HashSet<Guid>();
            private readonly Dictionary<Guid, Dictionary<string, object>> nodes =
                new Dictionary<Guid, Dictionary<string, object>>();
            private int rangesLeft = 8192, edgesLeft = 16384;
            internal readonly Paths Paths = new Paths();
            internal int Count, Matches;
            internal bool Complete = true;

            internal Graph(CancellationToken token)
            {
                cancellation = token;
            }

            internal void Read(Dictionary<string, object> fields, HashSet<string> privileged)
            {
                Index(CatalogInput.Require(fields, "Nodes") as object[]);
                object primary, complete;
                bool hasPrimary = fields.TryGetValue("PrimaryId", out primary);
                // Charge a supplied link even when it cannot prove membership.
                if (primary != null)
                    edgesLeft--;
                if (!hasPrimary || !fields.TryGetValue("PrimaryComplete", out complete) || !true.Equals(complete))
                    Complete = false;
                else if (primary != null)
                    Add(Guid.Empty, primary);

                Follow(Guid.Empty, fields);
                while (pending.Count != 0)
                {
                    cancellation.ThrowIfCancellationRequested();
                    Dictionary<string, object> node;
                    Guid current = pending.Dequeue();
                    if (!nodes.TryGetValue(current, out node) || node == null)
                    {
                        Complete = false;
                        continue;
                    }
                    Paths.Groups.Add(current, (string)node["Sid"]);
                    Count++;
                    if (privileged != null && privileged.Contains((string)node["Sid"]))
                        Matches++;
                    Follow(current, node);
                }
            }

            private void Index(object[] source)
            {
                if (source == null || source.Length > 4096)
                    throw CatalogInput.Invalid();
                var owners = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
                foreach (object item in source)
                {
                    cancellation.ThrowIfCancellationRequested();
                    var node = CatalogInput.Map(item, 4);
                    object raw = CatalogInput.Require(node, "Id");
                    if (!(raw is Guid) || (Guid)raw == Guid.Empty)
                        throw CatalogInput.Invalid();
                    var id = (Guid)raw;
                    object sid, visible;
                    if (!node.TryGetValue("Visible", out visible) || !true.Equals(visible) ||
                        !node.TryGetValue("Sid", out sid) || !UserRightPolicy.ValidSid(sid as string))
                    {
                        nodes[id] = null;
                        continue;
                    }
                    // An ambiguous group identity cannot qualify another path.
                    Guid previous;
                    if (owners.TryGetValue((string)sid, out previous))
                    {
                        nodes[previous] = null;
                        nodes[id] = null;
                        continue;
                    }
                    owners.Add((string)sid, id);
                    nodes[id] = nodes.ContainsKey(id) ? null : node;
                }
            }

            private void Add(Guid from, object raw)
            {
                if (!(raw is Guid) || (Guid)raw == Guid.Empty)
                    Complete = false;
                else
                {
                    Paths.Add(from, (Guid)raw);
                    if (visited.Add((Guid)raw))
                        pending.Enqueue((Guid)raw);
                }
            }

            private void Follow(Guid from, Dictionary<string, object> node)
            {
                object raw;
                var ranges = node.TryGetValue("Ranges", out raw) ? raw as object[] : null;
                if (ranges == null || ranges.Length == 0)
                {
                    Complete = false;
                    return;
                }
                if (ranges.Length > rangesLeft)
                    throw CatalogInput.Invalid();
                rangesLeft -= ranges.Length;
                int expected = 0;
                bool follow = true;
                for (int i = 0; i < ranges.Length; i++)
                {
                    cancellation.ThrowIfCancellationRequested();
                    var range = CatalogInput.Map(ranges[i], 3);
                    object start, terminal;
                    var ids = range.TryGetValue("Ids", out raw) ? raw as Array : null;
                    // All supplied links consume capacity. Only a contiguous prefix proves membership.
                    int count = ids == null ? 0 : ids.Length;
                    if (count > edgesLeft)
                        throw CatalogInput.Invalid();
                    edgesLeft -= count;
                    if (!follow || !range.TryGetValue("Start", out start) || !expected.Equals(start) ||
                        !range.TryGetValue("Terminal", out terminal) || !(terminal is bool) ||
                        (!(ids is object[]) && !(ids is Guid[])) || (count == 0 && !(bool)terminal))
                    {
                        follow = false;
                        continue;
                    }
                    foreach (object id in ids)
                    {
                        cancellation.ThrowIfCancellationRequested();
                        Add(from, id);
                    }
                    expected += count;
                    if ((bool)terminal)
                    {
                        if (i == ranges.Length - 1)
                            return;
                        follow = false;
                    }
                }
                Complete = false;
            }
        }
    }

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

    // The host supplies authorized, normalized observations. No policy target,
    // subject roster or provider code is part of this authority.
    public sealed class PolicyAuthority
    {
        public string ForestId { get; private set; }
        public string DomainId { get; private set; }
        public string SourceId { get; private set; }

        internal PolicyAuthority(object input)
        {
            var binding = CatalogInput.Map(input, 3);
            ForestId = CatalogInput.Name(CatalogInput.Require(binding, "ForestId"));
            DomainId = CatalogInput.Name(CatalogInput.Require(binding, "DomainId"));
            SourceId = CatalogInput.Name(CatalogInput.Require(binding, "SourceId"));
        }

        internal bool Matches(Dictionary<string, object> fields, CatalogPageRequest request, CatalogRow row)
        {
            object start = CatalogInput.Require(fields, "ObservedFrom");
            object end = CatalogInput.Require(fields, "ObservedThrough");
            return start is DateTimeOffset && end is DateTimeOffset &&
                (DateTimeOffset)start >= request.StartedAt && (DateTimeOffset)end >= (DateTimeOffset)start &&
                (DateTimeOffset)end <= DateTimeOffset.UtcNow &&
                request.CollectionId.Equals(CatalogInput.Require(fields, "CollectionId")) &&
                request.RequestId.Equals(CatalogInput.Require(fields, "RequestId")) &&
                row.Family.Equals(CatalogInput.Require(fields, "Family")) &&
                row.EvidenceId.Equals(CatalogInput.Require(fields, "EvidenceId")) &&
                row.Subject.Equals(CatalogInput.Require(fields, "SubjectId")) &&
                ForestId.Equals(CatalogInput.Require(fields, "ForestId")) &&
                DomainId.Equals(CatalogInput.Require(fields, "DomainId")) &&
                SourceId.Equals(CatalogInput.Require(fields, "SourceId")) &&
                request.ScopeId.Equals(CatalogInput.Require(fields, "ScopeId")) &&
                request.ReaderViewId.Equals(CatalogInput.Require(fields, "ReaderViewId")) &&
                true.Equals(CatalogInput.Require(fields, "Eligible")) &&
                true.Equals(CatalogInput.Require(fields, "Visible"));
        }
    }

    public sealed class PolicyReference
    {
        public Guid PolicyId { get; private set; }
        public int Version { get; private set; }
        public string Basis { get; private set; }
        public DateTimeOffset ObservedFrom { get; private set; }
        public DateTimeOffset ObservedThrough { get; private set; }
        public Guid CollectionId { get; private set; }

        internal readonly Tuple<Guid, int>[] Ranked;

        internal PolicyReference(PolicyCandidate selected, List<PolicyCandidate> candidates,
            DateTimeOffset from, DateTimeOffset through, Guid collection)
        {
            if ((selected.Kind == "Group" || selected.Kind == "Direct") &&
                candidates.Count(item => item.Kind == selected.Kind) > 1)
            {
                Ranked = candidates.Where(item => item.Kind == selected.Kind)
                    .OrderBy(item => item.Id).Select(item => Tuple.Create(item.Id, item.Version)).ToArray();
            }
            PolicyId = selected.Id;
            Version = selected.Version;
            Basis = selected.Kind;
            ObservedFrom = from;
            ObservedThrough = through;
            CollectionId = collection;
        }

        internal static bool Equivalent(PolicyReference a, PolicyReference b)
        {
            return Object.ReferenceEquals(a, b) || (a != null && b != null && a.PolicyId == b.PolicyId &&
                a.Version == b.Version && a.Basis == b.Basis && a.CollectionId == b.CollectionId &&
                (a.Ranked == null ? b.Ranked == null : b.Ranked != null && a.Ranked.SequenceEqual(b.Ranked)) &&
                a.ObservedFrom.EqualsExact(b.ObservedFrom) && a.ObservedThrough.EqualsExact(b.ObservedThrough));
        }
    }

    internal sealed class PolicyCandidate
    {
        internal readonly string Kind;
        internal readonly Guid Id;
        internal readonly int Version, Precedence;
        internal readonly Dictionary<string, object> Values;

        internal PolicyCandidate(object input)
        {
            var item = CatalogInput.Map(input, 6);
            Kind = CatalogInput.Name(CatalogInput.Require(item, "Kind"));
            if (Kind != "Constructed" && Kind != "Direct" && Kind != "Group" && Kind != "Default")
                throw CatalogInput.Invalid();
            object id = CatalogInput.Require(item, "PolicyId");
            object version = CatalogInput.Require(item, "Version");
            object rank = CatalogInput.Require(item, "Precedence");
            if (!true.Equals(CatalogInput.Require(item, "Visible")) || !(id is Guid) || (Guid)id == Guid.Empty ||
                !(version is int) || (int)version < 1 || !(rank is int) || (int)rank < 1)
                throw CatalogInput.Invalid();
            Id = (Guid)id;
            Version = (int)version;
            Precedence = (int)rank;
            Values = CatalogInput.Map(CatalogInput.Require(item, "Values"), 32);
        }
    }

    // Keep only authorized scalar facts. A page contributes conflicts only
    // after it passes the continuation, identity and retained-data checks.
    internal sealed class PolicyVersions
    {
        private static readonly object Disputed = new object();
        private const string Rank = "Precedence";
        private readonly Dictionary<Tuple<Guid, int>, Dictionary<string, object>> versions =
            new Dictionary<Tuple<Guid, int>, Dictionary<string, object>>();

        private static void Include(Dictionary<string, object> fields, string name, object value)
        {
            object prior;
            fields[name] = fields.TryGetValue(name, out prior) && !Object.Equals(prior, value) ? Disputed : value;
        }

        internal void Observe(List<PolicyCandidate> candidates, CatalogPageRequest request)
        {
            foreach (var item in candidates)
            {
                request.CancellationToken.ThrowIfCancellationRequested();
                var key = Tuple.Create(item.Id, item.Version);
                Dictionary<string, object> fields;
                if (!versions.TryGetValue(key, out fields))
                {
                    fields = new Dictionary<string, object>(StringComparer.Ordinal);
                    versions.Add(key, fields);
                }
                if (item.Kind == "Group" || item.Kind == "Direct")
                    Include(fields, Rank, item.Precedence);
                foreach (string name in request.RequiredFacts)
                {
                    object value;
                    if (ResultantPolicy.IsField(name) && item.Values.TryGetValue(name, out value) &&
                        ResultantPolicy.Admitted(name, value))
                        Include(fields, name, value);
                }
            }
        }

        internal long TableBytes { get { return 1280L * versions.Count; } }

        internal long Reservation(PolicyVersions page)
        {
            return 1280L * page.versions.Keys.Count(key => !versions.ContainsKey(key));
        }

        internal void Admit(PolicyVersions page)
        {
            foreach (var entry in page.versions)
            {
                Dictionary<string, object> fields;
                if (!versions.TryGetValue(entry.Key, out fields))
                    versions.Add(entry.Key, entry.Value);
                else
                    foreach (var fact in entry.Value)
                        Include(fields, fact.Key, fact.Value);
            }
        }

        internal bool RankDisputed(Tuple<Guid, int> key)
        {
            return Object.ReferenceEquals(versions[key][Rank], Disputed);
        }

        internal IEnumerable<string> ConflictingFields(PolicyReference policy)
        {
            var fields = versions[Tuple.Create(policy.PolicyId, policy.Version)];
            // An administrator-only observation may omit minutes. A positive
            // duration on the same revision contradicts that omission too.
            object mode, minutes;
            if (fields.TryGetValue("resultant.unlockMode", out mode) && "AdministratorOnly".Equals(mode) &&
                fields.TryGetValue("resultant.durationMinutes", out minutes) && minutes is int && (int)minutes > 0)
                yield return "resultant.durationMinutes";
            foreach (var pair in fields)
                if (pair.Key != Rank && Object.ReferenceEquals(pair.Value, Disputed))
                    yield return pair.Key;
        }
    }

    internal static class ResultantPolicy
    {
        // A missing assignment is not proof of default applicability. An incomplete
        // membership graph cannot displace a complete direct assignment.
        private static PolicyCandidate Select(Dictionary<string, object> evidence, List<PolicyCandidate> candidates,
            bool membershipSatisfied)
        {
            var input = CatalogInput.Require(evidence, "Candidates") as object[];
            if (input == null || input.Length == 0 || input.Length > 256)
                return null;
            var seen = new HashSet<Guid>();
            foreach (object entry in input)
            {
                var item = new PolicyCandidate(entry);
                if (!seen.Add(item.Id))
                    return null;
                candidates.Add(item);
            }
            object proof = CatalogInput.Require(evidence, "DefaultProven");
            if (!(proof is bool))
                return null;
            bool domainDefault = (bool)proof;
            if (candidates.Any(item => item.Kind == "Constructed"))
                return !domainDefault && candidates.Count == 1 && !evidence.ContainsKey("TieWinner") ? candidates[0] : null;
            if (!true.Equals(CatalogInput.Require(evidence, "CandidatesComplete")))
                return null;
            var eligible = candidates.Where(item => item.Kind == "Direct").ToList();
            if (eligible.Count == 0)
            {
                if (!membershipSatisfied || !true.Equals(CatalogInput.Require(evidence, "MembershipComplete")))
                    return null;
                eligible = candidates.Where(item => item.Kind == "Group").ToList();
            }
            if (eligible.Count == 0)
            {
                return domainDefault && candidates.Count == 1 && candidates[0].Kind == "Default" &&
                    !evidence.ContainsKey("TieWinner") ? candidates[0] : null;
            }
            if (domainDefault)
                return null;
            int best = eligible.Min(item => item.Precedence);
            var winners = eligible.Where(item => item.Precedence == best).OrderBy(item => item.Id).ToList();
            object tie;
            if (winners.Count == 1)
                return evidence.ContainsKey("TieWinner") ? null : winners[0];
            // Require the independent tie receipt to agree with the ordered candidate.
            return evidence.TryGetValue("TieWinner", out tie) && winners[0].Id.Equals(tie) ? winners[0] : null;
        }

        internal static PolicyReference Project(CatalogPageRequest request, CatalogRow row, object input,
            Dictionary<string, object> facts, PolicyVersions versions, bool membershipSatisfied)
        {
            if (request == null || input == null)
                return null;
            try
            {
                var fields = CatalogInput.Map(input, 19);
                if (!request.PolicyAuthority.Matches(fields, request, row))
                    return null;
                var candidates = new List<PolicyCandidate>();
                var selected = Select(fields, candidates, membershipSatisfied);
                if (selected == null)
                    return null;
                // Even losing candidates may contradict another subject's winner.
                versions.Observe(candidates, request);
                foreach (var name in request.RequiredFacts)
                {
                    if (!IsField(name))
                        continue;
                    object value;
                    if (name == "resultant.policyId")
                    {
                        if (selected.Kind != "Default")
                            facts[name] = selected.Id.ToString("D");
                    }
                    else if (selected.Values.TryGetValue(name, out value))
                    {
                        if (Admitted(name, value))
                            facts[name] = value;
                        else if (name == "resultant.durationMinutes")
                            facts[name] = null;
                    }
                }
                return new PolicyReference(selected, candidates, (DateTimeOffset)fields["ObservedFrom"],
                    (DateTimeOffset)fields["ObservedThrough"], request.CollectionId);
            }
            catch (ArgumentException)
            {
                // Reject this association without discarding independent account facts or adjacent subjects.
                return null;
            }
        }

        internal static bool IsField(string name)
        {
            return name.StartsWith("resultant.", StringComparison.Ordinal);
        }

        internal static bool Admitted(string name, object value)
        {
            switch (name)
            {
                case "resultant.lockoutThreshold":
                    return value is int && (int)value >= 0 && (int)value <= 65535;
                case "resultant.minimumLengthCharacters":
                case "resultant.historyCount":
                case "resultant.minimumAgeDays":
                case "resultant.maximumAgeDays":
                case "resultant.durationMinutes":
                case "resultant.resetWindowMinutes":
                    return value is int && (int)value >= 0;
                case "resultant.complexityRequired":
                case "resultant.reversibleStorageAllowed":
                    return value is bool;
                case "resultant.unlockMode":
                    return "AdministratorOnly".Equals(value) || "Timed".Equals(value);
                default:
                    return false;
            }
        }
    }

    // Only admitted, normalized values enter this evaluator. The caller owns scope,
    // role, exclusions, visibility, set completeness and the provenance of each binding.
    internal sealed class RulePredicate
    {
        private const int MaximumSet = 4096;
        private const int MaximumText = 4096;
        private readonly SortedSet<string> fields = new SortedSet<string>(StringComparer.Ordinal);
        private readonly SortedSet<string> parameters = new SortedSet<string>(StringComparer.Ordinal);
        private readonly Node root;

        // Fields also includes ref operands. The caller reserves any profileBindings
        // among these names for approved values and must prevent evidence shadowing.
        internal IEnumerable<string> Fields { get { foreach (string key in fields) yield return key; } }
        internal IEnumerable<string> Parameters { get { foreach (string key in parameters) yield return key; } }

        internal bool TestsDifferentReference(string field, string reference)
        {
            return root.Op == "ne" && !root.Policy && root.Field == field && !root.Parameter && root.Key == reference;
        }

        private readonly bool user;

        private RulePredicate(object expression, string family)
        {
            user = family == "User";
            int remaining = 128;
            root = Parse(expression, 0, ref remaining);
        }

        internal static RulePredicate Compile(object expression, string family = null)
        {
            return new RulePredicate(expression, family);
        }

        internal bool? Test(IDictionary<string, object> facts, IDictionary<string, object> parameters)
        {
            return root.Evaluate(facts, parameters);
        }

        // Validate normalized profile operands even in branches that evaluation could skip.
        // Observations and ref operands remain unknown until a row is evaluated.
        internal void RequireParameters(Dictionary<string, object> values)
        {
            root.RequireParameters(values);
        }

        private static ArgumentException Invalid()
        {
            return new ArgumentException("Invalid or unsupported rule predicate.", "expression");
        }

        private static bool IsMap(object value)
        {
            return value != null && (value.GetType() == typeof(Hashtable) ||
                value.GetType() == typeof(OrderedDictionary));
        }

        private static Dictionary<string, object> CopyMap(object value)
        {
            if (!IsMap(value)) throw Invalid();
            var input = (IDictionary)value;
            if (input.Count < 1 || input.Count > 3) throw Invalid();
            var copy = new Dictionary<string, object>(StringComparer.Ordinal);
            foreach (DictionaryEntry entry in input)
            {
                string key = entry.Key as string;
                if (key == null || key.Length > 12 || copy.Count == 3 || copy.ContainsKey(key)) throw Invalid();
                copy.Add(key, entry.Value);
            }
            return copy;
        }

        private static string Name(object value)
        {
            string name = value as string;
            if (String.IsNullOrEmpty(name) || name.Length > 128) throw Invalid();
            bool start = true;
            foreach (char c in name)
            {
                if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
                    !start && (c == '.' || c == '_' || c >= '0' && c <= '9'))) throw Invalid();
                start = c == '.';
            }
            if (start) throw Invalid();
            return name;
        }

        private Node Parse(object expression, int depth, ref int remaining)
        {
            if (depth > 12 || --remaining < 0) throw Invalid();
            if (expression is bool) return new Node { Constant = (bool)expression };
            var members = CopyMap(expression);
            if (members.Count == 3)
            {
                if (!members.ContainsKey("field") || !members.ContainsKey("op") || !members.ContainsKey("value"))
                    throw Invalid();
                return Leaf(Name(members["field"]), members["op"] as string, members["value"]);
            }
            if (members.Count != 1) throw Invalid();
            if (members.ContainsKey("not"))
                return new Node { Op = "not", Children = new[] { Parse(members["not"], depth + 1, ref remaining) } };
            string op = members.ContainsKey("all") ? "all" : "any";
            if (!members.ContainsKey(op)) throw Invalid();
            var terms = members[op] as object[];
            if (terms == null || terms.Length < 1 || terms.Length > 32) throw Invalid();
            var children = new Node[terms.Length];
            for (int i = 0; i < terms.Length; i++) children[i] = Parse(terms[i], depth + 1, ref remaining);
            return new Node { Op = op, Children = children };
        }

        private Node Leaf(string field, string op, object value)
        {
            bool local = field.StartsWith("parameters.", StringComparison.Ordinal);
            bool policy = local || field.StartsWith("Policy.", StringComparison.Ordinal);
            if (local) field = field.Substring("parameters.".Length);
            (policy ? parameters : fields).Add(field);
            var node = new Node { Op = op, Field = field, Policy = policy };
            if (IsMap(value))
            {
                var binding = CopyMap(value);
                if (binding.Count != 1) throw Invalid();
                node.Parameter = binding.ContainsKey("parameter");
                if (!node.Parameter && !binding.ContainsKey("ref")) throw Invalid();
                node.Key = Name(binding[node.Parameter ? "parameter" : "ref"]);
                if (node.Key.StartsWith("parameters.", StringComparison.Ordinal) ||
                    (!node.Parameter && node.Key.StartsWith("Policy.", StringComparison.Ordinal))) throw Invalid();
                (node.Parameter ? parameters : fields).Add(node.Key);
            }
            else
            {
                node.Literal = value;
            }

            switch (op)
            {
                case "eq": case "ne":
                    if (node.Key == null && value != null && !Scalar(value)) throw Invalid();
                    node.AdminCount = user && ((!policy && field == "adminCount") ||
                        (!node.Parameter && node.Key == "adminCount"));
                    break;
                case "lt": case "lte": case "gt": case "gte":
                    // Ordered UTC comparisons require a typed timestamp from a parameter or reference.
                    if (node.Key == null && (!Number(value) || field.EndsWith("Utc", StringComparison.Ordinal)))
                        throw Invalid();
                    break;
                case "contains":
                    if (node.Key == null && !Text(value)) throw Invalid();
                    if (field == "gpo.linked.ou" && (value as string) != "Domain Controllers") throw Invalid();
                    break;
                case "in": case "notIn": case "setEq": case "intersects": case "subsetOf":
                    if (node.Key == null)
                    {
                        var list = value as object[];
                        if (list == null || list.Length > 128) throw Invalid();
                        // The legacy optional setting explicitly admits the pair [null, ""].
                        node.EmptySetting = (op == "in" || op == "notIn") && field == "property.setting.value" &&
                            list.Length == 2 && list[0] == null && (list[1] as string) == "";
                        if (!node.EmptySetting && Set(list, field) == null) throw Invalid();
                        node.Literal = list.Clone();
                    }
                    break;
                default: throw Invalid();
            }
            return node;
        }

        private static bool Read(IDictionary<string, object> source, string name, out object value)
        {
            value = null;
            if (source == null || source.GetType() != typeof(Dictionary<string, object>)) return false;
            var map = (Dictionary<string, object>)source;
            if (map.Count > 512) return false;
            if (ReferenceEquals(map.Comparer, StringComparer.Ordinal) ||
                ReferenceEquals(map.Comparer, EqualityComparer<string>.Default))
                return map.TryGetValue(name, out value);
            // Do not run an input dictionary's comparer or perform case folding on field names.
            foreach (var entry in map)
            {
                if (entry.Key == name) { value = entry.Value; return true; }
            }
            return false;
        }

        private sealed class Node
        {
            internal bool? Constant;
            internal string Op, Field, Key;
            internal bool Policy, Parameter, EmptySetting, AdminCount;
            internal object Literal;
            internal Node[] Children;

            internal void RequireParameters(Dictionary<string, object> values)
            {
                if (Children != null)
                    foreach (var child in Children) child.RequireParameters(values);
                if (Policy) RequireOperand(values, Field, true);
                if (Parameter) RequireOperand(values, Key, false);
                // Two individually valid scalars can still be incomparable. Leave observed operands for Scan.
                if (Policy && (Parameter || Key == null) && (Op == "eq" || Op == "ne") &&
                    !Equal(Field, values[Field], Parameter ? values[Key] : Literal).HasValue)
                    throw Invalid();
            }

            private void RequireOperand(Dictionary<string, object> values, string name, bool left)
            {
                object value;
                if (!values.TryGetValue(name, out value)) throw Invalid();
                bool valid;
                switch (Op)
                {
                    case "eq": case "ne":
                        valid = Scalar(value);
                        break;
                    case "lt": case "lte": case "gt": case "gte":
                        valid = Field.EndsWith("Utc", StringComparison.Ordinal) ? value is DateTimeOffset : Number(value);
                        break;
                    case "contains":
                        valid = left ? value is string[] : Text(value);
                        break;
                    case "in": case "notIn":
                        valid = left ? Text(value) : value is string[];
                        break;
                    case "setEq": case "subsetOf": case "intersects":
                        valid = value is string[];
                        break;
                    default: throw Invalid();
                }
                if (!valid) throw Invalid();
            }

            internal bool? Evaluate(IDictionary<string, object> facts, IDictionary<string, object> parameters)
            {
                if (Constant.HasValue) return Constant;
                if (Op == "not") return !Children[0].Evaluate(facts, parameters);
                if (Children != null)
                {
                    bool all = Op == "all";
                    bool? result = all;
                    foreach (var child in Children)
                    {
                        bool? test = child.Evaluate(facts, parameters);
                        if (test == !all) return !all;
                        if (!test.HasValue) result = null;
                    }
                    return result;
                }

                object left;
                object right = Literal;
                if (!Read(Policy ? parameters : facts, Field, out left) || (Policy && left == null)) return null;
                if (Key != null && (!Read(Parameter ? parameters : facts, Key, out right) || right == null)) return null;
                if (EmptySetting)
                {
                    if (left != null && !(left is bool) && !Text(left)) return null;
                    bool empty = left == null || (left as string) == "";
                    return Op == "in" ? empty : !empty;
                }
                switch (Op)
                {
                    case "eq": case "ne":
                        // The row stores in-range adminCount as Int32. Respect an equivalent Int64 rule operand.
                        if (AdminCount)
                        {
                            left = CatalogInput.NormalizeCount(left);
                            right = CatalogInput.NormalizeCount(right);
                        }
                        bool? equal = Equal(Field, left, right);
                        return Op == "eq" ? equal : !equal;
                    case "contains":
                        if (Field == "gpo.linked.ou")
                            return Text(left) ? (bool?)(((string)left).IndexOf((string)right,
                                StringComparison.OrdinalIgnoreCase) >= 0) : null;
                        return Member(Field, left, right);
                    case "in": return Member(Field, right, left);
                    case "notIn": return !Member(Field, right, left);
                    case "setEq": case "subsetOf": case "intersects":
                        var a = Set(left, Field);
                        var b = Set(right, Field);
                        if (a == null || b == null) return null;
                        if (Op == "setEq") return a.SetEquals(b);
                        return Op == "subsetOf" ? a.IsSubsetOf(b) : a.Overlaps(b);
                    default:
                        int order;
                        if (!Compare(Field, left, right, out order)) return null;
                        if (Op == "lt") return order < 0;
                        if (Op == "lte") return order <= 0;
                        if (Op == "gt") return order > 0;
                        if (Op == "gte") return order >= 0;
                        return null;
                }
            }
        }

        private static bool Text(object value)
        {
            var text = value as string;
            return text != null && text.Length <= MaximumText;
        }

        private static bool Number(object value)
        {
            return value is int || value is long || value is decimal;
        }

        private static bool Scalar(object value)
        {
            return value is bool || Text(value) || Number(value) || value is DateTimeOffset;
        }

        private static StringComparer Labels(string field)
        {
            return field == "property.setting.name" || field == "property.setting.value" ||
                field == "ext.property.name" || field == "userAccountControl.flags"
                ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        }

        private static bool? Equal(string field, object left, object right)
        {
            bool marker = field == "property.setting.secretPresent" || field == "property.setting.valid";
            if (marker && left != null && !(left is bool)) return null;
            if (right == null) return left == null ? true : Scalar(left) ? (bool?)false : null;
            if (left == null) return marker ? (bool?)false : null;
            if (!Scalar(left) || !Scalar(right) || left.GetType() != right.GetType()) return null;
            if (left is string) return Labels(field).Equals((string)left, (string)right);
            return left.Equals(right);
        }

        private static bool Compare(string field, object left, object right, out int order)
        {
            order = 0;
            if (field.EndsWith("Utc", StringComparison.Ordinal))
            {
                if (!(left is DateTimeOffset) || !(right is DateTimeOffset)) return false;
                order = DateTimeOffset.Compare((DateTimeOffset)left, (DateTimeOffset)right);
                return true;
            }
            if (!Number(left) || !Number(right)) return false;
            // Compare exact numeric magnitudes without rounding partial intervals or parsing text.
            decimal a = left is int ? (int)left : left is long ? (long)left : (decimal)left;
            decimal b = right is int ? (int)right : right is long ? (long)right : (decimal)right;
            order = Decimal.Compare(a, b);
            return true;
        }

        private static HashSet<string> Set(object value, string field)
        {
            var elements = value as object[];
            if (elements == null || elements.Length > MaximumSet) return null;
            var set = new HashSet<string>(Labels(field));
            foreach (var item in elements)
            {
                if (!Text(item)) return null;
                set.Add((string)item);
            }
            return set;
        }

        private static bool? Member(string field, object collection, object item)
        {
            if (!Text(item)) return null;
            var set = Set(collection, field);
            return set == null ? (bool?)null : set.Contains((string)item);
        }
    }

    public sealed partial class ScanCoordinator
    {
        private Route recordingRoute;
        private int recordingBudget;
        private RecordedReport lastRecording;

        // Trusted broker registration only. No new pipe command or file destination.
        public void EnableCatalogCapture(Guid routeId, int maximumBytes)
        {
            lock (gate)
            {
                Route route;
                if (closing || server != null || recordingRoute != null || operatorReader == null ||
                    !routes.TryGetValue(routeId, out route) || route.PilotPlan == null)
                    throw new InvalidOperationException("Select one restricted catalog before listening.");
                if (maximumBytes <= 0 || maximumBytes > RecordedReport.Maximum)
                    throw new ArgumentOutOfRangeException("maximumBytes");
                recordingRoute = route;
                recordingBudget = maximumBytes;
            }
        }

        // Called once before releasing the reservation. Neither the grant nor encoding owns a coordinator lock.
        private RecordedReport RecordSelected(IssuedCatalog issued, Route route, int budget)
        {
            try
            {
                if (!Approved(route, issued.OperatorSid, "Capture"))
                    return new RecordedReport(issued, "CaptureRefused");
                return RecordedReport.Create(issued, budget);
            }
            catch (RecordedReport.LimitExceeded)
            {
                return new RecordedReport(issued, "CaptureLimitExceeded");
            }
            catch (Exception)
            {
                // A corrupt projection must not hide a successful scan or replay its reads.
                return new RecordedReport(issued, "CaptureFailed");
            }
        }

        public RecordedReport GetCatalogCapture(Guid route, Guid revision, Guid request)
        {
            RecordedReport recording;
            lock (controls)
            {
                recording = lastRecording;
                if (closing || faulted || recording == null || recording.RequestId != request ||
                    recording.RouteId != route || recording.Revision != revision)
                    return null;
            }
            if (!Approved(recordingRoute, recording.OperatorSid, "Disclose"))
                throw new UnauthorizedAccessException();
            lock (controls)
                return !closing && !faulted && lastRecording == recording ? recording : null;
        }

        // An exact selection is trusted broker input, never authority supplied by the XML.
        internal static XmlReader ReadReport(byte[] payload, string selection)
        {
            if (payload == null || payload.Length == 0 || payload.Length > RecordedReport.Maximum)
                throw new InvalidDataException("Invalid recorded catalog size.");
            return RecordedReport.Open((byte[])payload.Clone(), payload.Length, selection);
        }

        public sealed class RecordedReport
        {
            internal const int Maximum = 16 * 1024 * 1024;
            private static readonly Encoding Utf8 = new UTF8Encoding(false, true);
            private readonly byte[] payload;
            private readonly int length;
            internal readonly string Selection;
            // Never serialize private registration metadata into the inspectable report.
            internal readonly string OperatorSid, BrokerSid, ReaderSid, Intent;
            internal const string Role = "RecordedOriginal";
            internal readonly string Audience;
            public Guid RequestId { get; private set; }
            public Guid RouteId { get; private set; }
            public Guid Revision { get; private set; }
            public Guid OperationId { get; private set; }
            public Guid CollectionId { get; private set; }
            public Guid EvaluationId { get; private set; }
            public string ProfileId { get; private set; }
            public DateTimeOffset CompletedAt { get; private set; }
            public string Status { get; private set; }

            internal RecordedReport(IssuedCatalog source, string status, byte[] data = null,
                int size = 0, string selection = null)
            {
                RequestId = source.Summary.RequestId;
                RouteId = source.Summary.RouteId;
                Revision = source.Revision;
                OperationId = source.OperationId;
                ProfileId = source.Result.Plan.ProfileId;
                CollectionId = source.Result.Evidence.CollectionId;
                EvaluationId = source.Result.EvaluationId;
                CompletedAt = source.CompletedAt;
                OperatorSid = source.OperatorSid;
                ReaderSid = source.ReaderSid;
                BrokerSid = source.BrokerSid;
                Intent = source.Intent;
                Audience = source.Audience;
                Status = status;
                payload = data;
                length = size;
                Selection = selection;
            }

            public XmlReader Read()
            {
                if (payload == null)
                    throw new InvalidOperationException("No recorded answer was issued.");
                return Open(payload, length, Selection);
            }

            // Stream the issuer-owned payload without publishing the mutable backing array.
            internal void WriteTo(FileStream stage)
            {
                if (stage == null || stage.Position != 0 || stage.Length != 0)
                    throw new InvalidOperationException("Select an issued recording and an empty protected stage.");
                if (indexedSource != null)
                {
                    Encode(indexedSource, stage, new DirectoryIndex(stage));
                    if (stage.Length != indexedLength ||
                        DecodedPositions(OpenIndexed(stage, null, null)) != Selection.Split(':')[3])
                        throw Invalid();
                    return;
                }
                using (Read()) { }
                stage.Write(payload, 0, length);
            }

            internal byte[] Copy()
            {
                if (payload == null)
                    throw new InvalidOperationException("No recorded answer was issued.");
                var copy = new byte[length];
                System.Buffer.BlockCopy(payload, 0, copy, 0, length);
                return copy;
            }

            // The receipt binds one file. Count and hash the deterministic encoding before
            // reserving capacity, then write it only to the broker's protected stage.
            private readonly IssuedCatalog indexedSource;
            private readonly long indexedLength;

            private RecordedReport(IssuedCatalog issued, string selection, long size)
                : this(issued, "Captured", null, 0, selection)
            {
                indexedSource = issued;
                indexedLength = size;
            }

            internal static RecordedReport CreateIndexed(IssuedCatalog issued, long budget)
            {
                using (var output = new MeasuringStream(budget))
                {
                    var authority = Encode(issued, output, new DirectoryIndex(output));
                    string selection = "Catalog2:" + Text(output.Length) + ":" + output.Finish() +
                        ":" + IssuedPositions(issued, authority);
                    return new RecordedReport(issued, selection, output.Length);
                }
            }

            private sealed class MeasuringStream : Stream
            {
                private readonly SHA256 hash = SHA256.Create();
                private readonly long budget;
                private long written;
                internal MeasuringStream(long budget) { this.budget = budget; }
                public override bool CanRead { get { return false; } }
                public override bool CanSeek { get { return false; } }
                public override bool CanWrite { get { return true; } }
                public override long Length { get { return written; } }
                public override long Position { get { return written; } set { throw new NotSupportedException(); } }
                public override void Flush() { }
                public override int Read(byte[] b, int i, int n) { throw new NotSupportedException(); }
                public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
                public override void SetLength(long n) { throw new NotSupportedException(); }

                public override void Write(byte[] bytes, int offset, int count)
                {
                    if (budget - written < count)
                        throw new LimitExceeded();
                    hash.TransformBlock(bytes, offset, count, bytes, offset);
                    written += count;
                }

                internal string Finish()
                {
                    hash.TransformFinalBlock(new byte[0], 0, 0);
                    return Convert.ToBase64String(hash.Hash);
                }

                protected override void Dispose(bool disposing)
                {
                    if (disposing) hash.Dispose();
                    base.Dispose(disposing);
                }
            }

            private const int IndexMagic = 0x32584449; // IDX2
            private const int FooterSize = 32;

            // XML first, then each object's ordered spans, sorted offsets, then a fixed footer.
            // A span includes all dependent rows until the next object's first row.
            private sealed class DirectoryIndex
            {
                private readonly Stream output;
                private readonly Dictionary<string, List<long>> positions =
                    new Dictionary<string, List<long>>(StringComparer.Ordinal);
                private string family, subject;
                private List<long> current;
                private long header, tail;

                internal DirectoryIndex(Stream output) { this.output = output; }

                internal void Mark(XmlWriter writer, string nextFamily, string nextSubject)
                {
                    if (header != 0 && family == nextFamily && subject == nextSubject)
                        return;
                    writer.Flush();
                    long position = output.Position;
                    if (header == 0)
                        header = position;
                    if (current != null)
                        current.Add(position);
                    family = nextFamily;
                    subject = nextSubject;
                    current = null;
                    if (String.IsNullOrEmpty(family) || String.IsNullOrEmpty(subject))
                        return;
                    // NUL cannot occur in an XML attribute. Match the exact pair with ordinal comparison.
                    string key = family + "\0" + subject;
                    if (!positions.TryGetValue(key, out current))
                        positions.Add(key, current = new List<long>(2));
                    current.Add(position);
                }

                internal void EndRows(XmlWriter writer)
                {
                    writer.Flush();
                    tail = output.Position;
                    if (current != null)
                        current.Add(tail);
                    if (header == 0)
                        header = tail;
                }

                internal void Append()
                {
                    long xmlLength = output.Position;
                    var offsets = new long[positions.Count];
                    int i = 0;
                    using (var writer = new BinaryWriter(output, Utf8, true))
                    {
                        foreach (string key in positions.Keys.OrderBy(value => value, StringComparer.Ordinal))
                        {
                            offsets[i++] = output.Position;
                            var bytes = Utf8.GetBytes(key);
                            writer.Write(bytes.Length);
                            writer.Write(bytes);
                            var spans = positions[key];
                            writer.Write(spans.Count / 2);
                            foreach (long offset in spans)
                                writer.Write(offset);
                        }
                        foreach (long offset in offsets)
                            writer.Write(offset);
                        writer.Write(xmlLength);
                        writer.Write(header);
                        writer.Write(tail);
                        writer.Write(offsets.Length);
                        writer.Write(IndexMagic);
                    }
                }
            }

            // One borrowed, verified file. Expose only complete XML rows and never index bytes.
            private sealed class RowStream : Stream
            {
                private readonly Stream input;
                private readonly IEnumerator<long> ranges;
                private long remaining;
                internal RowStream(Stream input, IEnumerable<long> ranges)
                {
                    this.input = input;
                    this.ranges = ranges.GetEnumerator();
                    Next();
                }
                public override bool CanRead { get { return true; } }
                public override bool CanSeek { get { return false; } }
                public override bool CanWrite { get { return false; } }
                public override long Length { get { throw new NotSupportedException(); } }
                public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
                public override void Flush() { }
                public override void Write(byte[] b, int i, int n) { throw new NotSupportedException(); }
                public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
                public override void SetLength(long n) { throw new NotSupportedException(); }

                private bool Next()
                {
                    if (!ranges.MoveNext())
                        return false;
                    long start = ranges.Current;
                    if (!ranges.MoveNext() || ranges.Current <= start)
                        throw Invalid();
                    remaining = ranges.Current - start;
                    input.Position = start;
                    return true;
                }

                public override int Read(byte[] bytes, int offset, int count)
                {
                    if (count == 0 || (remaining == 0 && !Next()))
                        return 0;
                    int n = input.Read(bytes, offset, (int)Math.Min(remaining, count));
                    if (n <= 0)
                        throw Invalid();
                    remaining -= n;
                    return n;
                }

                protected override void Dispose(bool disposing)
                {
                    if (disposing) ranges.Dispose();
                    base.Dispose(disposing);
                }
            }

            private static IEnumerable<long> Ranges(Stream file, string family, string subject)
            {
                if (file.Length <= FooterSize || (family == null) != (subject == null))
                    throw Invalid();
                using (var reader = new BinaryReader(file, Utf8, true))
                {
                    file.Position = file.Length - FooterSize;
                    long xmlLength = reader.ReadInt64(), header = reader.ReadInt64(), tail = reader.ReadInt64();
                    int count = reader.ReadInt32();
                    long directory = file.Length - FooterSize - 8L * count;
                    if (reader.ReadInt32() != IndexMagic || count < 0 || header <= 0 || tail < header ||
                        tail >= xmlLength || xmlLength > directory)
                        throw Invalid();
                    if (family == null)
                    {
                        yield return 0;
                        yield return xmlLength;
                        yield break;
                    }

                    string key = family + "\0" + subject;
                    int first = 0, last = count;
                    while (first < last)
                    {
                        int mid = first + (last - first) / 2;
                        file.Position = directory + 8L * mid;
                        long position = reader.ReadInt64();
                        if (position < xmlLength || position >= directory)
                            throw Invalid();
                        file.Position = position;
                        int size = reader.ReadInt32();
                        if (size < 3 || size > 3 * (128 + 256) + 1 || size > directory - file.Position)
                            throw Invalid();
                        int compare = String.CompareOrdinal(key, Utf8.GetString(reader.ReadBytes(size)));
                        if (compare < 0) { last = mid; continue; }
                        if (compare > 0) { first = mid + 1; continue; }

                        int n = reader.ReadInt32();
                        long cursor = file.Position;
                        if (n < 1 || 16L * n > directory - cursor)
                            throw Invalid();
                        yield return 0;
                        yield return header;
                        long previous = header;
                        for (int i = 0; i < n; i++)
                        {
                            file.Position = cursor + 16L * i;
                            long start = reader.ReadInt64(), end = reader.ReadInt64();
                            if (start < previous || end <= start || end > tail)
                                throw Invalid();
                            previous = end;
                            yield return start;
                            yield return end;
                        }
                        yield return tail;
                        yield return xmlLength;
                        yield break;
                    }
                    throw Invalid();
                }
            }

            internal static XmlReader OpenIndexed(Stream input, string family, string subject)
            {
                var rows = new RowStream(input, Ranges(input, family, subject));
                try { return Reader(rows, input.Length); }
                catch { rows.Dispose(); throw; }
            }

            internal sealed class LimitExceeded : IOException { }

            // Allocate once on explicit selection. Keep the owned array and exact length, not a second full copy.
            private sealed class CaptureBuffer : MemoryStream
            {
                internal CaptureBuffer(int budget) : base(new byte[budget], 0, budget, true, true)
                {
                    SetLength(0);
                }

                public override void Write(byte[] bytes, int offset, int count)
                {
                    if (count > Capacity - Position)
                        throw new LimitExceeded();
                    base.Write(bytes, offset, count);
                }

                public override void WriteByte(byte value)
                {
                    if (Position >= Capacity)
                        throw new LimitExceeded();
                    base.WriteByte(value);
                }
            }

            private static string Text(object value)
            {
                return value is DateTimeOffset ? ((DateTimeOffset)value).ToString("o", CultureInfo.InvariantCulture) :
                    Convert.ToString(value, CultureInfo.InvariantCulture);
            }

            private static void Attributes(XmlWriter writer, object[] fields)
            {
                for (int i = 0; i < fields.Length; i += 2)
                    if (fields[i + 1] != null)
                        writer.WriteAttributeString((string)fields[i], Text(fields[i + 1]));
            }

            private static void Row(XmlWriter writer, string kind, params object[] fields)
            {
                writer.WriteStartElement(kind);
                Attributes(writer, fields);
                writer.WriteEndElement();
            }

            private static string Digest(byte[] bytes, int length)
            {
                using (var hash = SHA256.Create())
                    return Convert.ToBase64String(hash.ComputeHash(bytes, 0, length));
            }

            // Only the broker holds the private principals. Bind, but do not emit, those labels.
            private static string Authority(string operation, string broker, string issuer, string reader,
                string intent, string audience)
            {
                var credentials = Utf8.GetBytes(String.Join("\0", operation, broker, issuer, reader, intent, audience, Role));
                try { return Digest(credentials, credentials.Length); }
                finally { Array.Clear(credentials, 0, credentials.Length); }
            }

            // ReadReport has already validated this private payload against the issued selection.
            internal static void VerifyPublication(XmlReader header, CatalogApproval original, string issuer,
                Guid request, string[] issued)
            {
                using (header)
                {
                    if (issued.Length != 5 || !header.Read() || header.Name != "Catalog" ||
                        header["Route"] != original.Route.ToString("D") || header["Request"] != request.ToString("D") ||
                        header["Profile"] != original.ProfileId || header["Revision"] != original.Revision.ToString("D") ||
                        header["Operation"] != issued[1] || header["Collection"] != issued[2] ||
                        header["Evaluation"] != issued[3] || header["CompletedAt"] != issued[4] ||
                        header["Authority"] != Authority(issued[1], original.Broker, issuer,
                            original.Reader, original.Intent, CatalogPublication.Audience))
                        throw Invalid();
                }
            }

            internal static RecordedReport Create(IssuedCatalog issued, int budget)
            {
                using (var buffer = new CaptureBuffer(budget))
                {
                    string authority = Encode(issued, buffer, null);
                    int length = checked((int)buffer.Length);
                    var bytes = buffer.GetBuffer();
                    string selection = Prefix(bytes, length) + IssuedPositions(issued, authority);
                    using (Open(bytes, length, selection)) { }
                    return new RecordedReport(issued, "Captured", bytes, length, selection);
                }
            }

            private static string Encode(IssuedCatalog issued, Stream output, DirectoryIndex index)
            {
                var answer = issued.Result;
                var plan = answer.Plan;
                var evidence = answer.Evidence;
                var summary = issued.Summary;
                string authority = Authority(issued.OperationId.ToString("D"), issued.BrokerSid,
                    issued.OperatorSid, issued.ReaderSid, issued.Intent, issued.Audience);
                var settings = new XmlWriterSettings { Encoding = Utf8, OmitXmlDeclaration = true,
                    NewLineHandling = NewLineHandling.Entitize, WriteEndDocumentOnClose = false };
                using (var writer = XmlWriter.Create(output, settings))
                {
                    writer.WriteStartElement("Catalog");
                    Attributes(writer, new object[] {
                        "Version", 1, "Route", summary.RouteId, "Request", summary.RequestId,
                        "Operation", issued.OperationId, "Authority", authority,
                        "Profile", plan.ProfileId, "Revision", issued.Revision, "Domain", plan.DomainId,
                        "Scope", plan.ScopeId, "ReaderView", plan.ReaderViewId,
                        "InventorySource", plan.InventorySourceId, "InventoryVersion", plan.InventoryVersion,
                        "LifecycleVersion", plan.LifecycleVersion, "Collection", evidence.CollectionId,
                        "CompletedAt", issued.CompletedAt, "SealedAt", evidence.SealedAt, "Evaluation", answer.EvaluationId, "EvaluatedAt", answer.EvaluatedAt,
                        "Status", answer.Status, "Coverage", summary.PopulationCoverage, "Families", plan.Families.Count,
                        "Checks", plan.ActiveChecks.Count, "Disabled", plan.DisabledChecks.Count,
                        "Pages", evidence.PagesAttempted, "Excluded", evidence.Excluded,
                        "Dependencies", evidence.Dependencies, "Repeated", evidence.DuplicateObservations,
                        "Blocked", summary.BlockedChecks, "Gaps", summary.DimensionGaps,
                        "Decisions", summary.Decisions, "Findings", summary.Findings, "Unknown", summary.Unknown,
                        "Diagnostics", summary.Diagnostics, "Exceptions", summary.ActiveExceptions
                    });
                    WriteCoverage(writer, answer);
                    WritePositions(writer, answer, index);
                    if (index != null) index.EndRows(writer);
                    writer.WriteEndElement();
                }
                if (index != null) index.Append();
                return authority;
            }

            private static void WriteCoverage(XmlWriter writer, CatalogResult answer)
            {
                var plan = answer.Plan;
                foreach (string family in plan.Families)
                {
                    var proof = answer.Evidence.Population[family];
                    var binding = plan.PopulationBindings[family];
                    var window = proof.Reference;
                    Row(writer, "Family", "Family", family, "State", answer.Evidence.FamilyStatus[family],
                        "Checks", plan.Rules[family].Count, "Reason", proof.Reason, "ApprovedSource", binding.SourceId,
                        "Authority", binding.AuthorityId, "Source", window == null ? null : window.Source,
                        "Cohort", window == null ? null : window.Cohort,
                        "ValidFrom", window == null ? (DateTimeOffset?)null : window.From,
                        "ValidUntil", window == null ? (DateTimeOffset?)null : window.Until,
                        "Admitted", proof.AdmittedRows, "Repeated", proof.RepeatedRows, "Conflicts", proof.IdentityConflicts,
                        "Unqualified", proof.UnqualifiedPositions, "Expected", proof.Expected, "Observed", proof.Observed,
                        "Matched", proof.Matched, "Missing", proof.Missing, "Unexpected", proof.Unexpected);
                }
                foreach (string check in plan.ActiveChecks)
                {
                    string blocked;
                    answer.BlockedChecks.TryGetValue(check, out blocked);
                    var owner = plan.CheckOwners[check];
                    Row(writer, "Check", "Family", owner.Family, "Check", check, "Rule", owner.Id,
                        "Version", CatalogLabels.Version, "Blocked", blocked);
                    CatalogPositionCoverage proof;
                    if (answer.PositionCoverage.TryGetValue(check, out proof))
                        Row(writer, "Proof", "Check", check, "Reason", proof.Reason, "Expected", proof.Expected,
                            "Observed", proof.Observed, "Matched", proof.Matched, "Missing", proof.Missing,
                            "Unexpected", proof.Unexpected, "Replayed", proof.Replayed);
                }
                foreach (string check in plan.DisabledChecks)
                {
                    var owner = plan.CheckOwners[check];
                    Row(writer, "Disabled", "Family", owner.Family, "Check", check, "Rule", owner.Id,
                        "Version", CatalogLabels.Version);
                }
            }

            private static void WritePositions(XmlWriter writer, CatalogResult answer, DirectoryIndex index)
            {
                int inventory = 0, gapId = 0, ordinal = 0, annotations = 0;
                foreach (var row in answer.Inventory())
                {
                    if (index != null) index.Mark(writer, row.Family, row.Subject);
                    Row(writer, "Inventory", "Index", ++inventory, "Family", row.Family, "Subject", row.Subject,
                        "Position", row.Position, "Evidence", row.EvidenceId, "Reason", row.Reason);
                }

                foreach (var gap in answer.DimensionGaps)
                {
                    if (index != null) index.Mark(writer, gap.Family, gap.SubjectId);
                    Row(writer, "Gap", "Index", ++gapId, "Family", gap.Family, "Subject", gap.SubjectId,
                        "Check", gap.CheckId, "Rule", gap.RuleId, "Expected", gap.ExpectedPositions,
                        "Observed", gap.ObservedPositions, "Missing", gap.MissingPositions);
                    foreach (var axis in gap.Context.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                        Row(writer, "Context", "Index", gapId, "Axis", axis.Key, "Value", axis.Value);
                }
                foreach (var decision in answer.Decisions)
                {
                    if (index != null) index.Mark(writer, decision.Family, decision.SubjectId);
                    Row(writer, "Decision", "Index", ++ordinal, "Family", decision.Family, "Subject", decision.SubjectId,
                        "Check", decision.CheckId, "Rule", decision.RuleId, "Version", decision.DefinitionVersion,
                        "Kind", decision.Kind, "Outcome", decision.Outcome, "Reason", decision.Reason,
                        "Severity", decision.Severity, "Evidence", decision.EvidenceId, "GuidanceDisclosure", "Withheld");
                    foreach (var axis in decision.Dimensions.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                        Row(writer, "Dimension", "Index", ordinal, "Axis", axis.Key, "Value", axis.Value);
                    var policy = decision.Policy;
                    if (policy != null)
                        Row(writer, "Policy", "Index", ordinal, "Id", policy.PolicyId, "Version", policy.Version,
                            "Basis", policy.Basis, "From", policy.ObservedFrom, "Through", policy.ObservedThrough,
                            "Collection", policy.CollectionId);
                    if (annotations < answer.ActiveExceptions.Count &&
                        Object.ReferenceEquals(answer.ActiveExceptions[annotations].Finding, decision))
                    {
                        var exception = answer.ActiveExceptions[annotations++];
                        Row(writer, "Exception", "Index", ordinal, "Approval", exception.ApprovalId,
                            "Expires", exception.ExpiresUtc, "Entry", exception.LifecycleEntryId,
                            "OwnerDisclosure", "Withheld", "ReasonDisclosure", "Withheld");
                    }
                }
                if (annotations != answer.ActiveExceptions.Count)
                    throw Invalid();
            }

            private static InvalidDataException Invalid()
            {
                return new InvalidDataException("The recorded catalog is invalid or incomplete.");
            }

            internal static XmlReader Reader(byte[] bytes, int length)
            {
                return Reader(new MemoryStream(bytes, 0, length, false), length);
            }

            private static XmlReader Reader(Stream input, long length)
            {
                return XmlReader.Create(input, new XmlReaderSettings {
                    CloseInput = true, DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
                    MaxCharactersInDocument = length
                });
            }

            private static string Prefix(byte[] bytes, int length)
            {
                return "Catalog1:" + Text(length) + ":" + Digest(bytes, length) + ":";
            }

            internal static XmlReader Open(byte[] bytes, int length, string selection)
            {
                if (selection == null || selection.Length > 128)
                    throw Invalid();
                var prefix = Prefix(bytes, length);
                if (!selection.StartsWith(prefix, StringComparison.Ordinal))
                    throw Invalid();
                try
                {
                    if (selection != prefix + DecodedPositions(Reader(bytes, length)))
                        throw new InvalidDataException("The recorded catalog position sequence changed.");
                }
                catch (XmlException) { throw Invalid(); }
                // Validate and inspect the same immutable bytes. No clock or evaluator at read time.
                return Reader(bytes, length);
            }

            private sealed class PositionDigest : IDisposable
            {
                private readonly SHA256 hash = SHA256.Create();
                private readonly CryptoStream stream;
                private readonly BinaryWriter writer;

                internal PositionDigest()
                {
                    stream = new CryptoStream(Stream.Null, hash, CryptoStreamMode.Write);
                    writer = new BinaryWriter(stream, Utf8);
                }

                internal void Add(string kind, params object[] fields)
                {
                    writer.Write(kind);
                    writer.Write(fields.Length);
                    foreach (var field in fields)
                    {
                        writer.Write(field != null);
                        if (field != null)
                            writer.Write(Text(field));
                    }
                }

                internal string Finish()
                {
                    writer.Flush();
                    stream.FlushFinalBlock();
                    return Convert.ToBase64String(hash.Hash);
                }

                public void Dispose()
                {
                    try { writer.Dispose(); }
                    finally { hash.Dispose(); }
                }
            }

            // Compute the independent position commitment from the final evaluation, never from XML.
            private static string IssuedPositions(IssuedCatalog issued, string authority)
            {
                using (var keys = new PositionDigest())
                {
                    var answer = issued.Result;
                    var plan = answer.Plan;
                    keys.Add("Catalog", issued.Summary.RouteId, issued.Summary.RequestId, issued.OperationId, authority,
                        plan.ProfileId, issued.Revision, plan.ScopeId, plan.ReaderViewId,
                        answer.Evidence.CollectionId, answer.EvaluationId, issued.CompletedAt);
                    foreach (string family in plan.Families)
                        keys.Add("Family", family);
                    foreach (string check in plan.ActiveChecks)
                    {
                        var owner = plan.CheckOwners[check];
                        keys.Add("Check", owner.Family, check, owner.Id, CatalogLabels.Version);
                        if (answer.PositionCoverage.ContainsKey(check))
                            keys.Add("Proof", check);
                    }
                    foreach (string check in plan.DisabledChecks)
                    {
                        var owner = plan.CheckOwners[check];
                        keys.Add("Disabled", owner.Family, check, owner.Id, CatalogLabels.Version);
                    }
                    int index = 0;
                    foreach (var row in answer.Inventory())
                        keys.Add("Inventory", ++index, row.Family, row.Subject, row.Position, row.EvidenceId, row.Reason);
                    for (int i = 0; i < answer.DimensionGaps.Count; i++)
                    {
                        var gap = answer.DimensionGaps[i];
                        keys.Add("Gap", i + 1, gap.Family, gap.SubjectId, gap.CheckId, gap.RuleId);
                        foreach (var axis in gap.Context.OrderBy(item => item.Key, StringComparer.Ordinal))
                            keys.Add("Context", i + 1, axis.Key, axis.Value);
                    }
                    int annotation = 0;
                    for (int i = 0; i < answer.Decisions.Count; i++)
                    {
                        var decision = answer.Decisions[i];
                        keys.Add("Decision", i + 1, decision.Family, decision.SubjectId, decision.CheckId,
                            decision.RuleId, decision.DefinitionVersion);
                        foreach (var axis in decision.Dimensions.OrderBy(item => item.Key, StringComparer.Ordinal))
                            keys.Add("Dimension", i + 1, axis.Key, axis.Value);
                        if (decision.Policy != null)
                            keys.Add("Policy", i + 1, decision.Policy.PolicyId, decision.Policy.Version, decision.Policy.CollectionId);
                        if (annotation < answer.ActiveExceptions.Count &&
                            Object.ReferenceEquals(answer.ActiveExceptions[annotation].Finding, decision))
                            keys.Add("Exception", i + 1, answer.ActiveExceptions[annotation++].ApprovalId);
                    }
                    if (annotation != answer.ActiveExceptions.Count)
                        throw Invalid();
                    return keys.Finish();
                }
            }

            private static string DecodedPositions(XmlReader xml)
            {
                using (xml)
                using (var keys = new PositionDigest())
                {
                    if (!xml.Read() || xml.Name != "Catalog" || xml["Version"] != "1")
                        throw Invalid();
                    keys.Add("Catalog", xml["Route"], xml["Request"], xml["Operation"], xml["Authority"],
                        xml["Profile"], xml["Revision"], xml["Scope"], xml["ReaderView"], xml["Collection"],
                        xml["Evaluation"], xml["CompletedAt"]);
                    var declarations = new[] { "Family", "Check", "Disabled", "Decision", "Exception", "Gap" };
                    var totals = new[] { xml["Families"], xml["Checks"], xml["Disabled"], xml["Decisions"],
                        xml["Exceptions"], xml["Gaps"] };
                    var counts = new int[totals.Length];
                    bool finding = false;
                    while (xml.Read() && xml.NodeType != XmlNodeType.EndElement)
                    {
                        if (xml.Depth != 1 || !xml.IsEmptyElement || xml.AttributeCount > 32)
                            throw Invalid();
                        string kind = xml.Name;
                        int slot = Array.IndexOf(declarations, kind);
                        if (slot >= 0)
                            counts[slot]++;
                        switch (kind)
                        {
                            case "Family": keys.Add(kind, xml["Family"]); break;
                            case "Check":
                            case "Disabled": keys.Add(kind, xml["Family"], xml["Check"], xml["Rule"], xml["Version"]); break;
                            case "Proof": keys.Add(kind, xml["Check"]); break;
                            case "Inventory":
                                keys.Add(kind, xml["Index"], xml["Family"], xml["Subject"], xml["Position"],
                                    xml["Evidence"], xml["Reason"]);
                                break;
                            case "Gap":
                                keys.Add(kind, xml["Index"], xml["Family"], xml["Subject"], xml["Check"], xml["Rule"]);
                                break;
                            case "Context":
                            case "Dimension": keys.Add(kind, xml["Index"], xml["Axis"], xml["Value"]); break;
                            case "Decision":
                                finding = xml["Outcome"] == "Finding";
                                keys.Add(kind, xml["Index"], xml["Family"], xml["Subject"], xml["Check"],
                                    xml["Rule"], xml["Version"]);
                                break;
                            case "Policy": keys.Add(kind, xml["Index"], xml["Id"], xml["Version"], xml["Collection"]); break;
                            case "Exception":
                                if (!finding) throw Invalid();
                                finding = false;
                                keys.Add(kind, xml["Index"], xml["Approval"]);
                                break;
                            default: throw Invalid();
                        }
                    }
                    if (xml.NodeType != XmlNodeType.EndElement || xml.Read())
                        throw Invalid();
                    for (int i = 0; i < counts.Length; i++)
                        if (Text(counts[i]) != totals[i])
                            throw Invalid();
                    return keys.Finish();
                }
            }
        }
    }

    public sealed partial class ScanCoordinator
    {
        private CheckpointProfile reportStore;
        private CatalogApproval reportApproval;
        private string reportCustody;
        private Guid reportPartition;
        private long hostBudget, profileBudget;
        private int reportRetentionDays;
        private Func<DateTimeOffset> reportClock = () => DateTimeOffset.UtcNow;
        private readonly SemaphoreSlim reportWake = new SemaphoreSlim(0, 1);
        private int completedReportSweeps;

        // Trusted host provisioning only. The interactive client never supplies a path or a partition.
        public static string InspectReportStore(CheckpointProfile store)
        {
            if (store == null)
                throw new ArgumentNullException("store");
            using (var directory = store.Open())
            {
                if (String.Equals(directory.Root, StoragePath, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Keep the report store separate from the host journal.");
                return Convert.ToBase64String(CheckpointStore.HashCustody(directory));
            }
        }

        public void EnableReportStore(CheckpointProfile store, string approvedCustody, Guid partition,
            CatalogApproval approval, long hostBytes, long profileBytes)
        {
            EnableReportStore(store, approvedCustody, partition, approval, hostBytes, profileBytes, 30);
        }

        public void EnableReportStore(CheckpointProfile store, string approvedCustody, Guid partition,
            CatalogApproval approval, long hostBytes, long profileBytes, int retentionDays)
        {
            if (approval == null || partition == Guid.Empty || hostBytes < 1 ||
                retentionDays < 1 || retentionDays > (DateTimeOffset.MaxValue - DateTimeOffset.UtcNow).Days ||
                profileBytes < 1 || profileBytes > hostBytes || String.IsNullOrEmpty(approvedCustody) ||
                InspectReportStore(store) != approvedCustody)
                throw new ArgumentException("Approve a private report store, profile and capacity.");
            using (var directory = store.Open())
            {
                if (directory.OwnerSid != approval.Broker)
                    throw new UnauthorizedAccessException();
            }
            lock (gate)
            {
                if (closing || server != null || reportStore != null || sharedRoute == null ||
                    approval.Route != sharedRoute.Id || approval.Revision != operatorRevision ||
                    approval.Reader != sharedRoute.ReaderSid || approval.ProfileId != sharedRoute.PilotPlan.ProfileId ||
                    approval.Intent != Convert.ToBase64String(sharedRoute.Intent))
                    throw new InvalidOperationException("Select the approved shared profile before listening.");
                reportCustody = approvedCustody;
                reportPartition = partition;
                reportApproval = approval;
                hostBudget = hostBytes;
                profileBudget = profileBytes;
                reportRetentionDays = retentionDays;
                reportStore = store;
            }
        }

        private bool CanSaveReport(Guid route, string caller)
        {
            return reportStore != null && !closing && !faulted && CurrentEdition &&
                reportApproval.Route == route && reportApproval.Broker == brokerSid &&
                Approved(sharedRoute, caller, "SaveOffer");
        }

        private bool PermitReport(CatalogPublication operation, string purpose, string selection)
        {
            return !closing && !faulted && Object.ReferenceEquals(operation.Original, reportApproval) &&
                operation.Partition == reportPartition && operation.Custody == reportCustody &&
                CurrentEdition && Approved(sharedRoute, operation.OperatorSid, "Save" + purpose) &&
                !closing && !faulted && CurrentEdition;
        }

        private CatalogPublication BindReport(string caller, Guid request, Guid attempt)
        {
            return new CatalogPublication(reportStore, reportCustody, reportPartition, reportApproval, caller,
                request, attempt, hostBudget, profileBudget, PermitReport) { RetentionDays = reportRetentionDays };
        }

        // Recovery is a broker duty. Revoking a starter or draining a revision must not strand a
        // settled claim. This authority cannot issue, publish or disclose a report.
        private bool PermitRecovery(CatalogPublication operation, string purpose, string selection)
        {
            return (purpose == "Reconcile" || purpose == "Release" || purpose == "Retention") && !closing && !faulted &&
                operation.Custody == reportCustody && operation.Partition == reportPartition &&
                operation.Original.Broker == brokerSid && operation.Original.Route == reportApproval.Route &&
                operation.Original.ProfileId == reportApproval.ProfileId;
        }

        private bool SelectReport(ForegroundSession session, Route route, CoordinatorRequest request)
        {
            if (route != sharedRoute || request.Id != session.RequestId || !CanSaveReport(route.Id, request.OperatorSid))
                return false;
            var publication = BindReport(request.OperatorSid, request.Id, Guid.NewGuid());
            try
            {
                publication.Select();
                session.Publication = publication;
                return true;
            }
            catch (Exception error)
            {
                if (!IsJournalFailure(error) && !(error is InvalidOperationException))
                    throw;
                return false;
            }
        }

        private void FinishReport(ForegroundSession session, RecordedReport recording, IssuedCatalog issued)
        {
            if (session.Publication == null)
                return;
            // A Save owns its streamed representation. Never retain it as an in-memory capture.
            if (recording != null && recording.Status == "CaptureLimitExceeded")
            {
                try { recording = RecordedReport.CreateIndexed(issued, profileBudget); }
                catch (Exception) { recording = new RecordedReport(issued, "CaptureFailed"); }
            }
            try
            {
                session.SaveOutcome = recording != null && recording.Status == "Captured"
                    ? session.Publication.Publish(recording) : session.Publication.NoReport(recording == null);
            }
            catch (Exception)
            {
                // A rename or a receipt may already have committed. Leave recovery to exact readback.
                session.SaveOutcome = "Unresolved";
            }
        }

        // Only the trusted broker can reconcile. Reading a receipt grants no access to its report.
        public string ReconcileReport(Guid request)
        {
            if (request == Guid.Empty || reportStore == null || brokerSid != reportApproval.Broker || closing || faulted)
                throw new InvalidOperationException("Select a report request on its registered broker.");
            var operation = RecoverReport(request, PermitRecovery);
            if (operation == null)
                return "Unresolved/Unverified";
            string visible;
            var outcome = operation.Reconcile(true, out visible);
            if (outcome == "Published" && visible == "OriginalBytes")
                RepairReportSettlement(operation);
            return outcome + "/" + visible;
        }

        // A crash after the terminal journal write can leave a published report without its ticket.
        // Restore it only while the exact completed request is still independently provable.
        private void RepairReportSettlement(CatalogPublication saved, bool retiringBatch = false)
        {
            try
            {
                var log = journal;
                if (log == null || closing || faulted || log.Outstanding != null || (Retiring && !retiringBatch))
                    return;
                var completed = log.FindCompleted(saved.Request);
                if (completed == null || completed.Skipped || !completed.Progress.Settled ||
                    !completed.Request.Matches(new CoordinatorRequest(saved.Request, saved.Original.Route,
                        saved.OperatorSid, Convert.FromBase64String(saved.Original.Intent))))
                    return;
                if (!closing && !faulted && log == journal && log.Outstanding == null && (!Retiring || retiringBatch))
                    saved.ConfirmSettlement();
            }
            catch (Exception error)
            {
                if (!RetentionUnavailable(error))
                    throw;
            }
        }

        private CatalogPublication RecoverReport(Guid request, Func<CatalogPublication, string, string, bool> permit)
        {
            string issuer;
            Guid attempt;
            var selected = CatalogPublication.RecoverChoice(reportStore, reportCustody, reportPartition, request,
                out issuer, out attempt);
            var original = reportApproval;
            if (selected != original.Intent &&
                (profileHistory == null || !profileHistory.TryPrior(Convert.FromBase64String(selected), out original)))
                return null;
            return new CatalogPublication(reportStore, reportCustody, reportPartition, original,
                issuer, request, attempt, hostBudget, profileBudget, permit);
        }

        // Only after journal.Complete returns. A published file alone cannot establish settlement.
        private void ConfirmReportSettlement(ForegroundSession session)
        {
            try
            {
                var issued = session.Publication;
                var saved = RecoverReport(issued.Request, PermitRecovery);
                if (saved != null && saved.Attempt == issued.Attempt && saved.OperatorSid == issued.OperatorSid)
                    saved.ConfirmSettlement();
            }
            catch (Exception e)
            {
                if (!RetentionUnavailable(e))
                    throw;
                // Keep the original Save outcome. Missing retirement proof always preserves the payload.
            }
        }

        internal static bool RetentionUnavailable(Exception e)
        {
            return IsJournalFailure(e) || e is InvalidOperationException || e is FormatException || e is ArgumentException;
        }

        // One coalesced retry after an expired reader lets go, and a periodic pass on idle hosts.
        private void WakeReportMaintenance()
        {
            if (closing)
                return;
            try { reportWake.Release(); }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
        }

        private async Task MaintainReports()
        {
            var token = stopping.Token;
            while (!token.IsCancellationRequested)
            {
                try { await reportWake.WaitAsync(TimeSpan.FromHours(1), token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                SweepExpiredReports();
                Interlocked.Increment(ref completedReportSweeps);
            }
        }

        private bool MaintenanceAllowed()
        {
            if (!Monitor.TryEnter(gate))
                return false;
            try { return !closing && !faulted && activeWork == null && !Retiring && CurrentEdition; }
            finally { Monitor.Exit(gate); }
        }

        private void RestoreSettlement(Guid request, bool retiringBatch)
        {
            var operation = RecoverReport(request, PermitRecovery);
            if (operation != null)
                RepairReportSettlement(operation, retiringBatch);
        }

        // Broker maintenance only. Never run under the admission, status or cancellation locks.
        internal void SweepExpiredReports()
        {
            MaintainReportStore(false);
        }

        private void MaintainReportStore(bool retiringBatch)
        {
            if (reportStore == null || reportApproval.Broker != brokerSid || journal == null)
                return;
            try
            {
                // At turnover the journal belongs to this task. Repair missing tickets before
                // discarding their independent terminal receipts, without expiring reports here.
                CatalogPublication.Sweep(reportStore, reportCustody, reportPartition, reportApproval,
                    reportClock, () => retiringBatch ? !closing && !faulted && CurrentEdition : MaintenanceAllowed(),
                    id => RestoreSettlement(id, retiringBatch), retiringBatch);
            }
            catch (Exception e)
            {
                if (!RetentionUnavailable(e))
                    throw;
            }
        }

        // The publisher stays in the authenticated choice. Only the connected peer receives a grant.
        private bool MayReadReport(string caller, CatalogApproval original, string purpose,
            CancellationToken busyDeadline = default(CancellationToken))
        {
            var prior = Object.ReferenceEquals(reportApproval, original) ? null : original;
            return !closing && !faulted && CurrentEdition && original.Broker == brokerSid &&
                original.ProfileId == reportApproval.ProfileId && original.Route == sharedRoute.Id &&
                original.Reader == sharedRoute.ReaderSid && Approved(sharedRoute, caller, purpose, prior, busyDeadline) &&
                !closing && !faulted && CurrentEdition;
        }

        private SavedCatalog OpenSavedCatalog(Guid route, Guid request, string caller)
        {
            return OpenReportSelection(route, request, caller, null, null);
        }

        private SavedCatalog OpenReportSelection(Guid route, Guid request, string caller, string family, string subject)
        {
            if (request == Guid.Empty || reportStore == null || route != reportApproval.Route ||
                !MayReadReport(caller, reportApproval, "ReportLookup"))
                throw new UnauthorizedAccessException();
            var operation = RecoverReport(request, (selected, purpose, selection) =>
                purpose == "ReportRead" && MayReadReport(caller, selected.Original, purpose));
            if (operation == null)
                throw new UnauthorizedAccessException();
            return operation.OpenPublished(() => MayReadReport(caller, operation.Original, "ReportDisclose"),
                reportClock, WakeReportMaintenance, family, subject);
        }

        internal sealed class SavedCatalog : IDisposable
        {
            private readonly FileStream pin;
            private readonly Func<bool> permitted;
            private readonly Action afterClose;
            private readonly byte[] bytes;
            internal readonly XmlReader Reader;

            internal SavedCatalog(FileStream pin, XmlReader reader, Func<bool> permitted, byte[] bytes, Action afterClose)
            {
                this.pin = pin;
                this.afterClose = afterClose;
                Reader = reader;
                this.permitted = permitted;
                this.bytes = bytes;
            }

            internal void RequireDisclosure()
            {
                if (!pin.CanRead || !permitted())
                    throw new UnauthorizedAccessException();
            }

            public void Dispose()
            {
                try { Reader.Dispose(); }
                finally
                {
                    if (bytes != null) Array.Clear(bytes, 0, bytes.Length);
                    pin.Dispose();
                    afterClose();
                }
            }
        }
    }

    // Internal broker component. Store selection, grants and issued bytes never come from a pipe client.
    internal sealed class CatalogPublication
    {
        internal const string Audience = "BrokerMediated/DirectOperators/S-1-5-32-544";
        private const int MetadataLimit = 4096;
        private const string Outstanding = "catalog-publication.active";
        private readonly CheckpointProfile store;
        private readonly Func<CatalogPublication, string, string, bool> approve;
        private readonly string prefix, stageName, destination;
        private readonly byte[] choice;
        internal readonly string Custody, OperatorSid;
        private readonly long hostBytes, profileBytes;
        internal readonly CatalogApproval Original;
        internal readonly Guid Partition, Request, Attempt;
        internal int RetentionDays = 30;

        internal CatalogPublication(CheckpointProfile store, string custody, Guid partition, CatalogApproval original,
            string operatorSid, Guid request, Guid attempt, long hostLimit, long profileLimit,
            Func<CatalogPublication, string, string, bool> approve)
        {
            if (store == null || String.IsNullOrWhiteSpace(custody) || partition == Guid.Empty ||
                original == null || String.IsNullOrWhiteSpace(original.ProfileId) ||
                String.IsNullOrWhiteSpace(operatorSid) || request == Guid.Empty || attempt == Guid.Empty ||
                hostLimit < 1 || profileLimit < 1 || profileLimit > hostLimit || approve == null)
                throw new ArgumentException("Supply the approved host, profile, request and Save choice.");

            this.store = store;
            this.approve = approve;
            Custody = custody;
            Original = original;
            OperatorSid = operatorSid;
            Partition = partition;
            Request = request;
            Attempt = attempt;
            hostBytes = hostLimit;
            profileBytes = profileLimit;
            prefix = Key(partition, request);
            stageName = prefix + "-" + attempt.ToString("N") + ".stage";
            destination = prefix + ".catalog";
            choice = Encode("Choice", Custody, Partition.ToString("D"), Original.ProfileId,
                Original.Route.ToString("D"), Original.Revision.ToString("D"), Original.Intent,
                Original.Broker, OperatorSid, Original.Reader, Request.ToString("D"), Attempt.ToString("D"),
                ScanCoordinator.RecordedReport.Role, Audience, stageName, destination);
        }

        private static string Key(Guid partition, Guid request)
        {
            return "report-" + partition.ToString("N") + "-" + request.ToString("N");
        }

        private static string[] ReadChoice(byte[] saved, string custody, Guid partition, Guid request,
            out Guid attempt)
        {
            var fields = Fields(saved, "Choice", custody, 16);
            string key = Key(partition, request);
            if (fields[0] != partition.ToString("D") || fields[8] != request.ToString("D") ||
                !Guid.TryParseExact(fields[9], "D", out attempt) || attempt == Guid.Empty ||
                fields[9] != attempt.ToString("D") || fields[10] != ScanCoordinator.RecordedReport.Role ||
                fields[11] != Audience || fields[12] != key + "-" + attempt.ToString("N") + ".stage" ||
                fields[13] != key + ".catalog")
                throw new InvalidDataException("The report choice has changed.");
            return fields;
        }

        // Recover only the selectors for this exact choice. Reconcile separately authenticates
        // the entire choice against the reapproved host, profile, role, issuer and revision.
        internal static string RecoverChoice(CheckpointProfile store, string custody, Guid partition,
            Guid request, out string caller, out Guid attempt)
        {
            using (var directory = store.Open())
            {
                if (Convert.ToBase64String(CheckpointStore.HashCustody(directory)) != custody)
                    throw new UnauthorizedAccessException();
                var saved = Read(directory, Key(partition, request) + ".choice");
                if (saved == null)
                    throw new InvalidOperationException("The selected report choice is unavailable.");
                var fields = ReadChoice(saved, custody, partition, request, out attempt);
                caller = fields[6];
                return fields[4];
            }
        }

        // All broker publications use this same lease. Quotas charge saved catalog bytes across revisions,
        // separately from the space needed to keep recovery metadata when a scan cannot be saved.
        private bool HasCapacity(CheckpointDirectory directory, long length)
        {
            long host = hostBytes, profile = profileBytes;
            string family = "report-" + Partition.ToString("N") + "-";
            foreach (string path in Directory.EnumerateFiles(directory.Root, "*.catalog"))
            {
                string name = Path.GetFileName(path);
                using (var input = directory.OpenChild(name, FileMode.Open, FileAccess.Read))
                {
                    host -= input.Length;
                    if (name.StartsWith(family, StringComparison.OrdinalIgnoreCase))
                        profile -= input.Length;
                    if (host < length || profile < length)
                        return false;
                }
            }
            return length <= host && length <= profile;
        }

        // Before dispatch. This record cannot authorize an unrequested save on another scan.
        internal void Select()
        {
            using (var directory = store.Open())
            {
                Require(directory, "Select", null);
                using (var lease = directory.TryAcquireScanLease())
                {
                    if (lease == null || Read(directory, Outstanding) != null || Read(directory, prefix + ".choice") != null ||
                        Read(directory, prefix + ".settled") != null || Read(directory, prefix + ".retiring") != null)
                        throw new InvalidOperationException("Resolve the existing report request first.");
                    Require(directory, "Select", null);
                    Confirm(directory, prefix + ".choice", choice);
                }
            }
        }

        // A settled cancellation or capture refusal is different from interruption before intent.
        internal string NoReport(bool withheld)
        {
            using (var directory = store.Open())
            using (var lease = directory.TryAcquireScanLease(false))
            {
                if (lease == null)
                    throw new InvalidOperationException("The report store is occupied.");
                Require(directory, "NoReport", null);
                Match(Read(directory, prefix + ".choice"), choice);
                if (Read(directory, Outstanding) != null || Read(directory, prefix + ".intent") != null)
                    throw new InvalidOperationException("Reconcile the existing intent.");
                string outcome = withheld ? "Withheld" : "Failed";
                Confirm(directory, prefix + ".failed", Encode("NoReport", Digest(choice), outcome));
                return outcome;
            }
        }

        // Only the broker's exact recording supplies both the issued selection and the payload.
        // A failed or interrupted call requires explicit reconciliation, never automatic re-entry.
        internal string Publish(ScanCoordinator.RecordedReport issued)
        {
            if (issued == null || issued.Status != "Captured" || issued.Audience != Audience || issued.RequestId != Request ||
                issued.RouteId != Original.Route || issued.Revision != Original.Revision ||
                issued.OperatorSid != OperatorSid || issued.BrokerSid != Original.Broker ||
                issued.ReaderSid != Original.Reader || issued.Intent != Original.Intent ||
                issued.ProfileId != Original.ProfileId || issued.CompletedAt == default(DateTimeOffset) ||
                issued.OperationId == Guid.Empty || issued.CollectionId == Guid.Empty || issued.EvaluationId == Guid.Empty)
                throw new InvalidDataException("The selected scan and the issued answer differ.");

            string selection = issued.Selection;
            var content = new Content(selection);
            byte[] intent = Encode("Intent", Digest(choice), selection, issued.OperationId.ToString("D"),
                issued.CollectionId.ToString("D"), issued.EvaluationId.ToString("D"),
                issued.CompletedAt.ToString("o", CultureInfo.InvariantCulture),
                RetentionDays.ToString(CultureInfo.InvariantCulture));
            using (var directory = store.Open())
            {
                Require(directory, "Reserve", selection);
                using (var lease = directory.TryAcquireScanLease(false))
                {
                    if (lease == null)
                        throw new InvalidOperationException("The report store is occupied.");
                    Match(Read(directory, prefix + ".choice"), choice);
                    if (Read(directory, Outstanding) != null || Read(directory, prefix + ".intent") != null ||
                        Read(directory, prefix + ".failed") != null)
                        throw new InvalidOperationException("A report attempt needs reconciliation.");
                    if (!HasCapacity(directory, content.Length))
                    {
                        Confirm(directory, prefix + ".failed", Encode("NoReport", Digest(choice), "Failed"));
                        return "Failed";
                    }

                    // Confirm both the exact attempt and its exclusive stage reservation before creating a file.
                    Require(directory, "Reserve", selection);
                    Confirm(directory, prefix + ".intent", intent);
                    Confirm(directory, Outstanding, intent);
                    Require(directory, "Stage", selection);
                    using (var stage = directory.OpenChild(stageName, FileMode.CreateNew, FileAccess.ReadWrite))
                    {
                        string identity = directory.GetProtectedChildIdentity(stage, stageName);
                        byte[] owned = Encode("Owned", Digest(intent), identity);
                        Confirm(directory, prefix + ".owned", owned);
                        Require(directory, "Write", selection);
                        if (directory.GetProtectedChildIdentity(stage, stageName) != identity)
                            throw new IOException("Lost the protected report stage.");
                        issued.WriteTo(stage);
                        stage.Flush(true);
                        if (!content.Matches(stage))
                            throw new InvalidDataException("The protected report differs from the issued answer.");

                        // An exception from the rename leaves attribution unresolved. Never remove by name.
                        Require(directory, "Prepare", selection);
                        byte[] ready = Encode("Prepared", Digest(owned), destination);
                        Confirm(directory, prefix + ".prepared", ready);
                        Match(Read(directory, Outstanding), intent);
                        Require(directory, "Publish", selection);
                        string outcome;
                        // Pin ownership through final approval, create-only rename and durable outcome.
                        using (Pin(directory, prefix + ".choice", choice))
                        using (Pin(directory, prefix + ".intent", intent))
                        using (Pin(directory, prefix + ".owned", owned))
                        using (Pin(directory, prefix + ".prepared", ready))
                        using (Pin(directory, Outstanding, intent))
                        {
                            Require(directory, "Commit", selection);
                            if (directory.GetProtectedChildIdentity(stage, stageName) != identity ||
                                !content.Matches(stage) || !HasCapacity(directory, content.Length))
                                throw new InvalidDataException("Report staging or capacity changed.");
                            if (directory.CommitChild(stage, destination))
                            {
                                if (directory.GetProtectedChildIdentity(stage, destination) != identity || !content.Matches(stage))
                                    throw new IOException("The publication could not be attributed.");
                                outcome = "Published";
                            }
                            else
                            {
                                directory.DiscardChild(stage);
                                outcome = "Conflict";
                            }
                            Require(directory, "Settle", selection);
                            Confirm(directory, prefix + ".done", Encode("Done", Digest(ready), outcome));
                        }
                        Require(directory, "Release", selection);
                        Release(directory, intent);
                        return outcome;
                    }
                }
            }
        }

        // Called only for an authenticated refusal under the store lease. The active file
        // repeats the protected Intent, even if its request-local copy has since been lost.
        private static bool ReservationAllowsRefusal(CheckpointDirectory directory, string refusedChoice)
        {
            try
            {
                var active = Read(directory, Outstanding);
                if (active == null)
                    return true;

                string bound;
                using (var reader = new BinaryReader(new MemoryStream(active, false), new UTF8Encoding(false, true)))
                {
                    if (reader.ReadString() != "ADAnalyzer.CatalogPublication.1" || reader.ReadString() != "Intent")
                        return false;
                    bound = reader.ReadString();
                }
                if (bound == refusedChoice)
                    return false;
                byte[] digest = Convert.FromBase64String(bound);
                if (digest.Length != 32 || Convert.ToBase64String(digest) != bound)
                    return false;

                // Use the existing bounded decoder for both generations. A different
                // digest on a truncated or malformed reservation proves nothing.
                var issued = new Content(Fields(active, "Intent", bound, 7)).Issued;
                for (int i = 1; i <= 3; ++i)
                {
                    Guid id;
                    if (!Guid.TryParseExact(issued[i], "D", out id) || id == Guid.Empty)
                        return false;
                }
                DateTimeOffset completed;
                return DateTimeOffset.TryParseExact(issued[4], "o", CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out completed) && completed.Offset == TimeSpan.Zero &&
                    completed != default(DateTimeOffset);
            }
            catch (Exception error)
            {
                if (!(error is InvalidDataException || error is IOException ||
                    error is FormatException || error is ArgumentException || error is CryptographicException))
                    throw;
                return false;
            }
        }

        // Authenticate the same receipt chain for read-only inspection and explicit recovery.
        // An identity is usable only after the exact stage reached the prepared state.
        private string ReadOutcome(CheckpointDirectory directory, string purpose,
            out byte[] intent, out Content content, out string identity)
        {
            content = null;
            identity = null;
            Match(Read(directory, prefix + ".choice"), choice);
            intent = Read(directory, prefix + ".intent");
            byte[] failed = Read(directory, prefix + ".failed");
            if (intent == null)
            {
                if (Read(directory, prefix + ".owned") != null || Read(directory, prefix + ".prepared") != null ||
                    Read(directory, prefix + ".done") != null || Read(directory, prefix + ".settled") != null ||
                    Read(directory, prefix + ".retiring") != null)
                    return "Unresolved";
                if (failed == null)
                    return Read(directory, Outstanding) == null ? "NoConfirmedIntent" : "Unresolved";

                string binding = Digest(choice);
                string reason = Fields(failed, "NoReport", binding, 3)[0];
                if (reason != "Failed" && reason != "Withheld")
                    throw new InvalidDataException("Unexpected terminal report reason.");
                return ReservationAllowsRefusal(directory, binding) ? reason : "Unresolved";
            }
            if (failed != null)
                return "Unresolved";
            content = new Content(Fields(intent, "Intent", Digest(choice), 7));
            Require(directory, purpose, content.Selection);
            byte[] owned = Read(directory, prefix + ".owned");
            if (owned == null)
                return "Unresolved";
            string owner = Fields(owned, "Owned", Digest(intent), 3)[0];
            byte[] ready = Read(directory, prefix + ".prepared");
            if (ready == null)
                return "Unresolved";
            Match(ready, Encode("Prepared", Digest(owned), destination));
            identity = owner;
            byte[] done = Read(directory, prefix + ".done");
            string outcome = "Unresolved";
            if (done != null)
            {
                outcome = Fields(done, "Done", Digest(ready), 3)[0];
                if (outcome != "Published" && outcome != "Conflict")
                    throw new InvalidDataException("Unexpected report outcome.");
            }
            return outcome;
        }

        // Restart needs only the exact host approval, saved choice and original attempt. No source or rescan.
        // An attributable outcome and the current state of its file are deliberately separate.
        internal string Reconcile(bool releaseSettledClaim, out string visibility)
        {
            visibility = "Unverified";
            using (var directory = store.Open())
            {
                Require(directory, "Reconcile", null);
                using (var lease = directory.TryAcquireScanLease(false))
                {
                    if (lease == null)
                        throw new InvalidOperationException("The report store is occupied.");
                    byte[] intent;
                    Content content;
                    string identity;
                    string outcome = ReadOutcome(directory, "Reconcile", out intent, out content, out identity);
                    if (identity == null)
                        return outcome;
                    using (var file = CheckpointStore.OpenExisting(directory, destination))
                    {
                        if (file == null)
                            visibility = "Missing";
                        else if (directory.GetProtectedChildIdentity(file, destination) != identity)
                            visibility = "OtherFile";
                        else
                            visibility = content.Matches(file) ? "OriginalBytes" : "Changed";
                    }
                    Require(directory, "Reconcile", content.Selection);
                    if (releaseSettledClaim && (outcome == "Published" || outcome == "Conflict"))
                    {
                        byte[] active = Read(directory, Outstanding);
                        if (active != null && active.SequenceEqual(intent))
                        {
                            Require(directory, "Release", content.Selection);
                            Release(directory, intent);
                        }
                    }
                    return outcome;
                }
            }
        }

        private static string PartitionBinding(string custody, string key, CatalogApproval approval)
        {
            return Digest(Encode("ReportPartition", custody, key, approval.Broker,
                approval.ProfileId, approval.Route.ToString("D")));
        }

        // The ticket must still identify the same receipt chain when a restart finds
        // only the retirement claim. Derive the last three digests on both paths.
        private static byte[] SettlementTicket(string binding, DateTimeOffset due, string selection,
            string identity, Guid attempt, string choiceDigest, string intentDigest, string destination)
        {
            string owned = Digest(Encode("Owned", intentDigest, identity));
            string prepared = Digest(Encode("Prepared", owned, destination));
            return Encode("Settled", binding, due.ToString("o", CultureInfo.InvariantCulture), selection,
                identity, attempt.ToString("N"), choiceDigest, intentDigest, owned, prepared,
                Digest(Encode("Done", prepared, "Published")));
        }

        // This ticket survives request-batch turnover. Each digest binds the receipt for this
        // exact publication, including its original edition and attempt, even after partial removal.
        internal void ConfirmSettlement()
        {
            using (var directory = store.Open())
            using (var lease = directory.TryAcquireScanLease(false))
            {
                if (lease == null || Read(directory, Outstanding) != null)
                    return;
                byte[] intent;
                Content content;
                string identity;
                if (ReadOutcome(directory, "Retention", out intent, out content, out identity) != "Published" ||
                    !content.Expires.HasValue || Read(directory, prefix + ".retiring") != null)
                    return;
                var ticket = SettlementTicket(PartitionBinding(Custody, prefix, Original), content.Expires.Value,
                    content.Selection, identity, Attempt, Digest(choice), Digest(intent), destination);
                Require(directory, "Retention", content.Selection);
                Confirm(directory, prefix + ".settled", ticket);
            }
        }

        internal static void Sweep(CheckpointProfile store, string custody, Guid partition, CatalogApproval approval,
            Func<DateTimeOffset> clock, Func<bool> current, Action<Guid> repair, bool repairOnly)
        {
            var now = clock();
            if (now.Offset != TimeSpan.Zero || !current())
                return;
            using (var directory = store.Open())
            {
                if (directory.OwnerSid != approval.Broker || Convert.ToBase64String(CheckpointStore.HashCustody(directory)) != custody)
                    return;
                string start = "report-" + partition.ToString("N") + "-";
                foreach (string suffix in repairOnly ? new[] { ".done" } : new[] { ".retiring", ".done", ".settled" })
                foreach (string path in Directory.EnumerateFiles(directory.Root, start + "*" + suffix))
                {
                    if (!current())
                        return;
                    string name = Path.GetFileName(path);
                    Guid id;
                    if (name.Length != start.Length + 32 + suffix.Length ||
                        !Guid.TryParseExact(name.Substring(start.Length, 32), "N", out id) ||
                        id == Guid.Empty || name != Key(partition, id) + suffix)
                        continue;
                    string key = Key(partition, id);
                    try
                    {
                        if (suffix == ".done")
                        {
                            if (!File.Exists(Path.Combine(directory.Root, key + ".settled")) &&
                                !File.Exists(Path.Combine(directory.Root, key + ".retiring")))
                                repair(id);
                            continue;
                        }
                        using (var lease = directory.TryAcquireScanLease(false))
                        {
                            if (lease == null || Read(directory, Outstanding) != null)
                                return;
                            Retire(directory, custody, partition, id, approval,
                                suffix == ".retiring", now, clock, current);
                        }
                    }
                    catch (Exception e)
                    {
                        if (!ScanCoordinator.RetentionUnavailable(e))
                            throw;
                        // Busy readers, changed files and malformed tickets never grant deletion.
                    }
                }
            }
        }

        private static void Retire(CheckpointDirectory directory, string custody, Guid partition, Guid request,
            CatalogApproval approval, bool resume, DateTimeOffset now, Func<DateTimeOffset> clock, Func<bool> current)
        {
            string key = Key(partition, request);
            string binding = PartitionBinding(custody, key, approval);
            var pending = Read(directory, key + ".retiring");
            if (resume != (pending != null) || Read(directory, key + ".failed") != null)
                return;
            var settled = Read(directory, key + ".settled");
            byte[] ticket = resume ? Convert.FromBase64String(Fields(pending, "Retiring", binding, 3)[0]) : settled;
            if (ticket == null)
                return;
            if (settled != null)
                Match(settled, ticket);
            var fields = Fields(ticket, "Settled", binding, 11);
            var due = DateTimeOffset.ParseExact(fields[0], "o", CultureInfo.InvariantCulture);
            if (due.Offset != TimeSpan.Zero || now < due)
                return;
            var content = new Content(fields[1]);
            var attempt = Guid.ParseExact(fields[3], "N");
            if (attempt == Guid.Empty)
                return;
            for (int i = 4; i <= 5; ++i)
            {
                var digest = Convert.FromBase64String(fields[i]);
                if (digest.Length != 32 || Convert.ToBase64String(digest) != fields[i])
                    return;
            }
            string destination = key + ".catalog";
            Match(ticket, SettlementTicket(binding, due, content.Selection, fields[2], attempt,
                fields[4], fields[5], destination));
            using (var stage = CheckpointStore.OpenExisting(directory, key + "-" + attempt.ToString("N") + ".stage"))
                if (stage != null)
                    return;

            Action guard = () =>
            {
                var observed = clock();
                if (!current() || observed.Offset != TimeSpan.Zero || observed < now || Read(directory, Outstanding) != null)
                    throw new InvalidOperationException("Report retirement is no longer current.");
                now = observed;
            };
            var children = new[] { ".choice", ".intent", ".owned", ".prepared", ".done" };
            for (int i = 0; i < children.Length; i++)
            {
                var record = Read(directory, key + children[i]);
                if (record == null ? !resume : Digest(record) != fields[4 + i])
                    return;
                if (record != null && children[i] == ".choice")
                {
                    // The ticket repeats the attempt independently of the choice digest. A prior
                    // profile revision is eligible, but its partition and publication must agree.
                    Guid selected;
                    var choice = ReadChoice(record, custody, partition, request, out selected);
                    if (selected != attempt || choice[1] != approval.ProfileId ||
                        choice[2] != approval.Route.ToString("D") || choice[5] != approval.Broker)
                        return;
                }
                if (record != null && children[i] == ".intent")
                {
                    var original = new Content(Fields(record, "Intent", fields[4], 7));
                    if (original.Expires != due || original.Selection != content.Selection)
                        return;
                }
            }
            // An active reader denies this exclusive open. A durable retirement claim is
            // required before deleting the original and for every restart with missing children.
            if (!directory.DiscardAuthenticatedChild(destination, file =>
            {
                if (directory.GetProtectedChildIdentity(file, destination) != fields[2] || !content.Matches(file))
                    throw new InvalidDataException("Report ownership or content changed.");
                guard();
                if (!resume)
                {
                    pending = Encode("Retiring", binding, Convert.ToBase64String(ticket));
                    Confirm(directory, key + ".retiring", pending);
                }
                guard();
            }) && !resume)
                return;

            // Keep the restart claim pinned while removing exactly the authenticated receipt set.
            directory.DiscardAuthenticatedChild(key + ".retiring", claim =>
            {
                Match(CheckpointStore.ReadProtected(claim, MetadataLimit), pending);
                for (int i = children.Length - 1; i >= 0; --i)
                    directory.DiscardAuthenticatedChild(key + children[i], file =>
                    {
                        if (Digest(CheckpointStore.ReadProtected(file, MetadataLimit)) != fields[4 + i])
                            throw new InvalidDataException("A retained report receipt changed.");
                        guard();
                    });
                directory.DiscardAuthenticatedChild(key + ".settled", file =>
                {
                    Match(CheckpointStore.ReadProtected(file, MetadataLimit), ticket);
                    guard();
                });
                guard();
            });
        }

        // A read never releases a pending claim. Keep only the approved file pinned during disclosure.
        internal ScanCoordinator.SavedCatalog OpenPublished(Func<bool> permitted, Func<DateTimeOffset> clock,
            Action expired, string family, string subject)
        {
            FileStream file = null;
            byte[] bytes = null;
            try
            {
                Content content;
                using (var directory = store.Open())
                {
                    Require(directory, "ReportRead", null);
                    using (var lease = directory.TryAcquireScanLease(false))
                    {
                        if (lease == null)
                            throw new InvalidOperationException("The report store is occupied.");
                        byte[] intent;
                        string identity;
                        if (ReadOutcome(directory, "ReportRead", out intent, out content, out identity) != "Published" ||
                            !content.CanRead(clock()) || Read(directory, prefix + ".retiring") != null)
                            throw new InvalidDataException("A settled report is required.");
                        var active = Read(directory, Outstanding);
                        if (active != null && active.SequenceEqual(intent))
                            throw new InvalidDataException("The publication requires reconciliation.");
                        file = directory.OpenChild(destination, FileMode.Open, FileAccess.Read);
                        if (directory.GetProtectedChildIdentity(file, destination) != identity ||
                            file.Length != content.Length || (!content.Indexed && content.Length > ScanCoordinator.RecordedReport.Maximum))
                            throw new InvalidDataException("The report does not match its publication.");
                    }
                }

                XmlReader reader;
                if (content.Indexed)
                {
                    // Authenticate both XML and index under the same file pin before selecting any spans.
                    if (!content.Matches(file))
                        throw new InvalidDataException("The report does not match its publication.");
                    ScanCoordinator.RecordedReport.VerifyPublication(
                        ScanCoordinator.RecordedReport.OpenIndexed(file, null, null), Original, OperatorSid, Request, content.Issued);
                    reader = ScanCoordinator.RecordedReport.OpenIndexed(file, family, subject);
                }
                else
                {
                    bytes = new byte[checked((int)content.Length)];
                    int position = 0;
                    while (position < bytes.Length)
                    {
                        int count = file.Read(bytes, position, bytes.Length - position);
                        if (count == 0)
                            throw new EndOfStreamException();
                        position += count;
                    }
                    // This private buffer belongs to the reader until disposal.
                    reader = ScanCoordinator.RecordedReport.Open(bytes, bytes.Length, content.Selection);
                }
                try
                {
                    if (!content.Indexed)
                        ScanCoordinator.RecordedReport.VerifyPublication(
                            ScanCoordinator.RecordedReport.Reader(bytes, bytes.Length), Original, OperatorSid, Request, content.Issued);
                    if (family != null && !content.Indexed)
                    {
                        using (var lookup = ScanCoordinator.RecordedReport.Reader(bytes, bytes.Length))
                        {
                            while (lookup.Read() && (lookup["Family"] != family || lookup["Subject"] != subject)) { }
                            if (lookup.EOF)
                                throw new InvalidDataException("Saved report unavailable.");
                        }
                    }
                    var saved = new ScanCoordinator.SavedCatalog(file, reader,
                        () => permitted() && content.CanRead(clock()), bytes,
                        () => { if (content.Expires.HasValue && clock() >= content.Expires.Value) expired(); });
                    bytes = null;
                    return saved;
                }
                catch
                {
                    reader.Dispose();
                    throw;
                }
            }
            catch
            {
                if (file != null)
                    file.Dispose();
                throw;
            }
            finally
            {
                if (bytes != null)
                    Array.Clear(bytes, 0, bytes.Length);
            }
        }

        private static FileStream Pin(CheckpointDirectory directory, string name, byte[] expected)
        {
            var file = directory.OpenChild(name, FileMode.Open, FileAccess.Read);
            try
            {
                Match(CheckpointStore.ReadProtected(file, MetadataLimit), expected);
                return file;
            }
            catch
            {
                file.Dispose();
                throw;
            }
        }

        private static void Release(CheckpointDirectory directory, byte[] intent)
        {
            if (!directory.DiscardAuthenticatedChild(Outstanding, input =>
                Match(CheckpointStore.ReadProtected(input, MetadataLimit), intent)))
                throw new IOException("The exact report claim could not be released.");
        }

        private void Require(CheckpointDirectory directory, string purpose, string selection)
        {
            if (Original.Broker != directory.OwnerSid ||
                Custody != Convert.ToBase64String(CheckpointStore.HashCustody(directory)) ||
                !approve(this, purpose, selection))
                throw new UnauthorizedAccessException("Current report authority could not be established.");
            directory.RequireOwner();
        }

        private static byte[] Read(CheckpointDirectory directory, string name)
        {
            return CheckpointStore.ReadProtected(directory, name, MetadataLimit);
        }

        private static void Confirm(CheckpointDirectory directory, string name, byte[] record)
        {
            CheckpointStore.EnsureProtected(directory, name, record, MetadataLimit);
        }

        private static void Match(byte[] actual, byte[] expected)
        {
            if (actual == null || !actual.SequenceEqual(expected))
                throw new InvalidDataException("The protected report record does not identify this attempt.");
        }

        private static string Digest(byte[] bytes)
        {
            using (var hash = SHA256.Create())
                return Convert.ToBase64String(hash.ComputeHash(bytes));
        }

        private static byte[] Encode(params string[] fields)
        {
            using (var bytes = new MemoryStream())
            using (var writer = new BinaryWriter(bytes, new UTF8Encoding(false, true)))
            {
                writer.Write("ADAnalyzer.CatalogPublication.1");
                foreach (string field in fields)
                    writer.Write(field);
                writer.Flush();
                if (bytes.Length > MetadataLimit)
                    throw new InvalidDataException("The report approval exceeds its metadata envelope.");
                return bytes.ToArray();
            }
        }

        private static string[] Fields(byte[] record, string kind, string predecessor, int fields)
        {
            using (var bytes = new MemoryStream(record, false))
            using (var reader = new BinaryReader(bytes, new UTF8Encoding(false, true)))
            {
                if (reader.ReadString() != "ADAnalyzer.CatalogPublication.1" ||
                    reader.ReadString() != kind || reader.ReadString() != predecessor)
                    throw new InvalidDataException("The report receipt chain changed.");
                var result = new string[fields - 2];
                for (int i = 0; i < result.Length; i++)
                    result[i] = reader.ReadString();
                // Older authenticated intents have no retirement authority.
                if (kind == "Intent" && bytes.Position < bytes.Length)
                    result = result.Concat(new[] { reader.ReadString() }).ToArray();
                if (bytes.Position != bytes.Length)
                    throw new InvalidDataException("Unexpected report receipt data.");
                return result;
            }
        }

        private sealed class Content
        {
            private readonly long length;
            internal long Length { get { return length; } }
            private readonly string hash;
            internal readonly string[] Issued;
            internal string Selection { get { return Issued[0]; } }
            internal readonly bool Indexed;
            internal readonly DateTimeOffset? Expires;
            private readonly DateTimeOffset completed;

            internal bool CanRead(DateTimeOffset now)
            {
                return !Expires.HasValue ||
                    (now.Offset == TimeSpan.Zero && now >= completed && now < Expires.Value);
            }

            internal Content(string selection) : this(new[] { selection }) { }

            internal Content(string[] issued)
            {
                if (issued.Length == 6)
                {
                    int days;
                    completed = DateTimeOffset.ParseExact(issued[4], "o", CultureInfo.InvariantCulture);
                    if (completed.Offset != TimeSpan.Zero || !Int32.TryParse(issued[5], NumberStyles.None,
                        CultureInfo.InvariantCulture, out days) || days <= 0)
                        throw new InvalidDataException("Invalid report expiry.");
                    Expires = completed.AddDays(days);
                    issued = issued.Take(5).ToArray();
                }
                Issued = issued;
                string selection = issued[0];
                long length;
                if (String.IsNullOrEmpty(selection) || selection.Length > 128)
                    throw new InvalidDataException("Missing report selection.");
                var parts = selection.Split(':');
                Indexed = parts[0] == "Catalog2";
                if (parts.Length != 4 || (!Indexed && parts[0] != "Catalog1") ||
                    !Int64.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out length) ||
                    length < 1 || parts[1] != length.ToString(CultureInfo.InvariantCulture) ||
                    Convert.FromBase64String(parts[2]).Length != 32 || Convert.FromBase64String(parts[3]).Length != 32)
                    throw new InvalidDataException("Invalid report selection.");
                this.length = length;
                hash = parts[2];
            }

            internal bool Matches(Stream stream)
            {
                if (stream.Length != length)
                    return false;
                stream.Position = 0;
                using (var digest = SHA256.Create())
                    return Convert.ToBase64String(digest.ComputeHash(stream)) == hash;
            }
        }
    }
}
