using System;
using System.Collections.Generic;
using System.Threading;
using System.Linq;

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
                if (!fields.TryGetValue("PrimaryComplete", out complete) || !true.Equals(complete) ||
                    !fields.TryGetValue("PrimaryId", out primary))
                    Complete = false;
                else if (primary != null)
                {
                    // Count the primary link even if a direct range repeats it.
                    edgesLeft--;
                    Add(Guid.Empty, primary);
                }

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
                for (int i = 0; i < ranges.Length; i++)
                {
                    cancellation.ThrowIfCancellationRequested();
                    var range = CatalogInput.Map(ranges[i], 3);
                    object start, terminal;
                    var ids = range.TryGetValue("Ids", out raw) ? raw as Array : null;
                    if (!range.TryGetValue("Start", out start) || !expected.Equals(start) ||
                        !range.TryGetValue("Terminal", out terminal) || !(terminal is bool) ||
                        (!(ids is object[]) && !(ids is Guid[])) || (ids.Length == 0 && !(bool)terminal))
                    {
                        Complete = false;
                        return;
                    }
                    if (ids.Length > edgesLeft)
                        throw CatalogInput.Invalid();
                    edgesLeft -= ids.Length;
                    // Offsets count returned links. The traversal counts unique groups.
                    foreach (object id in ids)
                    {
                        cancellation.ThrowIfCancellationRequested();
                        Add(from, id);
                    }
                    expected += ids.Length;
                    if ((bool)terminal)
                    {
                        if (i != ranges.Length - 1)
                            Complete = false;
                        return;
                    }
                }
                Complete = false;
            }
        }
    }
}
