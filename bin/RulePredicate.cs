using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;

namespace ADAnalyzer.Assessment
{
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

        private RulePredicate(object expression)
        {
            int remaining = 128;
            root = Parse(expression, 0, ref remaining);
        }

        internal static RulePredicate Compile(object expression)
        {
            return new RulePredicate(expression);
        }

        internal bool? Test(IDictionary<string, object> facts, IDictionary<string, object> parameters)
        {
            return root.Evaluate(facts, parameters);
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
                    break;
                case "lt": case "lte": case "gt": case "gte":
                    if (node.Key == null && !Number(value)) throw Invalid();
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
            internal bool Policy, Parameter, EmptySetting;
            internal object Literal;
            internal Node[] Children;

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
}
