using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Linq;

namespace ADAnalyzer.Assessment
{
    // Starter expansion is explicit. Opening an existing profile never reapplies defaults.
    public static class DomainProfile
    {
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
        }
    }
}
