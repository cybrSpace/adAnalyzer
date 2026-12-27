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
                    rule["applies"] = All(rule["applies"], Test(CredentialField, "ne", "Managed"));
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
                    rule["applies"] = All(Test("enabled", "eq", true), Credential("Manual"));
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
}
