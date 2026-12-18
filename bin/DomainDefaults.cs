using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;

namespace ADAnalyzer.Assessment
{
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
