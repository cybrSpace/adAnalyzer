using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;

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
                text.Trim() != text || text.Any(Char.IsControl))
                throw Invalid();
            return text;
        }

        internal static Dictionary<string, object> Map(object value, int limit)
        {
            if (value != null && value.GetType() == typeof(System.Management.Automation.PSObject))
                value = ((System.Management.Automation.PSObject)value).ImmediateBaseObject;
            if (value == null || (value.GetType() != typeof(Hashtable) && value.GetType() != typeof(OrderedDictionary)))
                throw Invalid();
            var data = (IDictionary)value;
            if (data.Count > limit)
                throw Invalid();
            var result = new Dictionary<string, object>(StringComparer.Ordinal);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry item in data)
            {
                var key = Name(item.Key);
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
        private static bool ValidSid(string sid)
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

    internal sealed class CatalogRule
    {
        internal readonly string Id, CheckId, Family, Severity, Guidance, Kind;
        internal readonly bool Active;
        internal bool UsesPolicy { get; private set; }
        internal readonly HashSet<string> Fields;
        internal readonly string[] Dimensions;
        private readonly Dictionary<string, object> parameters;
        private readonly Dictionary<string, object> bindings;
        private readonly RulePredicate applies, when;
        private readonly UserRightPolicy rights;
        private string policyProperty;
        private readonly string countdown;
        private readonly int passwordAge;
        private readonly Dictionary<string, string[]> prohibitedRoles =
            new Dictionary<string, string[]>(StringComparer.Ordinal);

        internal CatalogRule(object input)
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
            if (source != "ADEnvironment" && source != "HardeningPlaybook" && source != "ResultantPolicy")
                throw CatalogInput.Invalid();
            Id = CatalogInput.Name(CatalogInput.Require(rule, "id"));
            CheckId = CatalogInput.Name(CatalogInput.Require(rule, "configuredCheckId"));
            Family = CatalogInput.Name(CatalogInput.Require(rule, "family"));
            Kind = CatalogInput.Name(CatalogInput.Require(rule, "kind"));
            Severity = CatalogInput.Name(CatalogInput.Require(rule, "severity"));
            Guidance = CatalogInput.Name(CatalogInput.Require(rule, "guidance"), 1024);
            if (!Int32.Equals(1, CatalogInput.Require(rule, "definitionVersion")) ||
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
            applies = RulePredicate.Compile(CatalogInput.Require(rule, "applies"));
            when = RulePredicate.Compile(CatalogInput.Require(rule, "when"));
            if (!(bool)rule["enabled"])
                return;
            if (rule.ContainsKey("held") || StringComparer.OrdinalIgnoreCase.Equals(Id, "playbook.forest.recycle.bin") ||
                StringComparer.OrdinalIgnoreCase.Equals(Id, "playbook.dc.spooler.disabled.startup") ||
                StringComparer.OrdinalIgnoreCase.Equals(Id, "playbook.dc.spooler.stopped.runtime"))
                throw CatalogInput.Invalid();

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
                    parameters[key] = PolicyValue(key, parameters[key]);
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
                bindings[name] = PolicyValue(name, CatalogInput.Require(bindings, name));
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
            Active = true;
        }

        // Compare only active targets within one family. An omitted target adds no constraint.
        internal static void ValidateResultantBounds(IEnumerable<CatalogRule> rules)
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
                        maximumAge = Math.Min(maximumAge, (int)CatalogInput.Require(rule.parameters, "maximumDays"));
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
            if (minimumAge > maximumAge || reset > duration)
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

        private object PolicyValue(string key, object raw)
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
                    if (Id.EndsWith("enabled", StringComparison.Ordinal) ? !(value is bool) : !(value is string[]))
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

        internal CatalogDecision Decide(CatalogRow row)
        {
            if (Dimensions.Any(name => !row.Dimensions.ContainsKey(name)))
                return new CatalogDecision(this, row, "Unknown", "MissingDimension");
            if (!row.Qualified || row.Conflict)
                return new CatalogDecision(this, row, "Unknown", row.Conflict ? "ConflictingIdentity" : "UnqualifiedEvidence");

            // Do not expose another rule's inputs or allow observed facts to overwrite approved policy.
            var facts = new Dictionary<string, object>(bindings, StringComparer.Ordinal);
            foreach (string key in Fields)
            {
                object value;
                if (row.TryRead(key, out value))
                    facts.Add(key, value);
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
                string[] roles;
                string assignment;
                if (!row.Dimensions.TryGetValue("forbiddenRolesByTier", out assignment))
                    return new CatalogDecision(this, row, "Unknown", "MissingDimension");
                string[] pair = assignment.Split('/');
                if (pair.Length != 2 || !prohibitedRoles.TryGetValue(pair[0], out roles) ||
                    !roles.Contains(pair[1], StringComparer.Ordinal))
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
            return hi is int && (int)hi >= (int)lo && (match || (int)hi <= (int)threshold);
        }
    }

    public sealed class CatalogPlan
    {
        internal readonly Dictionary<string, List<CatalogRule>> Rules =
            new Dictionary<string, List<CatalogRule>>(StringComparer.Ordinal);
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
        public int MaximumPageAttempts { get; private set; }
        public int MaximumRetainedBytes { get; private set; }
        internal const int DefaultRetainedBytes = 512 * 1024 * 1024;

        internal CatalogPlan(string profile, string scope, string view, string[] families, object[] declarations,
            int maximumPageAttempts = 8192, int maximumRetainedBytes = DefaultRetainedBytes,
            PolicyAuthority policyAuthority = null)
        {
            PolicyAuthority = policyAuthority;
            if (maximumRetainedBytes < 1 || maximumRetainedBytes > DefaultRetainedBytes)
                throw CatalogInput.Invalid();
            MaximumRetainedBytes = maximumRetainedBytes;
            if (maximumPageAttempts < 1 || maximumPageAttempts > 8192)
                throw CatalogInput.Invalid();
            MaximumPageAttempts = maximumPageAttempts;
            ProfileId = CatalogInput.Name(profile);
            ScopeId = CatalogInput.Name(scope);
            ReaderViewId = CatalogInput.Name(view);
            if (families == null || families.Length == 0 || families.Length > 128 ||
                declarations == null || declarations.Length > 4096)
                throw CatalogInput.Invalid();
            if (maximumPageAttempts < families.Length)
                throw CatalogInput.Invalid();
            Families = Plan.Freeze(families);
            var selected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string family in Families)
            {
                if (!selected.Add(CatalogInput.Name(family)))
                    throw CatalogInput.Invalid();
                Rules.Add(family, new List<CatalogRule>());
            }
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var active = new List<string>();
            var disabled = new List<string>();
            foreach (object item in declarations)
            {
                var rule = new CatalogRule(item);
                if (!ids.Add(rule.CheckId))
                    throw CatalogInput.Invalid();
                if (!rule.Active)
                {
                    disabled.Add(rule.CheckId);
                    continue;
                }
                if (!Rules.ContainsKey(rule.Family))
                    throw CatalogInput.Invalid();
                if (policyAuthority != null)
                    rule.BindPolicy();
                Rules[rule.Family].Add(rule);
                active.Add(rule.CheckId);
            }
            ActiveChecks = Plan.Freeze(active);
            DisabledChecks = Plan.Freeze(disabled);
            foreach (var family in Rules)
            {
                CatalogRule.ValidateResultantBounds(family.Value);
                var fields = new SortedSet<string>(StringComparer.Ordinal);
                foreach (var rule in family.Value)
                    fields.UnionWith(rule.Fields);
                if (fields.Count > CatalogInput.MaximumFacts)
                    throw CatalogInput.Invalid();
                projections.Add(family.Key, Plan.Freeze(fields));
                var positions = new Dictionary<string, int>(StringComparer.Ordinal);
                foreach (string field in fields)
                    positions.Add(field, positions.Count);
                columns.Add(family.Key, positions);
            }
        }

        private readonly Dictionary<string, Dictionary<string, int>> columns =
            new Dictionary<string, Dictionary<string, int>>(StringComparer.Ordinal);

        internal Dictionary<string, int> Columns(string family)
        {
            return columns[family];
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
        internal readonly PolicyReference Policy;
        internal bool Conflict;
        // All rows in this family share one field index. A missing cell must
        // remain distinguishable from a qualified, explicitly null reading.
        private static readonly object ExplicitNull = new object();
        private readonly Dictionary<string, int> columns;
        private readonly object[] cells;
        private readonly Dictionary<string, object> domainFacts;
        internal readonly ReadOnlyDictionary<string, string> Dimensions;
        internal string InstanceKey { get; private set; }

        private static readonly ReadOnlyDictionary<string, string> NoDimensions =
            new CatalogMap<string>().Freeze();

        // The Domain collector already qualified this family and subject. Project only
        // the current descriptor's authorized facts from its immutable account row.
        internal CatalogRow(string family, Guid subject, Guid collectionId, Dictionary<string, object> facts)
        {
            Family = family;
            Subject = subject.ToString("D");
            InstanceKey = Family + "\0" + Subject + "\0";
            EvidenceId = collectionId.ToString("D") + "/" + Subject;
            Dimensions = NoDimensions;
            Qualified = true;
            domainFacts = facts;
        }

        internal bool TryRead(string name, out object value)
        {
            if (domainFacts != null)
                return domainFacts.TryGetValue(name, out value);
            int position;
            if (columns.TryGetValue(name, out position) && cells[position] != null)
            {
                value = Object.ReferenceEquals(cells[position], ExplicitNull) ? null : cells[position];
                return true;
            }
            value = null;
            return false;
        }

        internal CatalogRow(Dictionary<string, object> input, CatalogPlan plan, CatalogPageRequest request)
        {
            Family = CatalogInput.Name(CatalogInput.Require(input, "Family"));
            Subject = CatalogInput.Name(CatalogInput.Require(input, "SubjectId"), 256);
            EvidenceId = CatalogInput.Name(CatalogInput.Require(input, "EvidenceId"));
            if (!plan.Rules.ContainsKey(Family) || !(CatalogInput.Require(input, "Qualified") is bool) ||
                CatalogInput.Name(CatalogInput.Require(input, "ScopeId")) != plan.ScopeId ||
                CatalogInput.Name(CatalogInput.Require(input, "ReaderViewId")) != plan.ReaderViewId)
                throw CatalogInput.Invalid();
            var dimensions = new SortedDictionary<string, string>(StringComparer.Ordinal);
            if (input.ContainsKey("Dimensions"))
            {
                foreach (var pair in CatalogInput.Map(input["Dimensions"], 64))
                    dimensions.Add(pair.Key, CatalogInput.Name(pair.Value));
            }
            Dimensions = dimensions.Count == 0 ? NoDimensions : new ReadOnlyDictionary<string, string>(dimensions);
            // Names cannot contain NUL. The tuple retains assignment and setting positions.
            InstanceKey = Family + "\0" + Subject + "\0" +
                String.Join("\0", dimensions.Select(pair => pair.Key + "\0" + pair.Value));
            Qualified = (bool)input["Qualified"];
            var observed = CatalogInput.Map(CatalogInput.Require(input, "Facts"), CatalogInput.MaximumFacts);
            columns = plan.Columns(Family);
            cells = new object[columns.Count];
            if (!Qualified)
                return;
            RequiresPolicy = plan.PolicyAuthority != null && plan.RequiredFacts(Family).Any(ResultantPolicy.IsField);
            if (RequiresPolicy)
            {
                // Never use a caller's bare resultant scalars as a fallback for failed binding.
                foreach (string key in plan.RequiredFacts(Family))
                {
                    if (ResultantPolicy.IsField(key))
                        observed.Remove(key);
                }
                object rawPolicy;
                if (input.TryGetValue("Policy", out rawPolicy))
                    Policy = ResultantPolicy.Project(request, this, rawPolicy, observed);
            }
            foreach (string key in plan.RequiredFacts(Family))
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
                    // Do not let one malformed fact erase usable sibling evidence.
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
                if ((key.StartsWith("resultant.", StringComparison.Ordinal) ||
                    key == "distinctQualifyingGroupLowerBound") &&
                    (value is long || value is decimal || (value is int && (int)value < 0)))
                    value = null;
                cells[columns[key]] = value ?? ExplicitNull;
            }
        }

        internal long Estimate(int rules)
        {
            // Charge for retained projections, identities and output before admitting a row.
            long bytes = 2048L + 4L * InstanceKey.Length + 512L * Dimensions.Count +
                rules * (Dimensions.Count == 0 ? 512L : 1536L + 4L * InstanceKey.Length + 128L * Dimensions.Count);
            // Charge a slot for every field, including missing fields. Names
            // and indexes belong to the plan, not to an individual observation.
            if (Policy != null)
                bytes += 256L;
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

        // Within one authority and collection, a policy version has one value per
        // field. Revoke just the conflicting cells, including on earlier pages.
        internal static void ReconcilePolicies(CatalogPlan plan, List<CatalogRow> rows,
            CancellationToken cancellation, Dictionary<Tuple<Guid, int>, Dictionary<string, object>> versions)
        {
            var conflict = new object();
            bool disputed = false;
            foreach (var row in rows)
            {
                cancellation.ThrowIfCancellationRequested();
                if (row.Policy == null || row.Conflict)
                    continue;
                var key = Tuple.Create(row.Policy.PolicyId, row.Policy.Version);
                var values = versions[key];
                foreach (string name in plan.RequiredFacts(row.Family))
                {
                    object known, current;
                    if (!ResultantPolicy.IsField(name) || !row.TryRead(name, out current))
                        continue;
                    if (values.TryGetValue(name, out known) && !Object.Equals(known, current))
                    {
                        values[name] = conflict;
                        disputed = true;
                    }
                    else
                        values[name] = current;
                }
            }
            if (!disputed)
                return;
            foreach (var row in rows)
            {
                cancellation.ThrowIfCancellationRequested();
                if (row.Policy == null || row.Conflict)
                    continue;
                foreach (var field in versions[Tuple.Create(row.Policy.PolicyId, row.Policy.Version)])
                {
                    int index;
                    if (Object.ReferenceEquals(field.Value, conflict) && row.columns.TryGetValue(field.Key, out index))
                    {
                        // Administrator-only unlock permits omitted minutes. A
                        // disputed duration was observed and cannot mean omitted.
                        row.cells[index] = field.Key == "resultant.durationMinutes" ? ExplicitNull : null;
                    }
                }
            }
        }

        internal bool SameAs(CatalogRow other)
        {
            if (Qualified != other.Qualified || EvidenceId != other.EvidenceId ||
                !Object.ReferenceEquals(columns, other.columns) || !PolicyReference.Equivalent(Policy, other.Policy))
                return false;
            for (int i = 0; i < cells.Length; i++)
            {
                var list = cells[i] as string[];
                if (list == null ? !Object.Equals(cells[i], other.cells[i]) :
                    !(other.cells[i] is string[]) || !list.SequenceEqual((string[])other.cells[i]))
                    return false;
            }
            return true;
        }
    }

    // One reply belongs to one call. A continuation never authorizes a different scope.
    public sealed class CatalogPage
    {
        internal readonly object Owner;
        internal readonly CatalogEvidence Captured;
        internal readonly string Next, Failure;

        internal CatalogPage(object owner, CatalogEvidence captured, string next, string failure)
        {
            Owner = owner;
            Captured = captured;
            Next = next;
            Failure = failure;
        }
    }

    public sealed class CatalogPageRequest
    {
        internal readonly object Stamp = new object();
        private readonly CatalogPlan plan;
        private int consumed;

        public string Family { get; private set; }
        public string ScopeId { get { return plan.ScopeId; } }
        public string ReaderViewId { get { return plan.ReaderViewId; } }
        public int PageSize { get { return plan.PageSize; } }
        public PolicyAuthority PolicyAuthority { get { return plan.PolicyAuthority; } }
        public Guid CollectionId { get; private set; }
        public Guid RequestId { get; private set; }
        public DateTimeOffset StartedAt { get; private set; }
        public string ContinuationToken { get; private set; }
        public ReadOnlyCollection<string> RequiredFacts { get { return plan.RequiredFacts(Family); } }
        public CancellationToken CancellationToken { get; private set; }

        internal CatalogPageRequest(CatalogPlan plan, string family, string token, CancellationToken cancellation,
            Guid collection)
        {
            CollectionId = collection;
            RequestId = Guid.NewGuid();
            StartedAt = DateTimeOffset.UtcNow;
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

        public CatalogPage Denied()
        {
            Consume();
            return new CatalogPage(Stamp, null, null, "Denied");
        }

        internal void Close()
        {
            Interlocked.Exchange(ref consumed, 1);
        }

        private void Consume()
        {
            CancellationToken.ThrowIfCancellationRequested();
            if (Interlocked.Exchange(ref consumed, 1) != 0)
                throw new InvalidOperationException("The page request has already ended.");
        }

        private CatalogPage Capture(object[] rows, string next, bool more)
        {
            Consume();
            try
            {
                if (rows == null || rows.Length > PageSize)
                    throw CatalogInput.Invalid();
                if (more)
                    next = CatalogInput.Name(next, 1024);
                // Freeze the entire page before handing control back to its supplier.
                var copy = new CatalogEvidence(plan, rows, CancellationToken, this);
                return new CatalogPage(Stamp, copy, next, null);
            }
            catch (ArgumentException)
            {
                return new CatalogPage(Stamp, null, null, "InvalidPage");
            }
            catch (InvalidOperationException)
            {
                return new CatalogPage(Stamp, null, null, "AllocationBudgetExhausted");
            }
        }
    }

    public sealed class CatalogEvidence
    {
        internal readonly CatalogPlan Plan;
        internal readonly List<CatalogRow> Rows = new List<CatalogRow>();
        public int Excluded { get; private set; }
        public long EstimatedBytes { get; private set; }
        public int Dependencies { get; private set; }
        public int DuplicateObservations { get; private set; }
        public int Observed { get { return Rows.Count; } }

        public Guid CollectionId { get; private set; }
        public int PagesAttempted { get; private set; }
        public ReadOnlyDictionary<string, string> FamilyStatus { get; private set; }

        internal CatalogEvidence(CatalogPlan plan, Func<CatalogPageRequest, CatalogPage> source,
            CancellationToken cancellation)
        {
            Plan = plan;
            var seen = new Dictionary<string, CatalogRow>(StringComparer.Ordinal);
            var policies = plan.PolicyAuthority == null ? null :
                new Dictionary<Tuple<Guid, int>, Dictionary<string, object>>();
            CollectionId = Guid.NewGuid();
            var status = new CatalogMap<string>();
            foreach (string family in plan.Families)
            {
                cancellation.ThrowIfCancellationRequested();
                // Reserve the first attempt of each remaining family.
                int reserved = plan.Families.Count - status.Count - 1;
                status.Add(family, ReadFamily(family, source, cancellation, seen, reserved, policies));
            }
            if (plan.PolicyAuthority != null)
                CatalogRow.ReconcilePolicies(plan, Rows, cancellation, policies);
            FamilyStatus = status.Freeze();
        }

        private string ReadFamily(string family, Func<CatalogPageRequest, CatalogPage> source,
            CancellationToken cancellation, Dictionary<string, CatalogRow> seen, int reserved,
            Dictionary<Tuple<Guid, int>, Dictionary<string, object>> policies)
        {
            var continuations = new HashSet<string>(StringComparer.Ordinal);
            string token = null;
            int emptyPages = 0;
            while (PagesAttempted < Plan.MaximumPageAttempts - reserved)
            {
                cancellation.ThrowIfCancellationRequested();
                var request = new CatalogPageRequest(Plan, family, token, cancellation, CollectionId);
                CatalogPage reply;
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
                    return "SourceFailure";
                }
                finally
                {
                    request.Close();
                }
                cancellation.ThrowIfCancellationRequested();
                if (reply == null || !Object.ReferenceEquals(reply.Owner, request.Stamp))
                    return "InvalidPage";
                if (reply.Failure != null)
                    return reply.Failure;
                if (reply.Next != null && !continuations.Add(reply.Next))
                    return "RepeatedContinuation";

                // Replayed identities must still be checked for conflicts. Reserve
                // space only for new records before admitting the whole page.
                CatalogEvidence page = reply.Captured;
                emptyPages = page.Observed + page.Excluded + page.Dependencies == 0 ? emptyPages + 1 : 0;
                if (reply.Next != null && emptyPages >= DomainBufferBudget.EmptyPageLimit)
                    return "EmptyPageLimitExceeded";
                long required = 0;
                var additions = policies == null ? null : new HashSet<Tuple<Guid, int>>();
                foreach (CatalogRow row in page.Rows)
                {
                    if (seen.ContainsKey(row.InstanceKey))
                        continue;
                    required += row.Estimate(Plan.Rules[family].Count);
                    if (row.Policy == null)
                        continue;
                    var key = Tuple.Create(row.Policy.PolicyId, row.Policy.Version);
                    if (!policies.ContainsKey(key))
                        additions.Add(key);
                }
                // Each row owns its reference. Only one reconciliation table is
                // retained per distinct policy version over all admitted pages.
                long reserve = additions == null ? 0L : 1280L * additions.Count;
                if (required + reserve > Plan.MaximumRetainedBytes - EstimatedBytes)
                    return "AllocationBudgetExhausted";
                if (reserve != 0)
                {
                    foreach (var key in additions)
                        policies.Add(key, new Dictionary<string, object>(StringComparer.Ordinal));
                    EstimatedBytes += reserve;
                }
                Excluded += page.Excluded;
                Dependencies += page.Dependencies;
                DuplicateObservations += page.DuplicateObservations;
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
            Plan = plan;
            FamilyStatus = new CatalogMap<string>().Freeze();
            if (observations == null)
                throw CatalogInput.Invalid();
            var seen = new Dictionary<string, CatalogRow>(StringComparer.Ordinal);
            foreach (object observation in observations)
            {
                cancellation.ThrowIfCancellationRequested();
                var fields = CatalogInput.Map(observation, 10);
                foreach (string name in fields.Keys)
                {
                    if (name != "Family" && name != "SubjectId" && name != "EvidenceId" &&
                        name != "ScopeId" && name != "ReaderViewId" && name != "Qualified" &&
                        name != "Facts" && name != "Dimensions" && name != "Role" &&
                        !(name == "Policy" && plan.PolicyAuthority != null && request != null))
                        throw CatalogInput.Invalid();
                }
                if (CatalogInput.Name(CatalogInput.Require(fields, "ScopeId")) != plan.ScopeId ||
                    CatalogInput.Name(CatalogInput.Require(fields, "ReaderViewId")) != plan.ReaderViewId)
                    throw CatalogInput.Invalid();
                if (family != null && CatalogInput.Name(CatalogInput.Require(fields, "Family")) != family)
                    throw CatalogInput.Invalid();
                if (fields.ContainsKey("Role"))
                {
                    string role = CatalogInput.Name(fields["Role"]);
                    if (role == "Excluded")
                        Excluded++;
                    else if (role == "Dependency")
                        Dependencies++;
                    else
                        throw CatalogInput.Invalid();
                    continue;
                }
                Admit(new CatalogRow(fields, plan, request), seen);
            }
        }

        private void Admit(CatalogRow row, Dictionary<string, CatalogRow> seen)
        {
            CatalogRow prior;
            if (seen.TryGetValue(row.InstanceKey, out prior))
            {
                DuplicateObservations++;
                if (row.Conflict || !prior.SameAs(row))
                    prior.Conflict = true;
                return;
            }
            EstimatedBytes += row.Estimate(Plan.Rules[row.Family].Count);
            if (EstimatedBytes > Plan.MaximumRetainedBytes)
                throw new InvalidOperationException("The catalog input exceeds the bounded evidence and decision budget.");
            seen.Add(row.InstanceKey, row);
            Rows.Add(row);
        }
    }

    public sealed class CatalogDecision
    {
        public PolicyReference Policy { get; private set; }
        public string RuleId { get; private set; }
        public string CheckId { get; private set; }
        public int DefinitionVersion { get { return 1; } }
        public string Family { get; private set; }
        public string SubjectId { get; private set; }
        public ReadOnlyDictionary<string, string> Dimensions { get; private set; }
        public string EvidenceId { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public string Kind { get; private set; }
        public string Severity { get; private set; }
        public string Guidance { get; private set; }

        internal CatalogDecision(CatalogRule rule, CatalogRow row, string outcome, string reason)
        {
            if (rule.UsesPolicy && !row.Conflict && reason != "ConflictingEvidence")
                Policy = row.Policy;
            RuleId = rule.Id;
            CheckId = rule.CheckId;
            Family = row.Family;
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
            EvidenceId = outcome == "Unknown" ? null : row.EvidenceId;
            Outcome = outcome;
            Reason = reason;
            Kind = rule.Kind;
            Severity = rule.Severity;
            Guidance = rule.Guidance;
        }
    }

    public sealed class CatalogResult
    {
        public CatalogPlan Plan { get; private set; }
        public CatalogEvidence Evidence { get; private set; }
        public ReadOnlyCollection<CatalogDecision> Decisions { get; private set; }
        public string Status { get; private set; }
        // A supplied batch cannot assert directory closure or absence of an unseen object.
        public string PopulationCoverage { get { return "Limited"; } }

        internal CatalogResult(CatalogEvidence evidence, CancellationToken cancellation)
        {
            Plan = evidence.Plan;
            Evidence = evidence;
            Status = Plan.ActiveChecks.Count == 0 ? "InventoryOnly" : evidence.Observed == 0 ? "Limited" : "Complete";
            var decisions = new List<CatalogDecision>();
            // A subject may have several setting observations. Only the rule's declared
            // axes distinguish its decisions. A conflict cannot be resolved by row order.
            var positions = new Dictionary<string, int>(StringComparer.Ordinal);
            bool projected = evidence.Rows.Any(item => item.Dimensions.Count != 0);
            foreach (var row in evidence.Rows)
            {
                foreach (var rule in Plan.Rules[row.Family])
                {
                    cancellation.ThrowIfCancellationRequested();
                    var decision = rule.Decide(row);
                    if (projected)
                    {
                        string key = rule.CheckId + "\0" + row.Subject + "\0" +
                            String.Join("\0", decision.Dimensions.Select(d => d.Key + "\0" + d.Value));
                        int prior;
                        if (positions.TryGetValue(key, out prior))
                        {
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
                    if (decision.Outcome == "Unknown" || decision.Outcome == "Diagnostic")
                        Status = "Limited";
                    decisions.Add(decision);
                }
            }
            var seen = new HashSet<string>(evidence.Rows.Select(row => row.Family), StringComparer.Ordinal);
            if (evidence.FamilyStatus.Values.Any(status => status != "Terminal") ||
                Plan.Rules.Any(pair => pair.Value.Count != 0 && !seen.Contains(pair.Key)))
                Status = "Limited";
            Decisions = ADAnalyzer.Assessment.Plan.Freeze(decisions);
        }
    }

    public sealed class CatalogAnalyzer
    {
        public CatalogProfile Assessment { get; private set; }

        public CatalogAnalyzer(object definition)
            : this(definition, null, CancellationToken.None)
        {
        }

        public CatalogAnalyzer(object definition, Func<CatalogPageRequest, CatalogPage> source,
            CancellationToken cancellation)
        {
            var fields = CatalogInput.Map(definition, 8);
            var allowed = new[] { "ProfileId", "ScopeId", "ReaderViewId", "Families", "Rules",
                "MaximumPageAttempts", "MaximumRetainedBytes", "PolicyAuthority" };
            if (fields.Keys.Any(key => !allowed.Contains(key, StringComparer.Ordinal)))
                throw CatalogInput.Invalid();
            int attempts = Limit(fields, "MaximumPageAttempts", 8192);
            int bytes = Limit(fields, "MaximumRetainedBytes", CatalogPlan.DefaultRetainedBytes);
            PolicyAuthority authority = null;
            if (fields.ContainsKey("PolicyAuthority"))
            {
                if (source == null)
                    throw CatalogInput.Invalid();
                authority = new PolicyAuthority(fields["PolicyAuthority"]);
            }
            Assessment = new CatalogProfile(
                CatalogInput.Name(CatalogInput.Require(fields, "ProfileId")),
                CatalogInput.Name(CatalogInput.Require(fields, "ScopeId")),
                CatalogInput.Name(CatalogInput.Require(fields, "ReaderViewId")),
                CatalogInput.Names(CatalogInput.Require(fields, "Families")),
                CatalogInput.Require(fields, "Rules") as object[], source, cancellation, attempts, bytes, authority);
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

    public sealed class CatalogReport
    {
        public CatalogResult Evaluation { get; private set; }
        public ReadOnlyDictionary<string, int> Totals { get; private set; }

        internal CatalogReport(CatalogResult result)
        {
            if (result == null)
                throw new ArgumentNullException("result");
            Evaluation = result;
            var totals = new CatalogMap<int>();
            foreach (var decision in result.Decisions)
            {
                int count;
                totals.TryGetValue(decision.Outcome, out count);
                totals[decision.Outcome] = count + 1;
            }
            Totals = totals.Freeze();
        }
    }

    public sealed class CatalogProfile
    {
        private readonly CatalogPlan plan;
        private readonly Func<CatalogPageRequest, CatalogPage> source;
        private readonly CancellationToken cancellation;

        internal CatalogProfile(string profileId, string scopeId, string readerViewId,
            string[] families, object[] definitions, Func<CatalogPageRequest, CatalogPage> source,
            CancellationToken cancellation, int maximumPageAttempts, int maximumRetainedBytes,
            PolicyAuthority authority)
        {
            plan = new CatalogPlan(profileId, scopeId, readerViewId, families, definitions,
                maximumPageAttempts, maximumRetainedBytes, authority);
            this.source = source;
            this.cancellation = cancellation;
        }

        public CatalogEvidence Collect(CatalogPlan issued)
        {
            if (!Object.ReferenceEquals(plan, issued) || source == null)
                throw CatalogInput.Invalid();
            cancellation.ThrowIfCancellationRequested();
            return new CatalogEvidence(issued, source, cancellation);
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
            if (!Object.ReferenceEquals(plan, issued) || plan.PolicyAuthority != null)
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
            if (!Object.ReferenceEquals(plan, issued) || evidence == null || !Object.ReferenceEquals(plan, evidence.Plan))
                throw CatalogInput.Invalid();
            cancellation.ThrowIfCancellationRequested();
            return new CatalogResult(evidence, cancellation);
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
}
