using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Security.Cryptography;
using System.Text;

namespace ADAnalyzer.Assessment
{
    public sealed class DomainCheck
    {
        public string CheckId { get; private set; }
        private const string ProhibitedMembership = "ACCOUNT.PROHIBITED_GROUP_MEMBERSHIP";
        public string RuleId { get { return Catalog != null ? Catalog.Definition.Id :
            groupGuid.HasValue ? ProhibitedMembership : Rule.RuleId; } }
        public bool AllowPasswordNeverExpires { get; private set; }
        internal AccountRule Rule { get; private set; }
        internal readonly DomainCatalogBinding Catalog;

        private readonly Guid? groupGuid;

        public Guid? GetGroupGuid()
        {
            return groupGuid;
        }

        internal string ObjectFamily { get { return Catalog != null && Catalog.Definition.Family == "Group"
            ? "Groups" : Rule != null && Rule.TargetsComputer ? "Computers" : "Users"; } }

        internal DomainCheck(DomainCatalogBinding catalog)
        {
            Catalog = catalog;
            CheckId = catalog.Definition.CheckId;
            Rule = catalog.Projection;
            AllowPasswordNeverExpires = catalog.AllowExpiry;
        }

        internal DomainCheck(Hashtable fields, bool explicitFamilies)
        {
            CheckId = Profile.TakeText(fields, "CheckId");
            if (CheckId.Length > 128)
                throw new ArgumentException("The Domain check ID exceeds its bound.", "Checks");
            var ruleId = Profile.TakeText(fields, "RuleId");
            if (explicitFamilies && ruleId == ProhibitedMembership)
            {
                string text = fields["GroupGuid"] as string;
                Guid target;
                if (text == null || text.Length != 36 || !Guid.TryParseExact(text, "D", out target) || target == Guid.Empty)
                    throw new ArgumentException("The membership check requires a nonempty GroupGuid.", "Checks");
                groupGuid = target;
                fields.Remove("GroupGuid");
            }
            else
            {
                Rule = AccountRule.Select(ruleId);
                if (!Rule.IsPasswordNeverExpires && Rule.RuleId != "ACCOUNT.PASSWORD_NOT_REQUIRED" &&
                    !(explicitFamilies && (Rule.TargetsComputer || Rule.ReadsPasswordLastSet)))
                    throw new ArgumentException("The Domain profile selects an unsupported check.", "Checks");

                if (fields.ContainsKey("AllowPasswordNeverExpires"))
                {
                    if (!Rule.IsPasswordNeverExpires || !(fields["AllowPasswordNeverExpires"] is bool))
                        throw new ArgumentException("AllowPasswordNeverExpires requires a Boolean and the Password never expires check.");
                    AllowPasswordNeverExpires = (bool)fields["AllowPasswordNeverExpires"];
                    fields.Remove("AllowPasswordNeverExpires");
                }
            }
            if (fields.Count != 0)
                throw new ArgumentException("The Domain check contains unsupported fields.", "Checks");
        }

        internal bool Matches(DomainCheck other)
        {
            return CheckId == other.CheckId && Rule == other.Rule && groupGuid == other.groupGuid &&
                (Catalog == null ? other.Catalog == null :
                    other.Catalog != null && Catalog.Descriptor == other.Catalog.Descriptor) &&
                AllowPasswordNeverExpires == other.AllowPasswordNeverExpires;
        }
    }

    // Bind only reviewed descriptors from the packaged catalog.
    // AccountRule supplies the bit projection. CatalogRule owns every comparison.
    internal sealed class DomainCatalogBinding
    {
        internal readonly CatalogRule Definition;
        internal readonly AccountRule Projection;
        internal readonly bool AllowExpiry;
        internal readonly string Descriptor;

        internal DomainCatalogBinding(Hashtable input, DomainInventory groupPolicy)
        {
            var header = CatalogInput.Map(input, 24);
            string id = CatalogInput.Name(CatalogInput.Require(header, "id"));
            string check = CatalogInput.Name(CatalogInput.Require(header, "configuredCheckId"));
            object enabled = CatalogInput.Require(header, "enabled");
            if (!(enabled is bool)) throw CatalogInput.Invalid();

            // SHA-256 of the typed template, with the configurable values restored to
            // the published defaults. Changes to a predicate require a reviewed new pin.
            switch (id)
            {
                case "group.owner.missing":
                    Descriptor = "0b1c1177b7408734a0884741fa4657924bf0284ef624e2d24d5e978948abc956";
                    break;
                case "group.privileged.foreign.member":
                    Descriptor = "40093436007b851319cded5e83b8f9104ca3e7e265d285751e308e37402f38a0";
                    break;
                case "group.builtin.operators.members":
                    Descriptor = "b96ec06d770db0b30d55263939c6ca0d96f82ec216f0206b8dba6ad7bddc24eb";
                    break;
                case "group.nested":
                    Descriptor = "dfb732ce83d03b72ed7ff901a06c0ce4e1fbf0fb857be7b9ea853ef72025ad88";
                    break;
                case "group.empty":
                    Descriptor = "1cf872bf274af65078d53d469cdfb6f5626681239427cb62f876978503f4a2dc";
                    break;
                case "playbook.hygiene.recorded.group.owner":
                    Descriptor = "902d99ecfc1f8963194d5cf3d1486d28ff0cde3d3507949ca165610ff1c5d94c";
                    break;
                case "account.expiry.flag":
                    Descriptor = "f5b95bc75638d83f44c855308cff4db1a2151985039397594976549a9c9511b0";
                    Projection = AccountRule.PasswordNeverExpires;
                    break;
                case "computer.disabled.flag":
                    Descriptor = "658f4744bbfb4019cabd6a6849819bbb85f9899da1ee4d21541314e2182d4f96";
                    Projection = AccountRule.Select("COMPUTER.DISABLED_STATE");
                    break;
                case "playbook.hygiene.disabled.computer":
                    Descriptor = "3d7a67f13fd63fe0621c3554e3c2ce26c78ef37cb53258292da32b101926f648";
                    Projection = AccountRule.Select("COMPUTER.DISABLED_STATE");
                    break;
                case "playbook.hygiene.disabled.user":
                    Descriptor = "2283b2d74a1c7f21ed01d95ad6802fad4b94f7ee23ea45de26ae6735c955c620";
                    Projection = AccountRule.Select("ACCOUNT.DISABLED_STATE");
                    break;
                case "playbook.attributes.password.not.required":
                    Descriptor = "5a3599e98b53d13d7022e7e820eee3c0998275f8a27eb32d0dea1b3a4bbc054b";
                    Projection = AccountRule.Select("ACCOUNT.PASSWORD_NOT_REQUIRED");
                    break;
                default: throw CatalogInput.Invalid();
            }

            // input is the private map captured by RuleDefinition. Snapshot all nested
            // values in the same traversal that verifies them. Never reread caller data.
            input["configuredCheckId"] = id;
            input["enabled"] = true;
            if (Projection != null && Projection.IsPasswordNeverExpires)
            {
                var parameters = CatalogInput.Map(CatalogInput.Require(header, "parameters"), 1);
                object allowance = CatalogInput.Require(parameters, "allowNeverExpires");
                if (!(allowance is bool)) throw CatalogInput.Invalid();
                AllowExpiry = (bool)allowance;
                input["parameters"] = new Hashtable { { "allowNeverExpires", false } };
            }
            Hashtable verified;
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream))
            using (var sha = SHA256.Create())
            {
                int remaining = 128;
                verified = (Hashtable)Snapshot(input, writer, 0, ref remaining);
                writer.Flush();
                string digest = BitConverter.ToString(sha.ComputeHash(stream.ToArray())).Replace("-", "").ToLowerInvariant();
                if (digest != Descriptor) throw CatalogInput.Invalid();
            }
            verified["configuredCheckId"] = check;
            verified["enabled"] = enabled;
            if (Projection != null && Projection.IsPasswordNeverExpires)
                ((Hashtable)verified["parameters"])["allowNeverExpires"] = AllowExpiry;
            if (Projection != null)
                Definition = new CatalogRule(verified);
            else
            {
                if (groupPolicy == null) throw CatalogInput.Invalid();
                Definition = new CatalogRule(verified, true, groupPolicy);
                if (Definition.NeedsApproval)
                    Descriptor += ":" + GroupApproval(groupPolicy, verified);
            }
        }

        // The worker rebind and coordinator route both compare the descriptor. Include
        // the exact approved list used by this rule, even under an unchanged check ID.
        private string GroupApproval(DomainInventory inventory, Hashtable verified)
        {
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream, new UTF8Encoding(false, true)))
            using (var sha = SHA256.Create())
            {
                writer.Write(inventory.RequestedSource ?? "");
                writer.Write(inventory.RequestedVersion);
                writer.Write(inventory.ApprovalId ?? "");
                writer.Write(inventory.ExpiresUtc.UtcTicks);
                writer.Write(Definition.BlockReason ?? "");
                if (Definition.BlockReason == null)
                {
                    string key = Definition.Id == "group.privileged.foreign.member"
                        ? "Policy.PrivilegedSids" : "approvedOwnerIds";
                    // Both inputs are membership sets. Ordering and SID casing are not settings.
                    var approved = new SortedSet<string>(StringComparer.Ordinal);
                    foreach (var value in (string[])((Hashtable)verified["parameters"])[key])
                        approved.Add(value.ToUpperInvariant());
                    foreach (var value in approved)
                        writer.Write(value);
                }
                writer.Flush();
                return BitConverter.ToString(sha.ComputeHash(stream.ToArray()));
            }
        }

        // Type tags distinguish maps, arrays and scalar types. Counts and UTF-8 byte
        // lengths are little-endian Int32. Map keys are ordinal, arrays remain ordered.
        private static object Snapshot(object value, BinaryWriter writer, int depth, ref int remaining)
        {
            if (depth > 8 || --remaining < 0) throw CatalogInput.Invalid();
            if (value == null)
            {
                writer.Write((byte)'n');
                return null;
            }
            if (value is string)
            {
                if (((string)value).Length > 1024) throw CatalogInput.Invalid();
                byte[] text = new UTF8Encoding(false, true).GetBytes((string)value);
                writer.Write((byte)'s');
                writer.Write(text.Length);
                writer.Write(text);
                return value;
            }
            if (value is bool)
            {
                writer.Write((byte)'b');
                writer.Write((bool)value);
                return value;
            }
            if (value is int)
            {
                writer.Write((byte)'i');
                writer.Write((int)value);
                return value;
            }
            var list = value as object[];
            if (list != null)
            {
                if (list.Length > 16) throw CatalogInput.Invalid();
                writer.Write((byte)'a');
                writer.Write(list.Length);
                var items = new object[list.Length];
                for (int i = 0; i < list.Length; i++)
                    items[i] = Snapshot(list[i], writer, depth + 1, ref remaining);
                return items;
            }
            var map = CatalogInput.Map(value, 24);
            writer.Write((byte)'m');
            writer.Write(map.Count);
            var copy = new Hashtable(StringComparer.Ordinal);
            foreach (string key in new SortedSet<string>(map.Keys, StringComparer.Ordinal))
            {
                Snapshot(key, writer, depth + 1, ref remaining);
                copy.Add(key, Snapshot(map[key], writer, depth + 1, ref remaining));
            }
            return copy;
        }

        internal CatalogDecision Project(Guid subject, Guid collectionId, uint control,
            out bool? enabled, out bool? expiresFlag)
        {
            var facts = new Dictionary<string, object>(StringComparer.Ordinal);
            enabled = expiresFlag = null;
            if (Definition.Fields.Contains("enabled"))
            {
                enabled = (control & AccountRule.AccountDisabled) == 0;
                facts.Add("enabled", enabled.Value);
            }
            if (Projection.IsPasswordNeverExpires)
            {
                expiresFlag = Projection.IsSet(control);
                facts.Add("passwordNeverExpires", expiresFlag.Value);
            }
            else if (Definition.Fields.Contains("passwordNotRequired"))
                facts.Add("passwordNotRequired", Projection.IsSet(control));
            var observation = new CatalogRow(Definition.Family, subject, collectionId, facts);
            var result = Definition.Decide(observation);
            return result;
        }
    }

    // Declarations survive approval and rebinding. Only enabled checks drive reads and evaluation.
    public sealed class RuleDefinition
    {
        internal DomainCheck Check { get; private set; }
        public string CheckId { get { return Check.CheckId; } }
        public string RuleId { get { return Check.RuleId; } }
        public int DefinitionVersion { get; private set; }
        public bool Enabled { get; private set; }
        public string Family { get { return Check.ObjectFamily; } }
        public string AppliesTo { get; private set; }
        public string Operator { get; private set; }
        public object Expected { get; private set; }
        public string Unit { get; private set; }
        public string Severity { get; private set; }
        public string Guidance { get; private set; }

        internal RuleDefinition(object definition, bool explicitFamilies, DomainInventory groupPolicy)
        {
            var fields = AssessmentInput.CaptureNativeMap(definition, 24, "domain check");
            if (fields.ContainsKey("catalog"))
            {
                if (!explicitFamilies)
                    throw CatalogInput.Invalid();
                var catalog = new DomainCatalogBinding(fields, groupPolicy);
                Check = new DomainCheck(catalog);
                DefinitionVersion = 1;
                Enabled = catalog.Definition.Active;
                Severity = catalog.Definition.Severity;
                Guidance = catalog.Definition.Guidance;
                Unit = "Boolean";
                bool expiry = Check.Rule != null && Check.Rule.IsPasswordNeverExpires;
                AppliesTo = expiry ? "Enabled" : Check.Rule == null ? "Catalog" : "All";
                Operator = expiry ? "Allow" : "Equals";
                Expected = expiry ? Check.AllowPasswordNeverExpires : catalog.Definition.Kind == "decision";
                return;
            }
            if (fields.Count > 11)
                throw new ArgumentException("The domain check has too many fields.", "definition");
            DefinitionVersion = fields.ContainsKey("DefinitionVersion")
                ? DomainSettings.TakeLimit(fields, "DefinitionVersion", 1)
                : 0;
            Enabled = true;
            Severity = "Review";
            Guidance = "Review the observation with its owner.";
            if (DefinitionVersion == 0)
            {
                if (fields.Count > 3)
                    throw new ArgumentException("The domain check has too many fields.", "definition");
                Check = new DomainCheck(fields, explicitFamilies);
                DescribeCheck();
                return;
            }

            if (!explicitFamilies || !(fields["Enabled"] is bool))
                throw new ArgumentException("Versioned checks require explicit families and a Boolean Enabled.", "Checks");
            Enabled = (bool)fields["Enabled"];
            fields.Remove("Enabled");
            string family = Profile.TakeText(fields, "Family");
            string applies = Profile.TakeText(fields, "AppliesTo");
            string comparison = Profile.TakeText(fields, "Operator");
            string unit = Profile.TakeText(fields, "Unit");
            Severity = Profile.TakeText(fields, "Severity");
            Guidance = Profile.TakeText(fields, "Guidance");
            if (Guidance.Length > 512 || (Severity != "Review" && Severity != "Low" &&
                Severity != "Medium" && Severity != "High" && Severity != "Critical"))
                throw new ArgumentException("Invalid check severity or guidance.", "Checks");

            object expected = fields["Expected"];
            fields.Remove("Expected");
            if (fields.Count != 2 || !fields.ContainsKey("RuleId") || !fields.ContainsKey("CheckId"))
                throw new ArgumentException("Invalid versioned Domain check fields.", "Checks");

            // Translate only the parameters supported by the selected typed evaluator.
            string ruleId = fields["RuleId"] as string;
            if (ruleId == "ACCOUNT.PASSWORD_NEVER_EXPIRES")
                fields.Add("AllowPasswordNeverExpires", expected);
            if (ruleId == "ACCOUNT.PROHIBITED_GROUP_MEMBERSHIP")
                fields.Add("GroupGuid", expected);
            Check = new DomainCheck(fields, true);
            DescribeCheck();
            if (family != Family || applies != AppliesTo || comparison != Operator || unit != Unit ||
                (!Check.GetGroupGuid().HasValue && !Expected.Equals(expected)))
                throw new ArgumentException("The definition is incompatible with the selected rule.", "Checks");
        }

        private void DescribeCheck()
        {
            Guid? group = Check.GetGroupGuid();
            if (group.HasValue)
            {
                AppliesTo = "All";
                Operator = "Contains";
                Unit = "Guid";
                Expected = group.Value;
                return;
            }
            AppliesTo = Check.Rule.AppliesTo(false) ? "All" : "Enabled";
            Unit = "Boolean";
            Operator = Check.Rule.IsPasswordNeverExpires ? "Allow" : "Equals";
            Expected = Check.Rule.IsPasswordNeverExpires
                ? Check.AllowPasswordNeverExpires
                : !Check.Rule.TargetsComputer;
        }

        internal bool Matches(RuleDefinition other)
        {
            return DefinitionVersion == other.DefinitionVersion && Enabled == other.Enabled &&
                Check.Matches(other.Check) && Severity == other.Severity && Guidance == other.Guidance;
        }
    }

    public sealed class DomainLimits
    {
        public int? DeadlineMilliseconds { get; private set; }
        public int? MaximumProviderAttempts { get; private set; }
        public int? MaximumAllocationBytes { get; private set; }

        internal DomainLimits(object definition)
        {
            var fields = AssessmentInput.CaptureNativeMap(definition, 3, "Domain limits");
            if (fields.Count == 0)
                throw new ArgumentException("Select at least one Domain limit.", "Limits");
            if (fields.Contains("DeadlineMilliseconds"))
                DeadlineMilliseconds = DomainSettings.TakeLimit(fields, "DeadlineMilliseconds", int.MaxValue);
            if (fields.Contains("MaximumProviderAttempts"))
                MaximumProviderAttempts = DomainSettings.TakeLimit(fields, "MaximumProviderAttempts", int.MaxValue);
            if (fields.Contains("MaximumAllocationBytes"))
                MaximumAllocationBytes = DomainSettings.TakeLimit(fields, "MaximumAllocationBytes", 512 * 1024 * 1024);
            if (fields.Count != 0)
                throw new ArgumentException("The Domain limits contain unsupported fields.", "Limits");
        }

        internal bool Matches(DomainLimits other)
        {
            return other != null && DeadlineMilliseconds == other.DeadlineMilliseconds &&
                MaximumProviderAttempts == other.MaximumProviderAttempts &&
                MaximumAllocationBytes == other.MaximumAllocationBytes;
        }
    }

    public sealed class DomainSettings
    {
        private const int MaximumPageSize = 128;
        private const int StandardPageLimit = 32;
        private const int ExpandedPageLimit = 1024;
        private const int ExpandedRowLimit = 100000;

        public ReadOnlyCollection<DomainCheck> Checks { get; private set; }
        private readonly ReadOnlyCollection<RuleDefinition> declarations;

        public ReadOnlyCollection<RuleDefinition> GetDeclaredChecks()
        {
            return declarations;
        }

        public int PageSize { get; private set; }
        public int MaximumPages { get; private set; }
        internal int MaximumRows { get; private set; }
        internal ReadOnlyCollection<string> ExplicitFamilies { get; private set; }
        internal bool ReadsMembership { get; private set; }
        // Earlier profiles retain their original envelope and opt-in budget receipts.
        internal bool ExpandedCatalog { get { return declarations.Count > 3; } }
        internal bool IncludesGroups { get { return ExplicitFamilies != null && ExplicitFamilies.Contains("Groups"); } }
        internal bool IncludesGpos { get { return ExplicitFamilies != null && ExplicitFamilies.Contains("GPOs"); } }

        internal static bool IsInventoryFamily(string family)
        {
            return family == "Groups" || family == "GPOs";
        }

        public ReadOnlyCollection<string> GetObjectFamilies()
        {
            return ExplicitFamilies ?? Array.AsReadOnly(new[] { "Users" });
        }

        internal bool OneLevel { get; private set; }

        private readonly DomainLimits limits;

        public DomainLimits GetLimits()
        {
            return limits;
        }

        internal readonly PopulationBinding Population;

        internal bool AssessesGroups { get; private set; }
        internal DateTimeOffset GroupApprovalEnd { get; private set; }

        internal ReadOnlyCollection<string> GroupProperties(bool expired)
        {
            var properties = new List<string> { "objectGUID", "objectClass", "objectCategory", "distinguishedName" };
            if (!AssessesGroups)
            {
                if (ReadsMembership) properties.AddRange(new[] { "objectSid", "memberOf" });
                return Plan.Freeze(properties);
            }
            var fields = new HashSet<string>(StringComparer.Ordinal);
            foreach (var check in Checks)
                if (check.ObjectFamily == "Groups" && check.Catalog.Definition.ApprovalFailure(expired) == null)
                    fields.UnionWith(check.Catalog.Definition.Fields);
            if (fields.Contains("sid") || fields.Contains("groupSid")) properties.Add("objectSid");
            if (fields.Contains("managedBy.empty") || fields.Contains("managerId")) properties.Add("managedBy");
            if (fields.Contains("members.count") || fields.Contains("foreignSecurityPrincipalMembers.count"))
                properties.Add("member");
            if (fields.Contains("memberOf.count")) properties.Add("memberOf");
            return Plan.Freeze(properties);
        }

        internal DomainSettings(IDictionary fields, Profile profile, object approvedInventory)
        {
            if (fields.Contains("Limits"))
            {
                limits = new DomainLimits(fields["Limits"]);
                fields.Remove("Limits");
            }
            ReadPagingPolicy(fields);
            if (fields.Contains("ObjectFamilies"))
                ExplicitFamilies = TakeFamilies(fields);
            if (!UsesAutomaticPaging() && ExplicitFamilies != null && MaximumPages < ExplicitFamilies.Count)
                throw new ArgumentException("MaximumPages must allow an initial request for every selected object family.");

            object input = fields["Checks"];
            if (input == null || (input.GetType() != typeof(object[]) &&
                input.GetType() != typeof(Hashtable[]) && input.GetType() != typeof(OrderedDictionary[])))
                throw new ArgumentException(ExplicitFamilies == null
                    ? "The Domain checks require a native array of two check definitions."
                    : "The selected object families require a native array of check definitions.", "Checks");
            var definitions = (object[])input;
            if (ExplicitFamilies == null && definitions.Length != 2)
                throw new ArgumentException("Select two distinct supported Domain checks.", "Checks");
            bool inventoryOnly = ExplicitFamilies != null &&
                System.Linq.Enumerable.All(ExplicitFamilies, IsInventoryFamily);
            if (ExplicitFamilies != null && !inventoryOnly && definitions.Length < 1)
                throw new ArgumentException("Select one to three checks for the requested object families.", "Checks");
            if (definitions.Length > CatalogPlan.MaximumDeclarations)
                throw new ArgumentException("Too many Domain check declarations.", "Checks");

            DomainInventory policy = null;
            if (IncludesGroups && fields.Contains("PopulationAuthorityId"))
            {
                policy = new DomainInventory(approvedInventory, profile.ScopeId, profile.NamingContext,
                    DateTimeOffset.UtcNow, scopedGroupOwners: true);
                if (fields.Contains("InventorySourceId") || fields.Contains("InventoryVersion"))
                {
                    string source = Profile.TakeText(fields, "InventorySourceId");
                    int revision = TakeLimit(fields, "InventoryVersion", int.MaxValue);
                    policy.RequireSource(source, revision);
                }
                GroupApprovalEnd = policy.ExpiresUtc;
            }
            else if (approvedInventory != null)
                throw new ArgumentException("An approved inventory requires Group assessment.");

            var declared = new List<RuleDefinition>(definitions.Length);
            var checks = new List<DomainCheck>(definitions.Length);
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var checkedFamilies = new HashSet<string>(StringComparer.Ordinal);
            foreach (object definition in definitions)
            {
                var declaration = new RuleDefinition(definition, ExplicitFamilies != null, policy);
                if (declaration.Check.Catalog == null && definitions.Length > 3)
                    throw new ArgumentException("Select one to three checks for the requested object families.", "Checks");
                if (declared.Count != 0 && (declared[0].DefinitionVersion != declaration.DefinitionVersion ||
                    (declared[0].Check.Catalog == null) != (declaration.Check.Catalog == null)))
                    throw new ArgumentException("Use one check definition format per Domain profile.", "Checks");
                if (declaration.Check.Catalog != null &&
                    ((IncludesGroups && policy == null) || IncludesGpos || fields.Contains("SearchScope")))
                    throw new ArgumentException("Select supported subtree assessment families.", "Checks");
                declared.Add(declaration);
                var check = declaration.Check;
                if (!ids.Add(check.CheckId))
                    throw new ArgumentException("The Domain checks require unique IDs and distinct effective configurations.", "Checks");
                if (!declaration.Enabled)
                    continue;
                if (check.GetGroupGuid().HasValue)
                {
                    if (!IncludesGroups)
                        throw new ArgumentException("Membership requires the Users and Groups families.", "ObjectFamilies");
                    ReadsMembership = true;
                }
                if (checks.Exists(existing =>
                    existing.Rule == check.Rule && existing.GetGroupGuid() == check.GetGroupGuid() &&
                    (check.ObjectFamily != "Groups" || (existing.RuleId == check.RuleId &&
                        (existing.Catalog.Definition.BlockReason != null || check.Catalog.Definition.BlockReason != null ||
                         existing.Catalog.Descriptor == check.Catalog.Descriptor))) &&
                    existing.AllowPasswordNeverExpires == check.AllowPasswordNeverExpires))
                    throw new ArgumentException("The Domain checks require unique IDs and distinct effective configurations.", "Checks");
                checkedFamilies.Add(check.ObjectFamily);
                checks.Add(check);
            }
            AssessesGroups = checkedFamilies.Contains("Groups");
            if (policy != null)
                policy.ReleaseInputs();
            if (ExplicitFamilies != null && !checkedFamilies.SetEquals(
                System.Linq.Enumerable.Where(ExplicitFamilies, family => !IsInventoryFamily(family) ||
                    (family == "Groups" && policy != null))))
                throw new ArgumentException("The Domain checks must match the selected object families.", "Checks");

            if (fields.Contains("SearchScope"))
            {
                if ((fields["SearchScope"] as string) != "OneLevel" || ExplicitFamilies == null ||
                    ExplicitFamilies.Count != 1 || ExplicitFamilies[0] != "Users" ||
                    checks.Exists(check => check.Rule != AccountRule.PasswordNeverExpires))
                    throw new ArgumentException("OneLevel requires explicit Users and Password never expires checks.");
                fields.Remove("SearchScope");
                OneLevel = true;
            }
            if (fields.Contains("PopulationAuthorityId"))
            {
                if (OneLevel || ExplicitFamilies == null || IncludesGroups != AssessesGroups || IncludesGpos ||
                    checks.Count == 0 || checks.Exists(check => check.Catalog == null))
                    throw new ArgumentException("Population authority requires subtree catalog checks.");
                var issuer = Profile.TakeText(fields, "PopulationAuthorityId");
                if (StringComparer.OrdinalIgnoreCase.Equals(issuer, profile.ReaderIdentity) ||
                    StringComparer.OrdinalIgnoreCase.Equals(issuer, profile.DirectoryAuthority))
                    throw new ArgumentException("Population evidence requires an independent authority.");
                Population = new PopulationBinding(new Hashtable {
                    { "SourceId", profile.SourceId }, { "AuthorityId", issuer }
                }, profile.ReaderViewId);
            }
            declarations = Plan.Freeze(declared);
            Checks = Plan.Freeze(checks);
            fields.Remove("Checks");
        }

        private void ReadPagingPolicy(IDictionary fields)
        {
            if (!fields.Contains("MaximumPages") && !fields.Contains("MaximumRows"))
            {
                // Zero is reserved for omitted totals. Explicit limits must still be positive.
                PageSize = fields.Contains("PageSize") ? TakeLimit(fields, "PageSize", MaximumPageSize) : MaximumPageSize;
                return;
            }

            PageSize = TakeLimit(fields, "PageSize", MaximumPageSize);
            bool usesExpandedBudget = fields.Contains("MaximumRows");
            MaximumPages = TakeLimit(fields, "MaximumPages", usesExpandedBudget ? ExpandedPageLimit : StandardPageLimit);
            int pageRowCapacity = PageSize * MaximumPages;
            int rowLimit = ExpandedRowLimit;
            object requestedRows = fields["MaximumRows"];
            if (requestedRows is int && (int)requestedRows > ExpandedRowLimit && fields.Contains("ObjectFamilies"))
            {
                // Increase only explicit multi-family budgets, within the Plan's existing page envelope.
                ExplicitFamilies = TakeFamilies(fields);
                if (ExplicitFamilies.Count > 1)
                    rowLimit = Math.Max(ExpandedRowLimit, pageRowCapacity);
            }

            MaximumRows = usesExpandedBudget ? TakeLimit(fields, "MaximumRows", rowLimit) : pageRowCapacity;
        }

        public bool UsesAutomaticPaging()
        {
            return MaximumPages == 0;
        }

        public int GetMaximumRows()
        {
            return MaximumRows;
        }

        internal bool Matches(DomainSettings candidate)
        {
            if (candidate == null || OneLevel != candidate.OneLevel ||
                (Population == null ? candidate.Population != null :
                    candidate.Population == null || Population.AuthorityId != candidate.Population.AuthorityId) ||
                PageSize != candidate.PageSize || MaximumPages != candidate.MaximumPages ||
                MaximumRows != candidate.MaximumRows || declarations.Count != candidate.declarations.Count ||
                (limits == null ? candidate.limits != null : !limits.Matches(candidate.limits)) ||
                (ExplicitFamilies == null) != (candidate.ExplicitFamilies == null))
                return false;
            if (ExplicitFamilies != null && !System.Linq.Enumerable.SequenceEqual(ExplicitFamilies, candidate.ExplicitFamilies))
                return false;
            for (int index = 0; index < declarations.Count; index++)
            {
                if (!declarations[index].Matches(candidate.declarations[index]))
                    return false;
            }
            return true;
        }

        internal static bool IsRequested(object definition)
        {
            if (definition != null && definition.GetType() == typeof(PSObject))
                definition = ((PSObject)definition).ImmediateBaseObject;
            if (definition == null || (definition.GetType() != typeof(Hashtable) &&
                definition.GetType() != typeof(OrderedDictionary)))
                return false;
            foreach (DictionaryEntry entry in (IDictionary)definition)
            {
                if (StringComparer.OrdinalIgnoreCase.Equals(entry.Key as string, "Scope"))
                    return StringComparer.Ordinal.Equals(entry.Value as string, "Domain");
            }
            return false;
        }

        internal static Hashtable Capture(object definition)
        {
            object value = definition != null && definition.GetType() == typeof(PSObject)
                ? ((PSObject)definition).ImmediateBaseObject : definition;
            int maximumFields = 14;
            if (value != null && (value.GetType() == typeof(Hashtable) ||
                value.GetType() == typeof(OrderedDictionary)))
            {
                var source = (IDictionary)value;
                if (source.Count >= 15 && source.Count <= 20)
                {
                    foreach (DictionaryEntry entry in source)
                    {
                        if (StringComparer.OrdinalIgnoreCase.Equals(entry.Key as string, "ObjectFamilies") ||
                            StringComparer.OrdinalIgnoreCase.Equals(entry.Key as string, "Limits") ||
                            StringComparer.OrdinalIgnoreCase.Equals(entry.Key as string, "InventorySourceId") ||
                            StringComparer.OrdinalIgnoreCase.Equals(entry.Key as string, "InventoryVersion") ||
                            StringComparer.OrdinalIgnoreCase.Equals(entry.Key as string, "PopulationAuthorityId") ||
                            StringComparer.OrdinalIgnoreCase.Equals(entry.Key as string, "SearchScope"))
                            maximumFields++;
                    }
                }
            }
            var fields = AssessmentInput.CaptureNativeMap(definition, maximumFields, "Domain profile");
            if (fields.Contains("ObjectFamilies") && fields.Contains("SubjectGuid"))
                throw new ArgumentException("Explicit Domain profiles select object families without a subject GUID.", "SubjectGuid");
            int extraFields = (fields.Contains("MaximumRows") ? 1 : 0) + (fields.Contains("ObjectFamilies") ? 1 : 0);
            if (fields.Contains("Limits"))
                extraFields++;
            if (fields.Contains("SearchScope"))
                extraFields++;
            if (fields.Contains("PopulationAuthorityId"))
                extraFields++;
            if (fields.Contains("InventorySourceId")) extraFields++;
            if (fields.Contains("InventoryVersion")) extraFields++;
            if (fields.Count > 13 + extraFields)
                throw new ArgumentException("The Domain profile has too many fields.", "definition");
            foreach (DictionaryEntry field in fields)
            {
                string name = (string)field.Key;
                if (StringComparer.OrdinalIgnoreCase.Equals(name, "Checks") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "Limits") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "PageSize") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "MaximumPages") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "ObjectFamilies") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "InventoryVersion") ||
                    StringComparer.OrdinalIgnoreCase.Equals(name, "MaximumRows"))
                    continue;
                var text = field.Value as string;
                if (text == null || text.Length > 4096)
                    throw new ArgumentException("The Domain profile contains an unsupported field value.", "definition");
            }
            return fields;
        }

        private static ReadOnlyCollection<string> TakeFamilies(IDictionary fields)
        {
            object input = fields["ObjectFamilies"];
            if (input == null || (input.GetType() != typeof(object[]) && input.GetType() != typeof(string[])))
                throw new ArgumentException("ObjectFamilies requires a native array.", "ObjectFamilies");
            var selected = (object[])input;
            if (selected.Length < 1 || selected.Length > 4)
                throw new ArgumentException("Select up to four supported object families.", "ObjectFamilies");

            var families = new List<string>(selected.Length);
            foreach (object selection in selected)
            {
                var family = selection as string;
                if ((family != "Users" && family != "Computers" && !IsInventoryFamily(family)) || families.Contains(family))
                    throw new ArgumentException("ObjectFamilies must contain distinct supported family names.", "ObjectFamilies");
                families.Add(family);
            }
            fields.Remove("ObjectFamilies");
            return Plan.Freeze(families);
        }

        internal static int TakeLimit(IDictionary fields, string name, int maximum)
        {
            object supplied = fields[name];
            if (!(supplied is int) || (int)supplied < 1 || (int)supplied > maximum)
                throw new ArgumentException("Select a positive Domain limit within the supported bound.", name);
            fields.Remove(name);
            return (int)supplied;
        }
    }

    internal interface IInventoryRecord
    {
        Guid? ObjectGuid { get; }
        string ObjectFamily { get; }
        long TextLength { get; }
        bool IsInScope(string searchBase);
    }

    // The typed provider resolves direct links within the approved view. A missing
    // range can still prove a positive, but can never prove absence.
    public sealed class MembershipLinks
    {
        internal readonly object Dispatch;
        internal readonly Guid Subject;
        internal readonly string Sid;
        internal readonly string Domain;
        internal readonly Guid[] Parents;
        internal readonly bool Complete;

        internal MembershipLinks(object dispatch, Guid subject, string sid, Guid[] parents, bool complete)
        {
            Dispatch = dispatch;
            Subject = subject;
            Domain = DomainPrefix(sid);
            if (Domain != null)
                Sid = sid;

            if (parents != null && parents.Length <= 32)
            {
                Parents = (Guid[])parents.Clone();
                Complete = complete;
            }
            else
                Parents = new Guid[0];
        }

        private static string DomainPrefix(string sid)
        {
            if (sid == null || sid.Length > 64 || !sid.StartsWith("S-1-5-21-", StringComparison.Ordinal))
                return null;
            var parts = sid.Split('-');
            if (parts.Length != 8)
                return null;
            for (int i = 4; i < parts.Length; i++)
            {
                uint value;
                if (!uint.TryParse(parts[i], System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out value) ||
                    value.ToString(System.Globalization.CultureInfo.InvariantCulture) != parts[i] ||
                    (i == 7 && value == 0))
                    return null;
            }
            return sid.Substring(0, sid.LastIndexOf('-') + 1);
        }
    }

    internal sealed class MembershipIndex
    {
        private sealed class Group
        {
            internal readonly MembershipLinks Links;
            internal readonly List<Group> Children = new List<Group>();
            internal bool Incomplete;
            internal bool ReachesTarget;

            internal Group(MembershipLinks links)
            {
                Links = links;
                Incomplete = !links.Complete;
            }
        }

        private readonly Dictionary<string, Guid> subjects = new Dictionary<string, Guid>(StringComparer.Ordinal);
        private readonly Dictionary<Guid, Group> groups = new Dictionary<Guid, Group>();
        private readonly bool groupsComplete;
        private Group target;

        internal MembershipIndex(DomainCollection collection)
        {
            var family = System.Linq.Enumerable.First(collection.GetFamilyEvidence(), item => item.ObjectFamily == "Groups");
            groupsComplete = family.Coverage == "Complete";
            foreach (var row in collection.Rows)
            {
                var links = row.Membership;
                if (links == null || links.Sid == null)
                    continue;
                subjects[links.Sid] = subjects.ContainsKey(links.Sid) || collection.AmbiguousSubjects.Contains(links.Subject)
                    ? Guid.Empty : links.Subject;
            }

            int end = family.FirstRowIndex + family.ObservedRowCount;
            for (int i = family.FirstRowIndex; i < end; i++)
            {
                var links = collection.Rows[i].Membership;
                if (Unique(links))
                    groups.Add(links.Subject, new Group(links));
            }

            var unknown = new Queue<Group>();
            foreach (var group in groups.Values)
            {
                foreach (var parent in group.Links.Parents)
                {
                    Group resolved;
                    if (groups.TryGetValue(parent, out resolved) && resolved.Links.Domain == group.Links.Domain)
                        resolved.Children.Add(group);
                    else
                        group.Incomplete = true;
                }
                if (group.Incomplete)
                    unknown.Enqueue(group);
            }

            // Only descendants depend on a missing edge. A cycle visits each group at most once.
            while (unknown.Count > 0)
            {
                foreach (var child in unknown.Dequeue().Children)
                {
                    if (child.Incomplete)
                        continue;
                    child.Incomplete = true;
                    unknown.Enqueue(child);
                }
            }
        }

        private bool Unique(MembershipLinks links)
        {
            Guid subject;
            return links != null && links.Sid != null && subjects.TryGetValue(links.Sid, out subject) &&
                subject != Guid.Empty && subject == links.Subject;
        }

        internal void Select(Guid targetGuid)
        {
            if (!groups.TryGetValue(targetGuid, out target))
                return;

            foreach (var group in groups.Values)
                group.ReachesTarget = false;
            var pending = new Queue<Group>();
            target.ReachesTarget = true;
            pending.Enqueue(target);
            while (pending.Count > 0)
            {
                foreach (var child in pending.Dequeue().Children)
                {
                    if (child.ReachesTarget)
                        continue;
                    child.ReachesTarget = true;
                    pending.Enqueue(child);
                }
            }
        }

        internal AccountResult Decide(Guid subject, MembershipLinks links, int? primaryGroupId, bool usersComplete)
        {
            if (target == null || !Unique(links) || links.Domain != target.Links.Domain)
                return Unverified(subject);

            bool complete = usersComplete && groupsComplete && links.Complete;
            bool nested = false;
            foreach (var parent in links.Parents)
            {
                Group group;
                if (!groups.TryGetValue(parent, out group) || group.Links.Domain != links.Domain)
                {
                    complete = false;
                    continue;
                }
                if (group == target)
                    return new AccountResult("Finding", "DirectGroupMembership", subject);
                nested |= group.ReachesTarget;
                complete &= !group.Incomplete;
            }

            Guid primary;
            Group resolved;
            if (primaryGroupId > 0 && subjects.TryGetValue(
                links.Domain + primaryGroupId.Value.ToString(System.Globalization.CultureInfo.InvariantCulture), out primary) &&
                groups.TryGetValue(primary, out resolved))
            {
                if (resolved == target)
                    return new AccountResult("Finding", "PrimaryGroupMembership", subject);
                nested |= resolved.ReachesTarget;
                complete &= !resolved.Incomplete;
            }
            else
                complete = false;

            if (nested)
                return new AccountResult("Finding", "NestedGroupMembership", subject);
            return complete
                ? new AccountResult("ScopedNonfinding", "GroupMembershipAbsent", subject)
                : Unverified(subject);
        }

        private static AccountResult Unverified(Guid subject)
        {
            return new AccountResult("Unknown", "GroupMembershipUnverified", subject);
        }
    }

    public sealed class GroupRecord : IInventoryRecord
    {
        private readonly bool groupClass;
        private readonly string category;

        public Guid? ObjectGuid { get; private set; }
        public string DistinguishedName { get; private set; }

        internal MembershipLinks Membership { get; private set; }

        public GroupRecord(Guid? objectGuid, string distinguishedName, string[] objectClasses, string objectCategory,
            MembershipLinks membership)
            : this(objectGuid, distinguishedName, objectClasses, objectCategory)
        {
            Membership = membership;
        }

        public GroupRecord(Guid? objectGuid, string distinguishedName, string[] objectClasses, string objectCategory)
        {
            ObjectGuid = objectGuid;
            DistinguishedName = distinguishedName;
            category = objectCategory;
            if (objectClasses != null && objectClasses.Length <= 16)
            {
                foreach (string value in objectClasses)
                {
                    if (string.IsNullOrWhiteSpace(value) ||
                        StringComparer.OrdinalIgnoreCase.Equals(value, "groupPolicyContainer") ||
                        StringComparer.OrdinalIgnoreCase.Equals(value, "user") ||
                        StringComparer.OrdinalIgnoreCase.Equals(value, "computer") ||
                        StringComparer.OrdinalIgnoreCase.Equals(value, "contact"))
                    {
                        groupClass = false;
                        break;
                    }
                    if (StringComparer.OrdinalIgnoreCase.Equals(value, "group"))
                        groupClass = true;
                }
            }
        }

        // Direct Group evidence is separate from membership navigation and inventory-only rows.
        internal GroupFacts Facts { get; private set; }

        public static GroupRecord Observe(Guid objectGuid, string distinguishedName, string[] objectClasses,
            string objectCategory, object observed)
        {
            return new GroupRecord(objectGuid, distinguishedName, objectClasses, objectCategory)
                { Facts = new GroupFacts(observed) };
        }

        string IInventoryRecord.ObjectFamily { get { return "Groups"; } }
        long IInventoryRecord.TextLength
        {
            get { return (long)DistinguishedName.Length + category.Length + (Facts == null ? 0 : Facts.Reservation); }
        }

        bool IInventoryRecord.IsInScope(string searchBase)
        {
            return ObjectGuid.HasValue && ObjectGuid.Value != Guid.Empty && groupClass &&
                DistinguishedName != null && DistinguishedName.Length <= 4096 &&
                category != null && category.Length <= 4096 && DirectoryName.IsGroupCategory(category) &&
                DirectoryName.IsDomainObject(DistinguishedName, searchBase);
        }
    }

    internal sealed class GroupFacts
    {
        private readonly string sid, groupSid, owner, bindingSid;
        private readonly Guid? manager;
        private readonly bool absent;
        private readonly object count, parents, foreign;

        internal long Reservation
        {
            get { return 256L + (sid ?? "").Length + (groupSid ?? "").Length + (owner ?? "").Length; }
        }

        internal GroupFacts(object observed)
        {
            var fields = CatalogInput.Map(observed, 9);
            object value;
            if (fields.TryGetValue("sid", out value)) sid = Text(value, 184);
            if (fields.TryGetValue("groupSid", out value)) groupSid = Text(value, 184);
            // Conflicting aliases on a single row cannot disprove another object's valid SID.
            bindingSid = sid ?? groupSid;
            if (sid != null && groupSid != null && !StringComparer.OrdinalIgnoreCase.Equals(sid, groupSid))
            {
                if (!UserRightPolicy.ValidSid(sid)) bindingSid = groupSid;
                else if (UserRightPolicy.ValidSid(groupSid)) bindingSid = null;
            }
            object id;
            bool known = fields.TryGetValue("managerId", out id);
            if (fields.TryGetValue("managedBy", out value))
            {
                absent = value == null && known && id == null;
                owner = Text(value, 4096);
                Guid exact;
                if (id is Guid) exact = (Guid)id;
                else Guid.TryParseExact(id as string, "D", out exact);
                if (exact != Guid.Empty) manager = exact;
            }
            // A range or a truncated response cannot prove the size of a relationship.
            if (fields.TryGetValue("membersComplete", out value) && true.Equals(value))
            {
                count = Count(fields, "members.count");
                foreign = Count(fields, "foreignSecurityPrincipalMembers.count");
            }
            if (fields.TryGetValue("memberOfComplete", out value) && true.Equals(value))
                parents = Count(fields, "memberOf.count");
        }

        private static string Text(object value, int limit)
        {
            var text = value as string;
            return text == null || text.Length > limit ? null : text;
        }

        private static object Count(Dictionary<string, object> fields, string key)
        {
            object value;
            if (!fields.TryGetValue(key, out value)) return null;
            if (value is int && (int)value >= 0) return (int)value;
            if (value is long && (long)value >= 0)
                return (long)value <= int.MaxValue ? (object)(int)(long)value : value;
            return null;
        }

        // Seal only input-specific disputes. A later alias must not invalidate a separate count or owner-presence fact.
        internal static void Reconcile(List<DomainRow> rows, string scope, bool sharedCohort)
        {
            var sids = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
            var owners = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
            var names = new Dictionary<Guid, string>();
            foreach (var item in rows)
            {
                var row = item as DomainGroupRow;
                if (row == null || !row.ReaderViewVerified || row.Group.Facts == null) continue;
                var facts = row.Group.Facts;
                if (row.SidQualified && facts.bindingSid != null)
                    Observe(sids, facts.bindingSid, row.ObjectGuid.Value);
                if (row.ManagerQualified && facts.manager.HasValue && DirectoryName.IsDomainObject(facts.owner, scope))
                {
                    Observe(owners, facts.owner, facts.manager.Value);
                    string name;
                    names[facts.manager.Value] = names.TryGetValue(facts.manager.Value, out name) &&
                        !StringComparer.OrdinalIgnoreCase.Equals(name, facts.owner) ? null : facts.owner;
                }
            }

            // Cross-family evidence can disprove a link in this cohort. Missing peers prove nothing.
            if (sharedCohort && names.Count != 0)
            {
                foreach (var item in rows)
                {
                    if (!item.ReaderViewVerified || !item.ObjectGuid.HasValue) continue;
                    var account = item as DomainAccountRow;
                    var group = item as DomainGroupRow;
                    var dn = account != null ? account.Account.DistinguishedName :
                        group == null ? null : group.Group.DistinguishedName;
                    if (dn == null) continue;
                    Guid id = item.ObjectGuid.Value;
                    if (owners.ContainsKey(dn)) Observe(owners, dn, id);
                    string name;
                    if (names.TryGetValue(id, out name) && !StringComparer.OrdinalIgnoreCase.Equals(name, dn))
                        names[id] = null;
                }
            }

            foreach (var item in rows)
            {
                var row = item as DomainGroupRow;
                if (row == null || !row.ReaderViewVerified || row.Group.Facts == null) continue;
                var facts = row.Group.Facts;
                if (row.SidQualified && facts.bindingSid != null && sids[facts.bindingSid] == Guid.Empty)
                    row.SidQualified = false;
                if (row.ManagerQualified && facts.manager.HasValue)
                {
                    Guid known;
                    string name;
                    row.ManagerQualified = facts.owner != null && owners.TryGetValue(facts.owner, out known) &&
                        known == facts.manager.Value && names.TryGetValue(known, out name) && name != null;
                }
            }
        }

        private static void Observe(Dictionary<string, Guid> ids, string key, Guid value)
        {
            Guid known;
            ids[key] = ids.TryGetValue(key, out known) && known != value ? Guid.Empty : value;
        }

        internal CatalogRow Project(DomainGroupRow row, Guid collectionId, string scope, CatalogRule rule)
        {
            var group = row.Group;
            var facts = new Dictionary<string, object>(StringComparer.Ordinal);
            if (row.SidQualified && sid != null) facts.Add("sid", sid);
            if (row.SidQualified && groupSid != null) facts.Add("groupSid", groupSid);
            string location = rule.Fields.Contains("orgUnit.L0") ? DirectoryName.GroupContainer(group.DistinguishedName) : null;
            if (location != null) facts.Add("orgUnit.L0", location);
            if (absent || (owner != null && DirectoryName.IsDomainObject(owner, scope)))
            {
                facts.Add("managedBy.empty", absent);
                facts.Add("managerAssigned", !absent);
                if (row.ManagerQualified && !absent && manager.HasValue) facts.Add("managerId", manager.Value.ToString("D"));
            }
            if (count != null) facts.Add("members.count", count);
            if (parents != null) facts.Add("memberOf.count", parents);
            if (foreign != null) facts.Add("foreignSecurityPrincipalMembers.count", foreign);
            return new CatalogRow("Group", group.ObjectGuid.Value, collectionId, facts, rule);
        }
    }

    public sealed class GroupPage
    {
        internal DomainPage Evidence { get; private set; }

        private GroupPage(DomainPage evidence)
        {
            Evidence = evidence;
        }

        internal static GroupPage Capture(DirectoryRequest request, GroupRecord[] rows, bool terminal,
            bool readerViewVerified, DateTimeOffset observedAt, string nextToken)
        {
            return new GroupPage(DomainPage.CaptureInventory(request, rows, terminal, readerViewVerified, observedAt, nextToken));
        }

        internal static GroupPage Refuse(DirectoryRequest request, bool denied)
        {
            return new GroupPage(DomainPage.Unavailable(request, denied, null));
        }
    }

    public sealed class GpoRecord : IInventoryRecord
    {
        private readonly bool policyClass;

        public Guid? ObjectGuid { get; private set; }
        public Guid? PolicyGuid { get; private set; }
        public string DistinguishedName { get; private set; }

        public GpoRecord(Guid? objectGuid, string policyName, string distinguishedName, string[] objectClasses)
        {
            ObjectGuid = objectGuid;
            DistinguishedName = distinguishedName;
            Guid policy;
            if (policyName != null && policyName.Length == 38 && Guid.TryParseExact(policyName, "B", out policy))
                PolicyGuid = policy;
            if (objectClasses != null && objectClasses.Length <= 16)
            {
                foreach (string value in objectClasses)
                {
                    if (StringComparer.OrdinalIgnoreCase.Equals(value, "groupPolicyContainer"))
                        policyClass = true;
                    else if (!StringComparer.OrdinalIgnoreCase.Equals(value, "top") &&
                        !StringComparer.OrdinalIgnoreCase.Equals(value, "container"))
                    {
                        policyClass = false;
                        break;
                    }
                }
            }
        }

        string IInventoryRecord.ObjectFamily { get { return "GPOs"; } }
        long IInventoryRecord.TextLength { get { return DistinguishedName.Length; } }

        bool IInventoryRecord.IsInScope(string searchBase)
        {
            return ObjectGuid.HasValue && ObjectGuid.Value != Guid.Empty && policyClass &&
                PolicyGuid.HasValue && PolicyGuid.Value != Guid.Empty &&
                DistinguishedName != null && DistinguishedName.Length <= 4096 &&
                DirectoryName.IsPolicyObject(DistinguishedName, searchBase, PolicyGuid.Value);
        }
    }

    public sealed class GpoPage
    {
        internal DomainPage Evidence { get; private set; }

        private GpoPage(DomainPage evidence)
        {
            Evidence = evidence;
        }

        internal static GpoPage Capture(DirectoryRequest request, GpoRecord[] rows, bool terminal,
            bool readerViewVerified, DateTimeOffset observedAt, string nextToken)
        {
            return new GpoPage(DomainPage.CaptureInventory(request, rows, terminal, readerViewVerified, observedAt, nextToken));
        }

        internal static GpoPage Refuse(DirectoryRequest request, bool denied)
        {
            return new GpoPage(DomainPage.Unavailable(request, denied, null));
        }
    }

    // The optional transport owns one session. Ordinary packaged loads need no protocol assembly.
    internal abstract class PopulationReader : IDisposable
    {
        internal abstract DirectoryEvidence Read(Plan plan, ScanOperation execution);
        public abstract void Dispose();
    }

    internal sealed class SubjectObservation
    {
        internal readonly Guid Id = Guid.NewGuid();
        internal readonly Guid Subject;
        internal readonly ObservationWindow Window;

        internal readonly string ViewEpoch;
        internal readonly bool WithinDispatch;
        internal readonly DateTimeOffset ObservedAt;

        internal SubjectObservation(Guid subject, ObservationWindow dispatch, ObservationWindow source, string viewEpoch)
        {
            Subject = subject;
            Window = source ?? dispatch;
            ObservedAt = Window.Latest;
            ViewEpoch = viewEpoch;
            WithinDispatch = dispatch.Contains(Window.Earliest) && dispatch.Contains(Window.Latest);
        }
    }

    // Closure evidence belongs to the reader. It never supplies identities to the search.
    internal sealed class PopulationRoster
    {
        internal const int MaximumSubjects = 128;
        internal const long ReservationBytes = MaximumSubjects * 128L;

        private readonly string provenance;
        private readonly HashSet<Guid> expected;

        internal PopulationRoster(string provenance, Guid[] subjects)
        {
            if (string.IsNullOrWhiteSpace(provenance) || provenance.Length > 128 ||
                subjects == null || subjects.Length == 0 || subjects.Length > MaximumSubjects)
                return;

            var identities = new HashSet<Guid>(subjects);
            if (identities.Count != subjects.Length || identities.Contains(Guid.Empty))
                return;
            this.provenance = provenance;
            expected = identities;
        }

        internal bool Matches(PopulationRoster other)
        {
            return expected != null && other != null && provenance == other.provenance &&
                expected.SetEquals(other.expected);
        }

        internal bool Covers(List<DomainRow> rows, int start)
        {
            var remaining = new HashSet<Guid>(expected);
            for (int i = start; i < rows.Count; i++)
            {
                var subject = rows[i].ObjectGuid;
                if (!subject.HasValue || !remaining.Remove(subject.Value))
                    return false;
            }
            return remaining.Count == 0;
        }
    }

    internal sealed class PopulationEvidence
    {
        private readonly Dictionary<Guid, SubjectObservation> observations =
            new Dictionary<Guid, SubjectObservation>();

        internal PopulationEvidence(IEnumerable<UserRecord> observed, ObservationWindow window,
            ObservationWindow source, string viewEpoch)
        {
            foreach (var row in observed)
            {
                var id = row.ObjectGuid.Value;
                observations[id] = observations.ContainsKey(id) ? null : new SubjectObservation(id, window, source, viewEpoch);
            }
        }

        internal SubjectObservation Find(Guid subject)
        {
            SubjectObservation value;
            return observations.TryGetValue(subject, out value) ? value : null;
        }
    }

    internal sealed class DomainPage
    {
        internal DirectoryRequest DomainRequest { get; private set; }
        internal bool Available { get; private set; }
        internal bool Denied { get; private set; }
        internal bool Terminal { get; private set; }
        internal bool ReaderViewVerified { get; private set; }
        internal DateTimeOffset ObservedAt { get; private set; }
        internal string NextToken { get; private set; }
        internal string DomainPageRefusal { get; private set; }
        internal ReadOnlyCollection<UserRecord> Accounts { get; private set; }
        internal IReadOnlyList<IInventoryRecord> Inventory { get; private set; }
        internal int RowCount { get { return Inventory == null ? Accounts.Count : Inventory.Count; } }

        internal string SourceId { get; private set; }
        internal string CohortId { get; private set; }
        internal PopulationEvidence Population { get; private set; }
        internal PopulationRoster Roster { get; private set; }

        internal DomainPage(DirectoryRequest request, bool available, bool denied, bool terminal, bool readerViewVerified,
            DateTimeOffset observedAt, string nextToken, string refusal, ReadOnlyCollection<UserRecord> accounts,
            IReadOnlyList<IInventoryRecord> inventory)
        {
            DomainRequest = request;
            Available = available;
            Denied = denied;
            Terminal = terminal;
            ReaderViewVerified = readerViewVerified;
            ObservedAt = observedAt;
            NextToken = nextToken;
            DomainPageRefusal = refusal;
            Accounts = accounts;
            Inventory = inventory;
        }

        internal static DomainPage FromAccounts(UserPage page)
        {
            if (page == null)
                return null;
            return new DomainPage(page.DomainRequest, page.Available, page.Denied, page.Terminal, page.ReaderViewVerified,
                page.ObservedAt, page.NextToken, page.DomainPageRefusal, page.Rows, null)
            {
                Population = page.Population,
                Roster = page.Roster,
                SourceId = page.SourceId,
                CohortId = page.CohortId
            };
        }

        internal static DomainPage CaptureInventory<T>(DirectoryRequest request, T[] rows, bool terminal,
            bool readerViewVerified, DateTimeOffset observedAt, string nextToken) where T : class, IInventoryRecord
        {
            string refusal = ObserveCapture(request, rows == null ? 0 : rows.Length, terminal, ref nextToken);
            if (refusal != null)
                return Unavailable(request, false, refusal);

            var captured = Array.AsReadOnly(rows == null ? new T[0] : (T[])rows.Clone());
            return new DomainPage(request, true, false, terminal, readerViewVerified, observedAt, nextToken,
                null, null, captured);
        }

        internal void BindSource(string sourceId, string cohortId)
        {
            SourceId = CatalogInput.Name(sourceId);
            CohortId = CatalogInput.Name(cohortId);
        }

        internal static DomainPage Unavailable(DirectoryRequest request, bool denied, string refusal)
        {
            return new DomainPage(request, false, denied, false, false, DateTimeOffset.MinValue, null, refusal,
                null, null);
        }

        internal static string ObserveCapture(DirectoryRequest request, int rowCount, bool terminal, ref string nextToken)
        {
            if (string.IsNullOrEmpty(nextToken))
                nextToken = null;

            if (rowCount > request.PageSize)
                return "PageLimitExceeded";
            if (nextToken != null && (nextToken.Length > 4096 || terminal))
                return "PageContinuationInvalid";
            if (!terminal && nextToken == null)
                return "PageContinuationUnavailable";
            return null;
        }
    }

    public sealed class DomainBatch
    {
        public int Ordinal { get; private set; }
        public int FirstRowIndex { get; private set; }
        public int RowCount { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }
        public bool ReaderViewVerified { get; private set; }

        private readonly PopulationEvidence population;

        public Guid? GetObservationId(Guid subject)
        {
            var observation = population == null ? null : population.Find(subject);
            return observation == null ? (Guid?)null : observation.Id;
        }

        // Rehydrate only the already-admitted first terminal Users batch.
        internal DomainBatch(int rowCount, DateTimeOffset observedAt)
        {
            Ordinal = 1;
            FirstRowIndex = 0;
            RowCount = rowCount;
            ObservedAt = observedAt;
            ReaderViewVerified = true;
        }

        internal DomainBatch(int ordinal, int firstRowIndex, DomainPage page)
        {
            population = page.Population;
            Ordinal = ordinal;
            FirstRowIndex = firstRowIndex;
            RowCount = page.RowCount;
            ObservedAt = page.ObservedAt;
            ReaderViewVerified = page.ReaderViewVerified;
        }
    }

    // One private checkpoint for a verified terminal Users page. The outer journal
    // binds the complete plan, owner, run, generation, collection and next family.
    internal static class CommittedUsers
    {
        internal const int MaximumBytes = DomainCheckpointSession.MaximumPayload;
        private const int Version = 1;
        private const string Invalid = "The committed Users evidence does not qualify for this assessment.";
        private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

        internal static void RequirePlan(Plan plan)
        {
            var settings = plan.Domain;
            if (settings == null || settings.Population == null || !settings.UsesAutomaticPaging() ||
                settings.OneLevel || settings.ReadsMembership || settings.ExplicitFamilies == null ||
                settings.ExplicitFamilies.Count != 2 || settings.ExplicitFamilies[0] != "Users" ||
                settings.ExplicitFamilies[1] != "Computers" || settings.Checks.Count != settings.GetDeclaredChecks().Count)
                throw new ArgumentException("Select a bounded Users and Computers checkpoint profile.", "plan");
            var limits = settings.GetLimits();
            if (limits != null && (limits.MaximumProviderAttempts.HasValue || limits.DeadlineMilliseconds.HasValue))
                throw new ArgumentException("This checkpoint cannot renew a whole-scan attempt or time limit.", "plan");
            foreach (var check in settings.Checks)
                if (check.Catalog == null || check.Rule == null || check.Rule.ReadsPasswordLastSet)
                    throw new ArgumentException("A checkpoint must retain every configured account field.", "plan");
        }

        internal static void RequireReferences(Plan plan, PopulationSnapshot[] references, DateTimeOffset now)
        {
            RequirePlan(plan);
            if (references == null || references.Length != 2 || references[0] == null || references[1] == null ||
                references[0].Subjects.Length == 0 || references[0].Cohort != references[1].Cohort)
                throw new InvalidDataException("The checkpoint requires independent matching population references.");
            // Reserve the largest supported row shape and the two identity lists before reading a page.
            long bytes = 24 + 1158 + 34 + 378L * references[0].Subjects.Length;
            foreach (var proof in references)
            {
                bytes += 16L * proof.Subjects.Length;
                if (proof.Source != plan.Profile.SourceId || proof.Subjects.Length > plan.Domain.PageSize ||
                    proof.Subjects.Length > byte.MaxValue || bytes > MaximumBytes || proof.InventoryExpired ||
                    proof.Positions != null || now < proof.From || now >= proof.Until)
                    throw new InvalidDataException("The checkpoint requires current bounded population references.");
            }
        }

        private static void WriteText(BinaryWriter writer, string value, int limit)
        {
            if (string.IsNullOrEmpty(value) || value.Length > limit || Utf8.GetByteCount(value) > limit)
                throw new InvalidDataException("A Users checkpoint field is outside its supported size.");
            var encoded = Utf8.GetBytes(value);
            writer.Write((ushort)encoded.Length);
            writer.Write(encoded);
        }

        private static string ReadText(BinaryReader reader, int limit)
        {
            int count = reader.ReadUInt16();
            if (count == 0 || count > limit)
                throw new InvalidDataException(Invalid);
            var encoded = reader.ReadBytes(count);
            if (encoded.Length != count)
                throw new InvalidDataException(Invalid);
            return Utf8.GetString(encoded);
        }

        private static void CheckUser(UserRecord user, Plan plan, PopulationSnapshot proof, HashSet<Guid> seen)
        {
            if (user == null || !user.ObjectGuid.HasValue || !seen.Add(user.ObjectGuid.Value) ||
                Array.BinarySearch(proof.Subjects, user.ObjectGuid.Value.ToString("D"), StringComparer.Ordinal) < 0 ||
                !DirectoryName.IsDomainObject(user.DistinguishedName, plan.Profile.SearchBase) ||
                AccountSettingEvaluator.ClassifyAccount(user) != AccountKind.User ||
                user.ObjectClasses.Count > 4 || user.Membership != null || user.PrimaryGroupId.HasValue ||
                user.PasswordLastSet != PasswordLastSetState.Missing)
                throw new InvalidDataException(Invalid);
        }

        internal static byte[] Encode(Plan plan, PopulationSnapshot[] references, DomainFamilyEvidence family,
            List<DomainRow> rows, List<DomainBatch> batches, DateTimeOffset now)
        {
            RequireReferences(plan, references, now);
            if (family.ObjectFamily != "Users" || family.FirstRowIndex != 0 || family.ProviderPageCalls != 1 ||
                family.AcceptedBatchCount != 1 || family.Reason != null || !family.ReaderViewVerified ||
                !family.TerminalPage || batches.Count != 1 || rows.Count != references[0].Subjects.Length ||
                family.ObservedRowCount != rows.Count)
                throw new InvalidDataException("The checkpoint requires one complete verified Users batch.");
            var batch = batches[0];
            if (batch.Ordinal != 1 || batch.FirstRowIndex != 0 || batch.RowCount != rows.Count ||
                !batch.ReaderViewVerified || batch.ObservedAt != family.ObservedAt || batch.ObservedAt > now ||
                batch.ObservedAt == DateTimeOffset.MinValue || batch.ObservedAt < references[0].From)
                throw new InvalidDataException(Invalid);

            using (var stream = new MemoryStream(MaximumBytes))
            using (var writer = new BinaryWriter(stream, Utf8))
            {
                writer.Write(Version);
                writer.Write(family.TerminalPage);
                writer.Write(batch.ReaderViewVerified);
                writer.Write(batch.ObservedAt.Ticks);
                writer.Write((short)batch.ObservedAt.Offset.TotalMinutes);
                writer.Write(now.UtcTicks);
                WriteText(writer, plan.Profile.SourceId, 384);
                WriteText(writer, plan.Domain.Population.AuthorityId, 384);
                WriteText(writer, references[0].Cohort, 384);
                foreach (var proof in references)
                {
                    writer.Write(proof.From.UtcTicks);
                    writer.Write(proof.Until.UtcTicks);
                    writer.Write((byte)proof.Subjects.Length);
                    foreach (var id in proof.Subjects)
                        writer.Write(new Guid(id).ToByteArray());
                }

                var seen = new HashSet<Guid>();
                foreach (var item in rows)
                {
                    var row = item as DomainAccountRow;
                    if (row == null || !row.ReaderViewVerified || row.Observation != null ||
                        row.Replayed || row.Counted || row.Matched)
                        throw new InvalidDataException(Invalid);
                    var user = row.Account;
                    CheckUser(user, plan, references[0], seen);
                    writer.Write(user.ObjectGuid.Value.ToByteArray());
                    WriteText(writer, user.DistinguishedName, 192);
                    WriteText(writer, user.ObjectCategory, 56);
                    writer.Write((byte)user.ObjectClasses.Count);
                    foreach (var name in user.ObjectClasses)
                        WriteText(writer, name, 24);
                    writer.Write((byte)(user.UserAccountControl.HasValue ? 2 : user.HasAccountControl ? 1 : 0));
                    if (user.UserAccountControl.HasValue)
                        writer.Write(user.UserAccountControl.Value);
                }
                writer.Flush();
                if (stream.Length > MaximumBytes)
                    throw new InvalidDataException(Invalid);
                return stream.ToArray();
            }
        }

        internal static DomainFamilyEvidence Restore(byte[] payload, Plan plan, PopulationSnapshot[] references,
            List<DomainRow> rows, List<DomainBatch> batches, DateTimeOffset now,
            out DateTimeOffset computerFrom, out DateTimeOffset validUntil)
        {
            RequireReferences(plan, references, now);
            if (payload == null || payload.Length > MaximumBytes || rows.Count != 0 || batches.Count != 0)
                throw new InvalidDataException(Invalid);
            computerFrom = references[1].From;
            validUntil = DateTimeOffset.MaxValue;
            using (var reader = new BinaryReader(new MemoryStream(payload, false), Utf8))
            {
                if (reader.ReadInt32() != Version || reader.ReadByte() != 1 || reader.ReadByte() != 1)
                    throw new InvalidDataException(Invalid);
                var observed = new DateTimeOffset(reader.ReadInt64(), TimeSpan.FromMinutes(reader.ReadInt16()));
                long committed = reader.ReadInt64();
                if (observed == DateTimeOffset.MinValue || observed.UtcTicks > committed || committed > now.UtcTicks ||
                    observed < references[0].From || ReadText(reader, 384) != plan.Profile.SourceId ||
                    ReadText(reader, 384) != plan.Domain.Population.AuthorityId ||
                    ReadText(reader, 384) != references[0].Cohort)
                    throw new InvalidDataException(Invalid);

                // New grants must name the same rosters. Renewal never lengthens a committed grant.
                for (int index = 0; index < 2; index++)
                {
                    var proof = references[index];
                    var from = new DateTimeOffset(reader.ReadInt64(), TimeSpan.Zero);
                    var until = new DateTimeOffset(reader.ReadInt64(), TimeSpan.Zero);
                    if (from.UtcTicks > committed || (index == 0 && observed < from) ||
                        now >= until || reader.ReadByte() != proof.Subjects.Length)
                        throw new InvalidDataException(Invalid);
                    if (index == 1 && from > computerFrom)
                        computerFrom = from;
                    if (until < validUntil) validUntil = until;
                    if (proof.Until < validUntil) validUntil = proof.Until;
                    foreach (var id in proof.Subjects)
                        if (new Guid(reader.ReadBytes(16)).ToString("D") != id)
                            throw new InvalidDataException(Invalid);
                }

                var seen = new HashSet<Guid>();
                var restored = new List<DomainRow>(references[0].Subjects.Length);
                foreach (var unused in references[0].Subjects)
                {
                    var id = new Guid(reader.ReadBytes(16));
                    var dn = ReadText(reader, 192);
                    var category = ReadText(reader, 56);
                    int count = reader.ReadByte();
                    if (count == 0 || count > 4)
                        throw new InvalidDataException(Invalid);
                    var classes = new string[count];
                    for (int i = 0; i < count; i++)
                        classes[i] = ReadText(reader, 24);
                    int state = reader.ReadByte();
                    if (state > 2)
                        throw new InvalidDataException(Invalid);
                    // UserRecord normalizes a present, non-integral value to Invalid instead of Missing.
                    object control = state == 2 ? (object)reader.ReadUInt32() : state == 1 ? new object() : null;
                    var user = new UserRecord(id, dn, classes, category, control);
                    CheckUser(user, plan, references[0], seen);
                    restored.Add(new DomainAccountRow(user, true, plan.DomainRequests[0], null));
                }
                if (reader.BaseStream.Position != payload.Length)
                    throw new InvalidDataException(Invalid);

                // Reconciliation runs over both families only after pending acquisition.
                rows.AddRange(restored);
                batches.Add(new DomainBatch(restored.Count, observed));
                return new DomainFamilyEvidence("Users", 0, restored.Count, 1, 1, observed, null, true, true);
            }
        }
    }

    // This prefix is history only. Its identity and facts never enter a replacement collection.
    // The outer chain already binds the initiating user, exact plan, original roster and cohort.
    internal sealed class PausedComputers
    {
        private const int Format = 0x31504341;
        private readonly string withheld;
        internal readonly Guid Replacement;
        internal readonly DateTimeOffset Observed;
        internal readonly DateTimeOffset Until;

        internal PausedComputers(BinaryReader reader, DateTimeOffset committed, Guid original)
        {
            if (reader.ReadInt32() != Format)
                throw new InvalidDataException("Unknown Computer checkpoint format.");
            Replacement = new Guid(reader.ReadBytes(16));
            Observed = new DateTimeOffset(reader.ReadInt64(), TimeSpan.Zero);
            Until = new DateTimeOffset(reader.ReadInt64(), TimeSpan.Zero);
            withheld = Encoding.ASCII.GetString(reader.ReadBytes(64));
            int count = reader.ReadByte();
            if (Replacement == Guid.Empty || Replacement == original || !Documents.IsDigest(withheld) ||
                Observed == DateTimeOffset.MinValue || Observed > committed || Until <= Observed ||
                count == 0 || reader.BaseStream.Length - reader.BaseStream.Position != 20L * count)
                throw new InvalidDataException("Invalid Computer checkpoint.");
        }

        internal bool Withheld(string cursor)
        {
            return cursor != null && Documents.SourceDigest(cursor) == withheld;
        }

        internal static byte[] Encode(DomainPage page, PopulationSnapshot reference, DateTimeOffset until)
        {
            if (page.Terminal || page.RowCount == 0 || !page.ReaderViewVerified ||
                page.RowCount > reference.Subjects.Length || page.RowCount > byte.MaxValue ||
                page.ObservedAt >= until || DateTimeOffset.UtcNow >= until)
                throw new InvalidOperationException("The first Computer page cannot be checkpointed.");

            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream))
            {
                writer.Write(Format);
                writer.Write(Guid.NewGuid().ToByteArray());
                writer.Write(page.ObservedAt.UtcTicks);
                writer.Write(until.UtcTicks);
                // Only keep an ordinal rejection fingerprint. A provider token cannot cross sessions.
                writer.Write(Encoding.ASCII.GetBytes(Documents.SourceDigest(page.NextToken)));
                writer.Write((byte)page.RowCount);
                var seen = new HashSet<Guid>();
                foreach (var account in page.Accounts)
                {
                    if (account == null || !account.ObjectGuid.HasValue || account.ObjectGuid.Value == Guid.Empty)
                        throw new InvalidDataException("Missing Computer identity in a pending page.");
                    Guid id = account.ObjectGuid.Value;
                    if (!seen.Add(id) || !account.UserAccountControl.HasValue ||
                        Array.BinarySearch(reference.Subjects, id.ToString("D"), StringComparer.Ordinal) < 0)
                        throw new InvalidDataException("An unqualified Computer cannot enter a checkpoint.");
                    writer.Write(id.ToByteArray());
                    writer.Write(account.UserAccountControl.Value);
                }
                writer.Flush();
                return stream.ToArray();
            }
        }
    }

    public sealed class DomainFamilyEvidence
    {
        public string ObjectFamily { get; private set; }
        public int ProviderPageCalls { get; private set; }
        public int AcceptedBatchCount { get; private set; }
        public int ObservedRowCount { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }
        public bool ReaderViewVerified { get; private set; }
        public bool TerminalPage { get; private set; }
        public string Coverage { get { return Reason == null ? "Complete" : "Limited"; } }
        public string Reason { get; private set; }
        internal int FirstRowIndex { get; private set; }

        internal DomainFamilyEvidence(string family, int firstRowIndex, int rows, int calls, int batches,
            DateTimeOffset? observedAt, string reason, bool readerViewVerified, bool terminalPage)
        {
            ObjectFamily = family;
            FirstRowIndex = firstRowIndex;
            ObservedRowCount = rows;
            ProviderPageCalls = calls;
            AcceptedBatchCount = batches;
            ObservedAt = observedAt;
            Reason = reason;
            ReaderViewVerified = readerViewVerified;
            TerminalPage = terminalPage;
        }

        private CatalogCoverage population;

        public CatalogCoverage GetPopulation()
        {
            return population;
        }

        internal void Reconcile(PopulationSnapshot snapshot, List<DomainRow> rows, HashSet<Guid> disputed,
            string failure, DateTimeOffset now)
        {
            population = new CatalogCoverage(snapshot, this, rows, disputed, failure);
            population.Seal(now);
            if (population.Reason != "Complete")
                Reason = population.Reason;
        }

        internal DomainFamilyEvidence WithIdentityConflict(string reason = "SubjectIdentityAmbiguous")
        {
            if (Reason != null && Reason != "PopulationRosterMismatch")
                return this;
            return new DomainFamilyEvidence(ObjectFamily, FirstRowIndex, ObservedRowCount, ProviderPageCalls,
                AcceptedBatchCount, ObservedAt, reason, ReaderViewVerified, TerminalPage);
        }
    }

    public sealed class DomainBudgetUsage
    {
        public int ProviderAttempts { get; private set; }
        public long RetainedBytes { get; private set; }
        public long PeakScratchBytes { get; private set; }
        public long PeakReservedBytes { get; private set; }

        internal DomainBudgetUsage(int attempts, long retained, long peakScratch, long peakReserved)
        {
            ProviderAttempts = attempts;
            RetainedBytes = retained;
            PeakScratchBytes = peakScratch;
            PeakReservedBytes = peakReserved;
        }
    }

    // One owner per operation. The published receipt contains only logical byte reservations.
    internal sealed class DomainBudget
    {
        private const long DecisionBytes = 512L;
        private readonly DomainLimits limits;
        private readonly bool expandedCatalog;
        private readonly bool reconcilePopulation;
        private readonly int? allocationLimit;
        private readonly System.Diagnostics.Stopwatch clock;
        private int attempts;
        private long retained;
        private long indexScratch;
        private long evaluationReserve;
        private long peakScratch;
        private long peakReserved;
        private long reservedPage;
        private long decisionsPerRowBytes;

        internal string Refusal { get; private set; }

        private DomainBudget(DomainSettings settings)
        {
            limits = settings.GetLimits();
            reconcilePopulation = settings.Population != null;
            expandedCatalog = settings.ExpandedCatalog || reconcilePopulation;
            allocationLimit = limits == null ? (int?)null : limits.MaximumAllocationBytes;
            // Catalog decisions must fit even when only an attempt or page limit was supplied.
            if (expandedCatalog && !allocationLimit.HasValue)
                allocationLimit = CatalogPlan.DefaultRetainedBytes;
            if (limits != null && limits.DeadlineMilliseconds.HasValue)
                clock = System.Diagnostics.Stopwatch.StartNew();
        }

        internal static DomainBudget Start(DomainSettings settings)
        {
            return settings == null || (!settings.ExpandedCatalog && settings.Population == null && settings.GetLimits() == null)
                ? null : new DomainBudget(settings);
        }

        internal bool CheckDeadline()
        {
            if (Refusal == null && clock != null && clock.ElapsedMilliseconds >= limits.DeadlineMilliseconds.Value)
                Refusal = "DeadlineExceeded";
            return Refusal == null;
        }

        internal static bool TryDispatch(ScanOperation execution, DomainBudget budget, int pageSize, int checks = 0)
        {
            return execution == null ? budget == null || budget.TryBeginRead(pageSize, checks)
                : execution.TryBeginRead(budget, pageSize, checks);
        }

        internal bool TryBeginRead(int pageSize, int checks)
        {
            return ReservePage(pageSize, checks, true);
        }

        internal void ReserveUsers(int pageSize, int checks)
        {
            if (!ReservePage(pageSize, checks, false))
                throw new InvalidOperationException("The approved budget cannot restore the Users checkpoint.");
        }

        internal void CommitUsers(List<DomainRow> rows)
        {
            // A restored terminal page has no continuation and incurs no new provider attempt.
            long charge = 256L;
            foreach (DomainAccountRow row in rows)
                charge += DomainBufferBudget.EstimateAccount(row.Account);
            if (!TryCommit(charge, rows.Count))
                throw new InvalidOperationException("The approved budget cannot retain the Users checkpoint.");
        }

        private bool ReservePage(int pageSize, int checks, bool dispatch)
        {
            if (!CheckDeadline())
                return false;
            if (dispatch && limits != null && limits.MaximumProviderAttempts.HasValue && attempts >= limits.MaximumProviderAttempts.Value)
            {
                Refusal = "ProviderAttemptLimitExceeded";
                return false;
            }

            // Reserve for a full page before dispatch. The legacy 32 KiB row envelope
            // includes its bounded checks. Expanded profiles charge one result and possible
            // guidance per active family check, including distinct settings of one rule.
            long scratch = indexScratch + 128 * 1024 + 96L * 1024 * pageSize;
            decisionsPerRowBytes = DecisionBytes * checks;
            long retainedPerRow = 32L * 1024 + (expandedCatalog ? decisionsPerRowBytes : 0L);
            reservedPage = pageSize == 0 ? 0 : 16384L + retainedPerRow * pageSize;
            // Population references and reconciliation indexes leave scope before evaluation.
            // Reserve the larger phase, plus the full next page, before sending a read.
            long reservation = retained + Math.Max(scratch, evaluationReserve) + reservedPage;
            if (allocationLimit.HasValue && reservation > allocationLimit.Value)
            {
                Refusal = "AllocationBudgetExhausted";
                return false;
            }

            peakScratch = Math.Max(peakScratch, scratch);
            peakReserved = Math.Max(peakReserved, reservation);
            if (dispatch)
                attempts++;
            return true;
        }

        internal long ReferenceCapacity
        {
            get { return allocationLimit.Value - retained - indexScratch - 128 * 1024; }
        }

        internal int? Remaining
        {
            get
            {
                if (clock == null)
                    return null;
                return (int)Math.Max(0L, limits.DeadlineMilliseconds.Value - clock.ElapsedMilliseconds);
            }
        }

        internal void ChargeReference(long bytes)
        {
            indexScratch += bytes;
            long scratch = indexScratch + 128 * 1024;
            peakScratch = Math.Max(peakScratch, scratch);
            peakReserved = Math.Max(peakReserved, retained + scratch);
        }

        internal void ExhaustEvidence()
        {
            Refusal = "EvidenceBudgetExhausted";
        }

        internal bool TryCommit(long evidenceBytes, int rows, bool groupBindings = false)
        {
            if (!CheckDeadline())
                return false;

            // Include each decision and possible guidance even for Collect, since the
            // sealed evidence can be evaluated and reported later.
            long kept = evidenceBytes + 256L * rows;
            long decisions = decisionsPerRowBytes * rows;
            // Identity reconciliation holds transient SID, manager ID and name indexes only for assessed Groups.
            long scratch = (groupBindings ? 1536L : 512L) * rows;
            if (kept + decisions + scratch > reservedPage)
            {
                Refusal = "AllocationBudgetExhausted";
                return false;
            }
            if (reconcilePopulation)
            {
                // Of the existing index allowance, keep the dispute set with the
                // sealed rows. Only the remaining temporary tables can be reused.
                long disputes = 128L * rows;
                scratch -= disputes;
                kept += disputes;
                evaluationReserve += decisions;
            }
            else
            {
                kept += decisions;
            }
            retained += kept;
            indexScratch += scratch;
            reservedPage = 0;
            return true;
        }

        internal DomainBudgetUsage Snapshot()
        {
            return new DomainBudgetUsage(attempts, retained + evaluationReserve, peakScratch, peakReserved);
        }
    }

    // Bound the retained evidence across all families without guessing the population.
    // These estimates reserve space for indexes, decisions and guidance. Actual memory use varies.
    internal sealed class DomainBufferBudget
    {
        internal const int EmptyPageLimit = 32;
        private long remaining = 512L * 1024 * 1024;

        // Check selector sizes before parsing names or walking the class hierarchy.
        internal static bool HasBoundedSelectors(DomainPage page, bool boundedDecode)
        {
            if (page.Accounts == null)
                return true;

            foreach (var account in page.Accounts)
            {
                if (account == null)
                    continue;
                if ((account.DistinguishedName != null && account.DistinguishedName.Length > 4096) ||
                    (account.ObjectCategory != null && account.ObjectCategory.Length > 4096) ||
                    account.ObjectClasses.Count > 16)
                    return false;
                if (boundedDecode)
                {
                    foreach (var name in account.ObjectClasses)
                    {
                        if (name != null && name.Length > 256)
                            return false;
                    }
                }
            }
            return true;
        }

        internal static long Estimate(DomainPage page)
        {
            long charge = 256L + TextBytes(page.NextToken);
            if (page.Inventory != null)
            {
                foreach (var item in page.Inventory)
                    charge += 512L + sizeof(char) * item.TextLength;
            }
            else
            {
                foreach (var account in page.Accounts)
                    charge += EstimateAccount(account);
            }

            return charge;
        }

        internal static long EstimateAccount(UserRecord account)
        {
            long charge = 1024L;
            if (account == null)
                return charge;
            charge += TextBytes(account.DistinguishedName) + TextBytes(account.ObjectCategory);
            foreach (var name in account.ObjectClasses)
                charge += 32L + TextBytes(name);
            return charge;
        }

        internal bool TryReserve(long charge)
        {
            if (charge > remaining)
                return false;
            remaining -= charge;
            return true;
        }

        private static long TextBytes(string value)
        {
            return value == null ? 0L : (long)value.Length * sizeof(char);
        }
    }

    public sealed class DomainCollection
    {
        public Guid RunId { get; private set; }
        public Guid CollectionId { get; private set; }
        public int ProviderPageCalls { get; private set; }
        public ReadOnlyCollection<DomainBatch> Batches { get; private set; }
        public int AcceptedBatchCount { get { return Batches.Count; } }
        public int ObservedRowCount { get { return Rows.Count; } }
        public DateTimeOffset? ObservedAt { get; private set; }
        public string Coverage { get { return Reason == null ? "Complete" : "Limited"; } }
        public string Reason { get; private set; }

        internal ReadOnlyCollection<DomainRow> Rows { get; private set; }
        internal bool ReaderViewVerified { get; private set; }
        internal bool TerminalPage { get; private set; }
        internal bool GroupPolicyExpired { get; private set; }
        internal HashSet<Guid> AmbiguousSubjects { get; private set; }
        private ReadOnlyCollection<DomainFamilyEvidence> Families { get; set; }

        private readonly DomainBudgetUsage usage;
        private readonly Lazy<ReadOnlyCollection<GroupRecord>> groupView;
        private readonly Lazy<ReadOnlyCollection<GpoRecord>> gpoView;

        internal ReadOnlyCollection<GroupRecord> GroupInventory()
        {
            return groupView == null ? SelectInventory<GroupRecord>("Groups") : groupView.Value;
        }

        internal ReadOnlyCollection<GpoRecord> GpoInventory()
        {
            return gpoView == null ? SelectInventory<GpoRecord>("GPOs") : gpoView.Value;
        }

        private ReadOnlyCollection<T> SelectInventory<T>(string name) where T : class, IInventoryRecord
        {
            var inventory = new List<T>();
            var family = System.Linq.Enumerable.FirstOrDefault(Families,
                candidate => candidate.ObjectFamily == name);
            if (family != null)
            {
                int end = family.FirstRowIndex + family.ObservedRowCount;
                for (int index = family.FirstRowIndex; index < end; index++)
                {
                    var row = Rows[index] as DomainInventoryRow;
                    if (row != null && row.ReaderViewVerified && !AmbiguousSubjects.Contains(row.ObjectGuid.Value))
                        inventory.Add((T)row.Record);
                }
            }
            // Several reports may now share this projection. Keep its backing list private.
            return usage == null ? inventory.AsReadOnly() : Plan.Freeze(inventory);
        }

        // Immutable receipt for the originating collection. Offline Evaluate has no provider budget.
        public DomainBudgetUsage GetBudgetUsage()
        {
            return usage;
        }

        public ReadOnlyCollection<DomainFamilyEvidence> GetFamilyEvidence()
        {
            return Families;
        }

        private DomainCollection(Guid runId, List<DomainRow> rows, List<DomainBatch> batches,
            List<DomainFamilyEvidence> families, DomainBudget budget, HashSet<Guid> ambiguousSubjects = null,
            Guid collectionId = default(Guid))
        {
            usage = budget == null ? null : budget.Snapshot();
            RunId = runId;
            CollectionId = collectionId == Guid.Empty ? Guid.NewGuid() : collectionId;
            Batches = Plan.Freeze(batches);
            Rows = rows.AsReadOnly();
            Families = Plan.Freeze(families);
            AmbiguousSubjects = ambiguousSubjects;

            // Reserve projections with the evidence. Materialize once on first report use,
            // even when several evaluations share the same sealed collection.
            if (budget != null)
            {
                groupView = new Lazy<ReadOnlyCollection<GroupRecord>>(() => SelectInventory<GroupRecord>("Groups"));
                gpoView = new Lazy<ReadOnlyCollection<GpoRecord>>(() => SelectInventory<GpoRecord>("GPOs"));
            }
            ReaderViewVerified = batches.Count != 0;
            TerminalPage = true;
            foreach (var family in families)
            {
                ProviderPageCalls += family.ProviderPageCalls;
                Reason = Reason ?? family.Reason;
                if (family.ObservedAt.HasValue && (!ObservedAt.HasValue || family.ObservedAt.Value > ObservedAt.Value))
                    ObservedAt = family.ObservedAt;
                if (family.AcceptedBatchCount != 0 && !family.ReaderViewVerified)
                    ReaderViewVerified = false;
                if (!family.TerminalPage)
                    TerminalPage = false;
            }
        }

        internal static DomainCollection Capture(Plan plan, object credential,
            Func<DirectoryRequest, object, UserPage> readAccounts, Func<DirectoryRequest, object, GroupPage> readGroups,
            Func<DirectoryRequest, object, GpoPage> readGpos, DirectoryIdentity identity,
            bool sourceMatches, ScanOperation execution, DomainBudget budget,
            Func<CatalogPopulationRequest, CatalogPopulation> authority = null)
        {
            var rows = new List<DomainRow>();
            var batches = new List<DomainBatch>();
            var families = new List<DomainFamilyEvidence>();
            var step = execution == null ? null : execution.DomainStep;
            var runId = step != null ? step.Session.RunId : execution == null ? Guid.NewGuid() : execution.Id;
            var requested = plan.Domain;
            var selectedFamilies = requested.GetObjectFamilies();
            if (!sourceMatches)
            {
                string reason = identity == null || !identity.Available
                    ? "DirectoryIdentityUnavailable" : "DirectoryIdentityMismatch";
                if (budget != null && budget.Refusal != null)
                    reason = budget.Refusal;
                foreach (string family in selectedFamilies)
                    families.Add(new DomainFamilyEvidence(family, 0, 0, 0, 0, null, reason, false, false));
                if (step != null && step.Resume)
                    throw new InvalidOperationException("The checkpoint source could not be reverified. " + reason);
                return new DomainCollection(runId, rows, batches, families, budget,
                    collectionId: step == null ? Guid.Empty : step.Session.CollectionId);
            }

            var buffer = requested.UsesAutomaticPaging() || requested.ReadsMembership ? new DomainBufferBudget() : null;
            int pagesRemaining = requested.MaximumPages;
            var requests = plan.DomainRequests;
            Guid collectionId = step == null ? Guid.NewGuid() : step.Session.CollectionId;
            PopulationSnapshot[] references = null;
            string sourceCohort = null;
            bool conflictingCohorts = false;
            string[] failures = null;
            if (requested.Population != null)
            {
                // Freeze independent references before the first page request.
                references = new PopulationSnapshot[requests.Count];
                failures = new string[requests.Count];
                for (int i = 0; i < references.Length; i++)
                {
                    failures[i] = "PopulationCoverageUnverified";
                    if (authority == null || !DomainBudget.TryDispatch(execution, budget, 0))
                        continue;
                    CatalogPopulationRequest request;
                    try
                    {
                        request = new CatalogPopulationRequest(plan.Profile,
                            selectedFamilies[i] == "Users" ? "User" : selectedFamilies[i] == "Groups" ? "Group" : "Computer",
                            collectionId,
                            budget.ReferenceCapacity, new CatalogDeadline(budget.Remaining));
                        references[i] = PopulationSnapshot.Read(request, authority);
                    }
                    finally
                    {
                        if (execution != null)
                            execution.EndRead();
                    }
                    failures[i] = request.Failure;
                    budget.ChargeReference(request.CapturePeak);
                    if (references[i] == null)
                        continue;

                    // These families share a source, but each owns its observation window and roster.
                    if (sourceCohort == null)
                        sourceCohort = references[i].Cohort;
                    else if (sourceCohort != references[i].Cohort)
                        conflictingCohorts = true;
                }
            }
            DateTimeOffset preparedAt = DateTimeOffset.MinValue;
            DateTimeOffset computerFrom = DateTimeOffset.MinValue;
            DateTimeOffset validUntil = DateTimeOffset.MaxValue;
            if (step != null)
            {
                execution.RequireActive();
                preparedAt = DateTimeOffset.UtcNow;
                CommittedUsers.RequireReferences(plan, references, preparedAt);
                if (step.Resume)
                {
                    int checks = System.Linq.Enumerable.Count(requested.Checks, item => item.ObjectFamily == "Users");
                    budget.ReserveUsers(requested.PageSize, checks);
                    var payload = step.Session.ReadCommitted();
                    try
                    {
                        families.Add(CommittedUsers.Restore(payload, plan, references, rows, batches,
                            preparedAt, out computerFrom, out validUntil));
                        if (step.Session.Paused != null)
                        {
                            var previous = step.Session.Paused;
                            if (previous.Until < validUntil) validUntil = previous.Until;
                            if (previous.Observed > computerFrom) computerFrom = previous.Observed;
                        }
                        budget.CommitUsers(rows);
                    }
                    catch (InvalidDataException error)
                    {
                        throw new InvalidOperationException("The checkpoint population approval changed or expired.", error);
                    }
                    finally
                    {
                        Array.Clear(payload, 0, payload.Length);
                    }
                }
            }
            bool groupApprovalExpired = false;
            for (int index = families.Count; index < requests.Count; index++)
            {
                // A populated first family cannot consume the remaining families' first request.
                int pageLimit = !requested.UsesAutomaticPaging() ? pagesRemaining - (requests.Count - index - 1) : 0;
                string name = selectedFamilies[index];
                if (budget != null && !budget.CheckDeadline())
                {
                    families.Add(new DomainFamilyEvidence(name, rows.Count, 0, 0, 0, null, budget.Refusal, false, false));
                    continue;
                }
                Func<DirectoryRequest, DomainPage> readPage = request => DomainPage.FromAccounts(readAccounts(request, credential));
                if (name == "Groups")
                {
                    readPage = request =>
                    {
                        var page = readGroups(request, credential);
                        return page == null ? null : page.Evidence;
                    };
                }
                else if (name == "GPOs")
                {
                    readPage = request =>
                    {
                        var page = readGpos(request, credential);
                        return page == null ? null : page.Evidence;
                    };
                }
                if (step != null)
                {
                    var now = DateTimeOffset.UtcNow;
                    if (now < preparedAt || now >= validUntil)
                        throw new InvalidOperationException("The checkpoint population approval changed or expired.");
                    CommittedUsers.RequireReferences(plan, references, now);
                    execution.RequireActive();
                    preparedAt = now;
                    if (step.Resume)
                        step.Session.BeginComputers();
                }
                var reference = references == null ? null : references[index];
                var family = CaptureFamily(name, requests[index], requested, pageLimit, buffer,
                    readPage, rows, batches, execution, budget, reference, conflictingCohorts ? null : sourceCohort,
                    computerFrom, validUntil, ref preparedAt, ref groupApprovalExpired);
                families.Add(family);
                if (step != null && !step.Resume)
                {
                    if (family.Reason == null && family.TerminalPage && family.ReaderViewVerified)
                    {
                        var payload = CommittedUsers.Encode(plan, references, family, rows, batches, DateTimeOffset.UtcNow);
                        try
                        {
                            execution.RequireActive();
                            step.Session.CommitUsers(payload);
                        }
                        finally
                        {
                            Array.Clear(payload, 0, payload.Length);
                        }
                    }
                    families.Add(new DomainFamilyEvidence("Computers", rows.Count, 0, 0, 0, null,
                        family.Reason ?? "CheckpointPending", false, false));
                    break;
                }
                if (!requested.UsesAutomaticPaging())
                    pagesRemaining -= family.ProviderPageCalls;
            }
            var ambiguousSubjects = requested.ExplicitFamilies == null
                ? null : MarkAmbiguousFamilies(rows, families);
            if (requested.IncludesGpos)
                MarkAmbiguousPolicies(rows, families, ambiguousSubjects);
            if (references != null)
            {
                var now = DateTimeOffset.UtcNow;
                if (step != null && (now < preparedAt || now >= validUntil))
                    throw new InvalidOperationException("The checkpoint population approval changed or expired.");
                for (int i = 0; i < families.Count; i++)
                {
                    // Disagreement prevents closure. Keep the per-family checks during acquisition.
                    families[i].Reconcile(conflictingCohorts ? null : references[i], rows, ambiguousSubjects,
                        conflictingCohorts ? "PopulationCoverageUnverified" : failures[i], now);
                }
            }
            if (requested.AssessesGroups)
                GroupFacts.Reconcile(rows, plan.Profile.SearchBase, !conflictingCohorts && sourceCohort != null);
            return new DomainCollection(runId, rows, batches, families, budget, ambiguousSubjects, collectionId) {
                GroupPolicyExpired = groupApprovalExpired ||
                    (requested.AssessesGroups && DateTimeOffset.UtcNow >= requested.GroupApprovalEnd)
            };
        }

        private static DomainFamilyEvidence CaptureFamily(string family, DirectoryRequest issuedRequest,
            DomainSettings requested, int pageLimit, DomainBufferBudget buffer, Func<DirectoryRequest, DomainPage> readPage,
            List<DomainRow> rows, List<DomainBatch> batches, ScanOperation execution, DomainBudget budget,
            PopulationSnapshot reference, string sourceCohort,
            DateTimeOffset approvedFrom, DateTimeOffset approvedUntil, ref DateTimeOffset lastChecked,
            ref bool groupApprovalExpired)
        {
            var step = execution == null ? null : execution.DomainStep;
            string cohort = reference == null ? sourceCohort : reference.Cohort;
            int checkCount = budget == null ? 0 :
                System.Linq.Enumerable.Count(requested.Checks, check => check.ObjectFamily == family);
            int firstRow = rows.Count;
            int firstBatch = batches.Count;
            var seenTokens = new HashSet<string>(StringComparer.Ordinal);
            int calls = 0;
            DateTimeOffset? observedAt = null;
            bool readerViewVerified = false;
            bool terminalPage = false;
            PopulationRoster roster = null;
            bool consistentRoster = true;
            string reason = "PageBudgetExhausted";
            string token = null;
            int emptyPages = 0;
            while (requested.UsesAutomaticPaging() || calls < pageLimit)
            {
                if (step != null)
                {
                    // Keep storage I/O outside the operation lock and recheck approval after it returns.
                    step.Session.RequirePage();
                    var now = DateTimeOffset.UtcNow;
                    if (now < lastChecked || now < approvedFrom || now >= approvedUntil || now >= reference.Until)
                        throw new InvalidOperationException("The checkpoint population approval changed or expired.");
                    lastChecked = now;
                }
                if (!DomainBudget.TryDispatch(execution, budget, issuedRequest.PageSize, checkCount))
                {
                    reason = budget.Refusal;
                    break;
                }

                DirectoryRequest request;
                DomainPage page;
                try
                {
                    bool groupPage = family == "Groups" && requested.AssessesGroups;
                    if (groupPage && DateTimeOffset.UtcNow >= requested.GroupApprovalEnd)
                        groupApprovalExpired = true;
                    request = issuedRequest.ForContinuation(token, groupPage && groupApprovalExpired ? requested : null);
                    calls++;
                    page = readPage(request);
                }
                finally
                {
                    if (execution != null)
                        execution.EndRead();
                }
                if (budget != null && !budget.CheckDeadline())
                {
                    reason = budget.Refusal;
                    break;
                }
                reason = ValidatePage(page, request, observedAt, seenTokens);
                if (reason != null)
                    break;

                if (step != null && step.Session.Paused != null && step.Session.Paused.Withheld(page.NextToken))
                {
                    reason = "CheckpointCursorExpired";
                    break;
                }

                if (requested.Population != null)
                {
                    if (page.SourceId != requested.Population.SourceId || page.CohortId == null ||
                        (cohort != null && page.CohortId != cohort))
                    {
                        reason = "PopulationSourceUnverified";
                        break;
                    }
                    if (page.ObservedAt > DateTimeOffset.UtcNow || page.ObservedAt < approvedFrom ||
                        page.ObservedAt >= approvedUntil ||
                        (reference != null && (page.ObservedAt < reference.From || page.ObservedAt >= reference.Until)))
                    {
                        reason = "ObservationTimeUnverified";
                        break;
                    }
                }
                // Accept a whole bound page or retain only the previously admitted batches.
                if (!requested.UsesAutomaticPaging() && page.RowCount > requested.MaximumRows - rows.Count)
                {
                    reason = "RowBudgetExhausted";
                    break;
                }
                if ((buffer != null || budget != null) && !DomainBufferBudget.HasBoundedSelectors(page, budget != null))
                {
                    reason = "PageFieldLimitExceeded";
                    break;
                }
                if (requested.ExplicitFamilies != null && !MatchesFamily(page, family, request.SearchBase, requested.OneLevel))
                {
                    reason = "DomainFamilyEvidenceUnverified";
                    break;
                }

                if (requested.UsesAutomaticPaging())
                {
                    // A short page can have a successor. Only the provider can signal the end.
                    emptyPages = page.RowCount == 0 ? emptyPages + 1 : 0;
                    if (!page.Terminal && emptyPages >= DomainBufferBudget.EmptyPageLimit)
                    {
                        reason = "PageProgressUnavailable";
                        break;
                    }
                }
                if (buffer != null || budget != null)
                {
                    // Admit the whole batch, including its decisions. Later acquisition
                    // exhaustion must never prevent sealing these already charged rows.
                    long charge = DomainBufferBudget.Estimate(page);
                    if (requested.OneLevel)
                    {
                        charge += 512L + 256L * page.RowCount;
                        // Keep one bounded roster and reserve space for its terminal comparison.
                        if (batches.Count == firstBatch)
                            charge += PopulationRoster.ReservationBytes;
                    }
                    // Include bounded links and the reverse graph even for later offline evaluation.
                    if (requested.ReadsMembership && (family == "Users" || family == "Groups"))
                        charge += (family == "Groups" ? 4096L : 1536L) * page.RowCount;
                    if (buffer != null && !buffer.TryReserve(charge))
                    {
                        if (budget != null)
                            budget.ExhaustEvidence();
                        reason = "EvidenceBudgetExhausted";
                        break;
                    }
                    if (budget != null && !budget.TryCommit(charge, page.RowCount,
                        family == "Groups" && requested.AssessesGroups))
                    {
                        reason = budget.Refusal;
                        break;
                    }
                }

                if (requested.OneLevel)
                {
                    if (batches.Count == firstBatch)
                        roster = page.Roster;
                    consistentRoster &= roster != null && roster.Matches(page.Roster);
                }
                // Without a roster the first admitted page can constrain later pages, never prove closure.
                if (cohort == null)
                    cohort = page.CohortId;
                readerViewVerified = page.ReaderViewVerified && (batches.Count == firstBatch || readerViewVerified);
                batches.Add(new DomainBatch(batches.Count + 1, rows.Count, page));
                if (page.Inventory != null)
                {
                    foreach (var item in page.Inventory)
                    {
                        if (family == "Groups" && requested.AssessesGroups)
                            rows.Add(new DomainGroupRow((GroupRecord)item, page.ReaderViewVerified, request));
                        else
                            rows.Add(new DomainInventoryRow(item, page.ReaderViewVerified, request));
                    }
                }
                else
                {
                    foreach (var account in page.Accounts)
                        rows.Add(new DomainAccountRow(account, page.ReaderViewVerified, request, page.Population));
                }
                observedAt = page.ObservedAt;

                if (page.Terminal)
                {
                    terminalPage = true;
                    if (!readerViewVerified)
                        reason = "ReaderViewUnverified";
                    else if (!consistentRoster)
                        reason = "PopulationCoverageUnverified";
                    else if (requested.OneLevel && !roster.Covers(rows, firstRow))
                        reason = "PopulationRosterMismatch";
                    else if (rows.Count == firstRow && requested.Population == null && !DomainSettings.IsInventoryFamily(family))
                        reason = "NoSubjectsObserved";
                    break;
                }
                reason = "PageBudgetExhausted";
                if (step != null && !step.Resume)
                    break;
                if (step != null && step.Next == DomainCheckpointRead.FirstComputerPage)
                {
                    // The caller selected a deliberate stop before the first continuation. EndRead
                    // has already returned. An interrupted or denied read cannot create this record.
                    var history = PausedComputers.Encode(page, reference, approvedUntil);
                    try
                    {
                        execution.RequireActive();
                        step.Session.PauseComputers(history);
                    }
                    finally { Array.Clear(history, 0, history.Length); }
                    reason = "CheckpointRestartPending";
                    break;
                }
                token = page.NextToken;
            }
            return new DomainFamilyEvidence(family, firstRow, rows.Count - firstRow, calls,
                batches.Count - firstBatch, observedAt, reason, readerViewVerified, terminalPage);
        }

        private static bool MatchesFamily(DomainPage page, string family, string namingContext, bool oneLevel)
        {
            if (DomainSettings.IsInventoryFamily(family))
            {
                if (page.Inventory == null)
                    return false;
                foreach (var item in page.Inventory)
                {
                    if (item == null || item.ObjectFamily != family || !item.IsInScope(namingContext))
                        return false;
                }
                return true;
            }
            var expected = family == "Computers" ? AccountKind.Computer : AccountKind.User;
            foreach (var row in page.Accounts)
            {
                if (row == null || !row.ObjectGuid.HasValue ||
                    !(oneLevel ? DirectoryName.IsImmediateChild(row.DistinguishedName, namingContext)
                        : DirectoryName.IsDomainObject(row.DistinguishedName, namingContext)) ||
                    AccountSettingEvaluator.ClassifyAccount(row) != expected)
                    return false;
            }
            return true;
        }

        private static HashSet<Guid> MarkAmbiguousFamilies(List<DomainRow> rows, List<DomainFamilyEvidence> families)
        {
            var seen = new Dictionary<Guid, int>();
            var ambiguousSubjects = new HashSet<Guid>();
            var ambiguousFamilies = new bool[families.Count];
            for (int index = 0; index < families.Count; index++)
            {
                var family = families[index];
                int end = family.FirstRowIndex + family.ObservedRowCount;
                for (int row = family.FirstRowIndex; row < end; row++)
                {
                    Guid subject = rows[row].ObjectGuid.Value;
                    int previousFamily;
                    if (seen.TryGetValue(subject, out previousFamily))
                    {
                        ambiguousSubjects.Add(subject);
                        ambiguousFamilies[previousFamily] = true;
                        ambiguousFamilies[index] = true;
                    }
                    else
                        seen.Add(subject, index);
                }
            }
            for (int index = 0; index < families.Count; index++)
            {
                if (ambiguousFamilies[index])
                    families[index] = families[index].WithIdentityConflict();
            }
            return ambiguousSubjects;
        }

        private static void MarkAmbiguousPolicies(List<DomainRow> rows, List<DomainFamilyEvidence> families,
            HashSet<Guid> ambiguousSubjects)
        {
            int familyIndex = families.FindIndex(family => family.ObjectFamily == "GPOs");
            var gpos = families[familyIndex];
            var firstObjectForPolicy = new Dictionary<Guid, Guid>();
            bool conflict = false;
            int end = gpos.FirstRowIndex + gpos.ObservedRowCount;
            for (int index = gpos.FirstRowIndex; index < end; index++)
            {
                var gpo = (GpoRecord)((DomainInventoryRow)rows[index]).Record;
                Guid firstObject;
                if (firstObjectForPolicy.TryGetValue(gpo.PolicyGuid.Value, out firstObject))
                {
                    ambiguousSubjects.Add(firstObject);
                    ambiguousSubjects.Add(gpo.ObjectGuid.Value);
                    conflict = true;
                }
                else
                    firstObjectForPolicy.Add(gpo.PolicyGuid.Value, gpo.ObjectGuid.Value);
            }
            if (conflict)
                families[familyIndex] = gpos.WithIdentityConflict("PolicyIdentityAmbiguous");
        }

        private static string ValidatePage(DomainPage page, DirectoryRequest request, DateTimeOffset? prior,
            HashSet<string> seenTokens)
        {
            if (page == null)
                return "DirectoryReadUnavailable";
            if (!ReferenceEquals(page.DomainRequest, request))
                return "DirectoryPageBindingMismatch";
            if (page.DomainPageRefusal != null)
                return page.DomainPageRefusal;
            if (!page.Available)
                return page.Denied ? "DirectoryReadDenied" : "DirectoryReadUnavailable";
            if (page.ObservedAt == DateTimeOffset.MinValue || (prior.HasValue && page.ObservedAt < prior.Value))
                return "ObservationTimeUnverified";
            if (page.Terminal)
                return null;
            if (!seenTokens.Add(page.NextToken))
                return "PageContinuationRepeated";
            return null;
        }
    }

    internal abstract class DomainRow
    {
        internal MembershipLinks Membership { get; private set; }

        protected DomainRow(bool readerViewVerified, DirectoryRequest request, Guid? guid, MembershipLinks links)
        {
            ReaderViewVerified = readerViewVerified;
            if (readerViewVerified && request.OwnsLinks(guid, links))
                Membership = links;
        }

        internal bool Replayed;
        internal bool Counted;
        internal bool Matched;
        internal abstract Guid? ObjectGuid { get; }
        internal bool ReaderViewVerified { get; private set; }
    }

    internal sealed class DomainAccountRow : DomainRow
    {
        // Only per-row membership survives the seal. Never retain the reference roster.
        internal readonly SubjectObservation Observation;

        internal DomainAccountRow(UserRecord account, bool readerViewVerified, DirectoryRequest request,
            PopulationEvidence population)
            : base(readerViewVerified, request, account == null ? null : account.ObjectGuid,
                account == null ? null : account.Membership)
        {
            Account = account;
            if (population != null && account != null && account.ObjectGuid.HasValue)
                Observation = population.Find(account.ObjectGuid.Value);
        }

        internal UserRecord Account { get; private set; }
        internal override Guid? ObjectGuid { get { return Account == null ? null : Account.ObjectGuid; } }
    }

    internal sealed class DomainGroupRow : DomainRow
    {
        internal readonly GroupRecord Group;
        internal bool SidQualified;
        internal bool ManagerQualified;

        internal DomainGroupRow(GroupRecord group, bool verified, DirectoryRequest request)
            : base(verified, request, group.ObjectGuid, null)
        {
            Group = group;
            SidQualified = verified && request.Properties.Contains("objectSid");
            ManagerQualified = verified && request.Properties.Contains("managedBy");
        }

        internal override Guid? ObjectGuid { get { return Group.ObjectGuid; } }
    }

    internal sealed class DomainInventoryRow : DomainRow
    {
        internal DomainInventoryRow(IInventoryRecord record, bool readerViewVerified, DirectoryRequest request)
            : base(readerViewVerified, request, record.ObjectGuid, record is GroupRecord ? ((GroupRecord)record).Membership : null)
        {
            Record = record;
        }

        internal IInventoryRecord Record { get; private set; }
        internal override Guid? ObjectGuid { get { return Record.ObjectGuid; } }
    }

    // One issue per enabled declaration, including empty families. Qualification
    // consumes the sealed collection without retaining its rows or rereading a provider.
    internal sealed class ScalarIssue
    {
        internal readonly Guid CollectionId;
        internal readonly RuleDefinition Definition;
        internal readonly ReadOnlyCollection<AccountResult> Results;
        internal readonly CatalogPositionCoverage Coverage;
        internal readonly bool Limited;

        internal ScalarIssue(RuleDefinition definition, Plan plan, DomainCollection collection,
            HashSet<Guid> duplicates, MembershipIndex membership, AccountSettingEvaluator evaluator,
            List<DomainGuidance> guidance, bool groupApprovalExpired)
        {
            Definition = definition;
            CollectionId = collection.CollectionId;
            var check = definition.Check;
            var target = check.GetGroupGuid();
            if (target.HasValue)
                membership.Select(target.Value);
            var family = System.Linq.Enumerable.First(collection.GetFamilyEvidence(),
                candidate => candidate.ObjectFamily == check.ObjectFamily);
            var population = family.GetPopulation();
            if (population != null)
                Coverage = new CatalogPositionCoverage(population);
            string blocked = check.ObjectFamily == "Groups"
                ? check.Catalog.Definition.ApprovalFailure(groupApprovalExpired) : null;
            if (blocked != null && family.ObservedRowCount == 0)
            {
                Limited = true;
                guidance.Add(new DomainGuidance(blocked, check.CheckId));
            }
            bool complete = family.Coverage == "Complete";
            var decisions = new List<AccountResult>(family.ObservedRowCount);
            int end = family.FirstRowIndex + family.ObservedRowCount;
            for (int index = family.FirstRowIndex; index < end; index++)
            {
                var item = collection.Rows[index];
                var account = item as DomainAccountRow;
                if (Coverage != null && item.Replayed)
                {
                    Coverage.Replay();
                    continue;
                }
                Guid? subject = item.ObjectGuid;
                AccountResult decision;
                if (subject.HasValue && duplicates.Contains(subject.Value))
                    decision = new AccountResult("Unknown", "SubjectIdentityAmbiguous", subject);
                else if (check.Catalog != null)
                    decision = Qualify(check.Catalog, item, complete, plan.Profile.SearchBase, blocked);
                else if (target.HasValue)
                    decision = membership.Decide(subject.Value, item.Membership, account.Account.PrimaryGroupId, complete);
                else
                    decision = AccountProjection.Decide(evaluator, plan.Profile.SearchBase, true, null,
                        check.Rule, check.AllowPasswordNeverExpires, account.Account,
                        plan.Domain.OneLevel ? account.Observation != null : item.ReaderViewVerified,
                        complete, account.Observation != null);
                if (decision.Outcome != "Unknown" && account != null && account.Observation != null)
                    decision.AttachObservation(account.Observation);
                decisions.Add(decision);
                if (Coverage != null && item.Counted)
                {
                    // An Unknown still answers a position. An absent or misbound subject cannot.
                    Coverage.Observe();
                    if (item.Matched && decision.ObjectGuid == subject)
                        Coverage.Match();
                }
                if (decision.Outcome == "Unknown")
                {
                    Limited = true;
                    guidance.Add(new DomainGuidance(decision.Reason, check.CheckId, decisions.Count, decision.ObjectGuid));
                }
            }
            if (Coverage != null)
            {
                Coverage.Seal();
                if (Coverage.Reason != "Complete")
                    Limited = true;
            }
            Results = Plan.Freeze(decisions);
        }

        private AccountResult Qualify(DomainCatalogBinding binding, DomainRow row, bool complete,
            string scope, string blocked)
        {
            Guid? subject = row.ObjectGuid;
            if (!subject.HasValue) return new AccountResult("Unknown", "SubjectIdentityUnverified");
            if (!row.ReaderViewVerified) return new AccountResult("Unknown", "ReaderViewUnverified", subject);

            bool? enabled = null, expiresFlag = null;
            CatalogDecision result;
            if (binding.Definition.Family == "Group")
            {
                var group = ((DomainGroupRow)row).Group;
                if (group.Facts == null) return new AccountResult("Unknown", "InsufficientEvidence", subject);
                var rule = binding.Definition;
                var observed = group.Facts.Project((DomainGroupRow)row, CollectionId, scope, rule);
                result = rule.Decide(observed, blocked: blocked);
            }
            else
            {
                var account = ((DomainAccountRow)row).Account;
                if (!account.UserAccountControl.HasValue)
                    return new AccountResult("Unknown", account.HasAccountControl ?
                        "UserAccountControlInvalid" : "UserAccountControlMissing", subject);
                result = binding.Project(subject.Value, CollectionId, account.UserAccountControl.Value,
                    out enabled, out expiresFlag);
            }
            // Subtree checks lack independent OneLevel receipts. Negative conclusions and
            // computer observations require family closure. Positive User evidence survives.
            if (!complete && (result.Outcome == "ScopedNonfinding" || result.Outcome == "NotObserved" ||
                (binding.Projection != null && binding.Projection.TargetsComputer && result.Outcome == "Observed")))
                return new AccountResult("Unknown", "PageIncomplete", subject, enabled, expiresFlag);
            return new AccountResult(result.Outcome, result.Reason, subject, enabled, expiresFlag);
        }
    }

    public sealed class DomainCheckResult
    {
        public string CheckId { get { return Definition.CheckId; } }
        public string RuleId { get { return Definition.RuleId; } }
        public ReadOnlyCollection<AccountResult> Results { get; private set; }

        internal readonly ScalarIssue Issue;
        internal readonly RuleDefinition Definition;

        public CatalogPositionCoverage GetCoverage() { return Issue.Coverage; }
        public int GetDefinitionVersion() { return Definition.DefinitionVersion; }

        internal DomainCheckResult(ScalarIssue issue)
        {
            Issue = issue;
            Definition = issue.Definition;
            Results = issue.Results;
        }
    }

    public sealed class DomainEvaluation
    {
        public Guid EvaluationId { get; private set; }
        public DomainCollection Collection { get; private set; }
        public string Status { get; private set; }
        public ReadOnlyCollection<DomainCheckResult> Checks { get; private set; }
        internal ReadOnlyCollection<DomainGuidance> Guidance { get; private set; }

        internal Lazy<DomainReportSummary> ReportSummary;

        private DomainEvaluation(DomainCollection collection, string status, List<DomainCheckResult> checks,
            List<DomainGuidance> guidance)
        {
            Collection = collection;
            Status = status;
            Checks = Plan.Freeze(checks);
            Guidance = Plan.Freeze(guidance);
            EvaluationId = Guid.NewGuid();
        }

        internal static ScanResult Evaluate(Plan plan, DomainCollection collection, AccountSettingEvaluator evaluator)
        {
            var duplicates = collection.AmbiguousSubjects;
            if (duplicates == null)
            {
                var seen = new HashSet<Guid>();
                duplicates = new HashSet<Guid>();
                foreach (var item in collection.Rows)
                {
                    Guid? subject = item.ObjectGuid;
                    if (subject.HasValue && !seen.Add(subject.Value))
                        duplicates.Add(subject.Value);
                }
            }

            bool limited = collection.Coverage != "Complete";
            var checks = new List<DomainCheckResult>(plan.Domain.Checks.Count);
            var guidance = new List<DomainGuidance>();
            if (collection.Reason != null)
                guidance.Add(new DomainGuidance(collection.Reason));

            var membership = plan.Domain.ReadsMembership ? new MembershipIndex(collection) : null;
            bool groupApprovalExpired = collection.GroupPolicyExpired ||
                (plan.Domain.AssessesGroups && DateTimeOffset.UtcNow >= plan.Domain.GroupApprovalEnd);
            foreach (var definition in plan.Domain.GetDeclaredChecks())
            {
                if (!definition.Enabled)
                    continue;
                var issue = new ScalarIssue(definition, plan, collection, duplicates, membership, evaluator, guidance,
                    groupApprovalExpired);
                if (issue.Limited)
                    limited = true;
                checks.Add(new DomainCheckResult(issue));
            }
            return new ScanResult(plan, new DomainEvaluation(collection, limited ? "Limited" : "Complete", checks, guidance));
        }
    }

    // Detached reporting values for inventory-bound subtree accounts. Never
    // retain a plan, row, population reference or evaluator in a returned view.
    public sealed class DomainReportCoverage
    {
        public string ObjectFamily { get; private set; }
        public string CheckId { get; private set; }
        public long? Expected { get; private set; }
        public long Observed { get; private set; }
        public long? Matched { get; private set; }
        public long? Missing { get { return Expected - Matched; } }
        public long? Unexpected { get { return Observed - Matched; } }
        public string Reason { get; private set; }
        public string NextSafeObservation { get; private set; }

        internal DomainReportCoverage(DomainFamilyEvidence family)
        {
            ObjectFamily = family.ObjectFamily;
            var proof = family.GetPopulation();
            if (proof != null)
            {
                Expected = proof.Expected;
                Observed = proof.Observed;
                Matched = proof.Matched;
            }
            Explain(family.Reason);
        }

        internal DomainReportCoverage(DomainCheckResult check, string refusal)
        {
            ObjectFamily = check.Definition.Family;
            CheckId = check.CheckId;
            var proof = check.GetCoverage();
            if (proof != null)
            {
                Expected = proof.Expected;
                Observed = proof.Observed;
                Matched = proof.Matched;
            }
            Explain(proof == null ? refusal : proof.Reason);
        }

        private void Explain(string reason)
        {
            if (reason == null || reason == "Complete")
                return;
            var gap = new DomainGuidance(reason);
            Reason = gap.Reason;
            NextSafeObservation = gap.NextSafeObservation;
        }
    }

    public sealed class DomainReportAnswer
    {
        public string CheckId { get; private set; }
        public string RuleId { get; private set; }
        public int DefinitionVersion { get; private set; }
        public string Operator { get; private set; }
        public bool Expected { get; private set; }
        public string Guidance { get; private set; }
        public string Severity { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public Guid? ObservationId { get; private set; }
        public string NextSafeObservation { get; private set; }

        internal DomainReportAnswer(RuleDefinition definition, AccountResult issued)
        {
            CheckId = definition.CheckId;
            RuleId = definition.RuleId;
            DefinitionVersion = definition.DefinitionVersion;
            Operator = definition.Operator;
            Expected = (bool)definition.Expected;
            if (issued.Outcome == "Finding")
                Guidance = definition.Guidance;
            Severity = definition.Severity;
            Outcome = issued.Outcome;
            Reason = issued.Reason;
            ObservationId = issued.GetObservationId();
            if (Outcome == "Unknown")
                NextSafeObservation = new DomainGuidance(Reason).NextSafeObservation;
        }
    }

    public sealed class DomainReportObject
    {
        public string ObjectFamily { get; private set; }
        public Guid ObjectGuid { get; private set; }
        public Guid CollectionId { get; private set; }
        public int BatchOrdinal { get; private set; }
        public int RowIndex { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }
        public int Findings { get; private set; }
        public int Unknown { get; private set; }
        public ReadOnlyCollection<DomainReportAnswer> Checks { get; private set; }

        internal DomainReportObject(DomainReport.Subject subject)
        {
            if (!subject.Visible)
                throw new InvalidOperationException("The subject is unavailable.");
            ObjectFamily = subject.Family;
            ObjectGuid = subject.Id;
            CollectionId = subject.CollectionId;
            BatchOrdinal = subject.Batch.Ordinal;
            RowIndex = subject.RowIndex;
            ObservedAt = subject.Batch.ObservedAt;
            var answers = new List<DomainReportAnswer>(subject.Columns.Count);
            foreach (var check in subject.Columns)
            {
                var result = subject.Read(check);
                if (result.Outcome == "Finding") Findings++;
                if (result.Outcome == "Unknown") Unknown++;
                answers.Add(new DomainReportAnswer(check.Definition, result));
            }
            Checks = Plan.Freeze(answers);
        }
    }

    public sealed class DomainReportSummary
    {
        public Guid CollectionId { get; private set; }
        public Guid EvaluationId { get; private set; }
        public string Status { get; private set; }
        public string Coverage { get; private set; }
        public long Issued { get; private set; }
        public long Unknown { get; private set; }
        public int VisibleObjects { get; private set; }
        public int WithheldObjects { get; private set; }
        public long WithheldUnknown { get; private set; }
        public ReadOnlyDictionary<string, long> Totals { get; private set; }
        public ReadOnlyDictionary<string, long> FindingsBySeverity { get; private set; }
        public ReadOnlyCollection<DomainReportObject> Affected { get; private set; }
        public ReadOnlyCollection<DomainReportCoverage> Families { get; private set; }
        public ReadOnlyCollection<DomainReportCoverage> Checks { get; private set; }

        internal DomainReportSummary(DomainEvaluation evaluation, IEnumerable<DomainReport.Subject> subjects)
        {
            CollectionId = evaluation.Collection.CollectionId;
            EvaluationId = evaluation.EvaluationId;
            Status = evaluation.Status;
            Coverage = evaluation.Collection.Coverage;
            var families = new List<DomainReportCoverage>();
            foreach (var family in evaluation.Collection.GetFamilyEvidence())
                families.Add(new DomainReportCoverage(family));
            Families = Plan.Freeze(families);
            var checks = new List<DomainReportCoverage>();
            foreach (var check in evaluation.Checks)
                checks.Add(new DomainReportCoverage(check, evaluation.Collection.Reason));
            Checks = Plan.Freeze(checks);

            var totals = new CatalogMap<long>();
            var severities = new CatalogMap<long>();
            var preview = new List<DomainReportObject>();
            foreach (var subject in subjects)
            {
                bool affected = false;
                if (subject.Visible) VisibleObjects++;
                else WithheldObjects++;
                foreach (var check in subject.Columns)
                {
                    var result = subject.Read(check);
                    Issued++;
                    Count(totals, result.Outcome);
                    if (result.Outcome == "Finding")
                    {
                        Count(severities, check.Definition.Severity);
                        affected = true;
                    }
                    if (result.Outcome == "Unknown")
                    {
                        Unknown++;
                        if (!subject.Visible) WithheldUnknown++;
                        affected = true;
                    }
                }
                if (subject.Visible && affected && preview.Count < 5)
                    preview.Add(new DomainReportObject(subject));
            }
            Totals = totals.Freeze();
            FindingsBySeverity = severities.Freeze();
            Affected = Plan.Freeze(preview);
        }

        private static void Count(CatalogMap<long> counts, string name)
        {
            long count;
            counts.TryGetValue(name, out count);
            counts[name] = count + 1;
        }
    }

    public sealed class DomainReport
    {
        public string ScopeId { get; private set; }
        public string NamingContext { get; private set; }
        public DomainEvaluation Evaluation { get; private set; }

        internal DomainReport(ScanResult scan)
        {
            ScopeId = scan.Plan.Profile.ScopeId;
            NamingContext = scan.Plan.Profile.NamingContext;
            Evaluation = scan.Domain;
            var settings = scan.Plan.Domain;
            if (settings.Population != null && (settings.AssessesGroups || settings.ExplicitFamilies.Count == 2) &&
                System.Linq.Enumerable.All(Evaluation.Checks, check => check.Definition.Expected is bool))
            {
                columns = new Dictionary<string, List<DomainCheckResult>>(StringComparer.Ordinal);
                foreach (var family in Evaluation.Collection.GetFamilyEvidence())
                    columns.Add(family.ObjectFamily, new List<DomainCheckResult>());
                foreach (var check in Evaluation.Checks)
                    columns[check.Definition.Family].Add(check);
            }
        }

        private readonly Dictionary<string, List<DomainCheckResult>> columns;

        public DomainReportSummary GetSummary()
        {
            RequireBoundAccounts();
            return System.Threading.LazyInitializer.EnsureInitialized(ref Evaluation.ReportSummary,
                () => new Lazy<DomainReportSummary>(() => new DomainReportSummary(Evaluation, Subjects()))).Value;
        }

        // Lookup includes subjects with no findings. Absence, unverified
        // visibility and an identity dispute produce the same empty response.
        public DomainReportObject GetObject(Guid objectGuid)
        {
            foreach (var subject in Subjects())
                if (subject.Visible && subject.Id == objectGuid)
                    return new DomainReportObject(subject);
            return null;
        }

        public IEnumerable<DomainReportObject> GetObjects()
        {
            return ReadObjects(false);
        }

        public IEnumerable<DomainReportObject> GetFindingsByObject()
        {
            return ReadObjects(true);
        }

        // Use the same issued positions as object detail. Equal reasons do not establish
        // a shared prerequisite, and this report has no comparable observation costs.
        public string GetObservationAdvice()
        {
            const int limit = 3;
            var ranked = new List<Observation>(limit);
            var unrated = new List<Observation>(limit);
            long rankedCount = 0, unratedCount = 0;
            foreach (var subject in Subjects())
            {
                if (!subject.Visible)
                    continue;
                foreach (var check in subject.Columns)
                {
                    var answer = subject.Read(check);
                    if (answer.Outcome != "Unknown")
                        continue;
                    byte priority = PilotReport.ThresholdCode(check.Definition.Severity);
                    if (priority == 0) unratedCount++;
                    else rankedCount++;
                    var section = priority == 0 ? unrated : ranked;
                    var item = new Observation {
                        Priority = priority, Family = subject.Family, Id = subject.Id,
                        Check = check.Definition, Reason = answer.Reason
                    };
                    // Keep only the best few while counting the entire visible view.
                    int slot = section.BinarySearch(item);
                    if (slot >= 0)
                        throw new InvalidOperationException("The report repeated a visible decision.");
                    slot = ~slot;
                    if (slot >= limit)
                        continue;
                    if (section.Count == limit)
                        section.RemoveAt(limit - 1);
                    section.Insert(slot, item);
                }
            }
            string text = String.Format(CultureInfo.InvariantCulture,
                "Visible Unknown={0} Evaluation={1:D} Collection={2:D}\r\n" +
                "Cost unknown. Obtain separate approval before a new Plan and Scan.\r\n",
                rankedCount + unratedCount, Evaluation.EvaluationId, Evaluation.Collection.CollectionId) +
                Observation.Section("Ranked", rankedCount, ranked) +
                Observation.Section("Unrated", unratedCount, unrated);
            if (Encoding.UTF8.GetByteCount(text) > 4096)
                throw new InvalidOperationException("The observation advice exceeds its display limit.");
            return text;
        }

        private struct Observation : IComparable<Observation>
        {
            internal byte Priority;
            internal string Family, Reason;
            internal Guid Id;
            internal RuleDefinition Check;

            public int CompareTo(Observation other)
            {
                int order = other.Priority.CompareTo(Priority);
                if (order == 0) order = String.CompareOrdinal(Family, other.Family);
                if (order == 0) order = Id.CompareTo(other.Id);
                if (order == 0) order = String.CompareOrdinal(Check.CheckId, other.Check.CheckId);
                return order != 0 ? order : Check.DefinitionVersion.CompareTo(other.Check.DefinitionVersion);
            }

            internal static string Section(string title, long count, List<Observation> candidates)
            {
                // Reserve space for both sections. Never split an escaped label or sentence.
                var rows = new StringBuilder();
                int shown = 0, bytes = 0;
                foreach (var item in candidates)
                {
                    var gap = new DomainGuidance(item.Reason);
                    string row = String.Format(CultureInfo.InvariantCulture,
                        "  {0} {1}/{2:D} Check={3} Version={4} Reason={5}\r\n    {6}\r\n",
                        PilotReport.Token(item.Check.Severity), item.Family, item.Id,
                        PilotReport.Token(item.Check.CheckId), item.Check.DefinitionVersion,
                        gap.Reason, gap.NextSafeObservation);
                    bytes += Encoding.UTF8.GetByteCount(row);
                    if (bytes > 1800)
                        break;
                    rows.Append(row);
                    shown++;
                }
                return String.Format(CultureInfo.InvariantCulture, "{0} {1} of {2}\r\n{3}", title, shown, count, rows);
            }
        }

        private IEnumerable<DomainReportObject> ReadObjects(bool findingsOnly)
        {
            foreach (var subject in Subjects())
            {
                if (!subject.Visible)
                    continue;
                if (findingsOnly && !subject.HasFinding())
                    continue;
                yield return new DomainReportObject(subject);
            }
        }

        private void RequireBoundAccounts()
        {
            if (columns == null)
                throw new InvalidOperationException("Select a population-bound User and Computer assessment.");
        }

        // One result per non-replayed encounter. Advance even for a withheld
        // subject, so a hidden row cannot shift subsequent issued answers.
        internal struct Subject
        {
            internal Guid Id;
            internal string Family;
            internal Guid CollectionId;
            internal DomainBatch Batch;
            internal int RowIndex;
            internal int Offset;
            internal bool Visible;
            internal List<DomainCheckResult> Columns;

            internal AccountResult Read(DomainCheckResult check)
            {
                var answer = check.Results[Offset];
                if (answer.ObjectGuid != Id || (!Visible && answer.Outcome != "Unknown"))
                    throw new InvalidOperationException("The issued answer does not match its sealed subject.");
                return answer;
            }

            internal bool HasFinding()
            {
                foreach (var check in Columns)
                    if (Read(check).Outcome == "Finding")
                        return true;
                return false;
            }
        }

        private IEnumerable<Subject> Subjects()
        {
            RequireBoundAccounts();
            var collection = Evaluation.Collection;
            int batchIndex = 0;
            foreach (var family in collection.GetFamilyEvidence())
            {
                var checks = columns[family.ObjectFamily];
                int offset = 0;
                int end = batchIndex + family.AcceptedBatchCount;
                while (batchIndex < end)
                {
                    var batch = collection.Batches[batchIndex++];
                    int after = batch.FirstRowIndex + batch.RowCount;
                    for (int rowIndex = batch.FirstRowIndex; rowIndex < after; rowIndex++)
                    {
                        var row = collection.Rows[rowIndex];
                        if (row.Replayed)
                            continue;
                        Guid id = row.ObjectGuid.Value;
                        yield return new Subject {
                            Id = id, Family = family.ObjectFamily, Columns = checks, Offset = offset++,
                            CollectionId = collection.CollectionId, Batch = batch, RowIndex = rowIndex,
                            Visible = row.Counted && !collection.AmbiguousSubjects.Contains(id)
                        };
                    }
                }
                foreach (var check in checks)
                    if (check.Results.Count != offset)
                        throw new InvalidOperationException("The report requires all issued subjects.");
            }
        }

        public ReadOnlyCollection<DomainGuidance> GetGuidance()
        {
            return Evaluation.Guidance;
        }

        public ReadOnlyCollection<GroupRecord> GetGroups()
        {
            return Evaluation.Collection.GroupInventory();
        }

        public ReadOnlyCollection<GpoRecord> GetGpos()
        {
            return Evaluation.Collection.GpoInventory();
        }
    }

    public sealed class DomainGuidance
    {
        public string Reason { get; private set; }
        public string CheckId { get; private set; }
        public int? RowOrdinal { get; private set; }
        public Guid? ObjectGuid { get; private set; }
        public string NextSafeObservation { get; private set; }

        internal DomainGuidance(string reason, string checkId = null, int? rowOrdinal = null, Guid? objectGuid = null)
        {
            // Show only recognized reasons. Future providers may supply details that do not belong in a report.
            var next = DescribeNextObservation(reason);
            Reason = next == null ? "EvidenceQualificationRequired" : reason;
            CheckId = checkId;
            RowOrdinal = rowOrdinal;
            ObjectGuid = objectGuid;
            NextSafeObservation = next ?? "Identify the missing evidence qualification within the approved scope.";
        }

        private static string DescribeNextObservation(string reason)
        {
            switch (reason)
            {
                case "DirectoryIdentityUnavailable":
                    return "Establish the identity of the approved directory source before requesting another observation.";
                case "DirectoryIdentityMismatch":
                    return "Confirm that the configured source is the approved directory before requesting another observation.";
                case "CheckpointPending":
                    return "Resume the approved checkpoint to assess the pending Computer population.";
                case "CheckpointRestartPending":
                    return "Authorize RestartComputers to read the Computer population from its first page.";
                case "CheckpointCursorExpired":
                    return "The source offered a previous session cursor. Check its paging session before a new scan.";
                case "DirectoryReadDenied":
                    return "Confirm authorized read access for the existing scope and reader before requesting another observation.";
                case "DirectoryReadUnavailable":
                    return "Verify availability of the approved source and bounded page provider.";
                case "DirectoryPageBindingMismatch":
                    return "Verify that the provider binds each page to its active approved request.";
                case "DomainFamilyEvidenceUnverified":
                    return "Confirm the returned object family, identity and location before accepting this page.";
                case "ObservationTimeUnverified":
                    return "Verify the observation times and order of the directory pages.";
                case "PageFieldLimitExceeded":
                    return "Check the returned account names, categories and class counts against the supported bounds.";
                case "PageProgressUnavailable":
                    return "Check why the provider returned consecutive empty pages without a terminal reply.";
                case "ProviderAttemptLimitExceeded":
                    return "Review the approved attempt limit, including identity and continuation requests.";
                case "DeadlineExceeded":
                    return "Review the approved deadline and any unfinished scope before scheduling another observation.";
                case "AllocationBudgetExhausted":
                    return "Review the approved allocation limit and page size for this scope.";
                case "EvidenceBudgetExhausted":
                    return "Review the size of the returned evidence or select fewer object families in one assessment.";
                case "PageBudgetExhausted":
                    return "Review whether an independently approved page budget can cover the same scope.";
                case "RowBudgetExhausted":
                    return "Review whether an independently approved row budget can cover the same scope.";
                case "PageLimitExceeded":
                    return "Qualify provider replies within the approved rows-per-page limit.";
                case "PageContinuationInvalid":
                case "PageContinuationRepeated":
                case "PageContinuationUnavailable":
                    return "Verify bounded page continuation with the approved provider.";
                case "ReaderViewUnverified":
                    return "Establish the approved reader's visibility before treating the observed scope as covered.";
                case "NoSubjectsObserved":
                    return "Confirm population coverage for the approved selector before concluding that no subjects match.";
                case "InventoryMissing":
                case "InventoryExpired":
                case "InventorySourceUnpinned":
                case "InventorySourceMismatch":
                case "InventoryDomainMismatch":
                case "InventoryScopeMismatch":
                case "InventoryVersionMismatch":
                case "InventoryInvalid":
                case "InventoryCheckMissing":
                case "InventoryCheckInvalid":
                case "InventoryUnapproved":
                    return "Confirm the current approved inventory for this check, domain and scope.";
                case "InsufficientEvidence":
                case "ApplicabilityUnverified":
                    return "Verify that all required object fields are visible and complete.";
                case "GroupMembershipUnverified":
                    return "Verify selected group identity, primary group and complete membership ranges under the approved reader.";
                case "PolicyIdentityAmbiguous":
                    return "Establish a single directory object for the policy identity in the selected domain.";
                case "SubjectIdentityAmbiguous":
                case "SubjectIdentityUnverified":
                    return "Verify the subject's unique directory identity within the approved scope.";
                case "SubjectKindUnverified":
                case "SubjectOutOfScope":
                case "SubjectOutOfSelector":
                    return "Verify that the returned object matches the approved user scope and selector.";
                case "PasswordLastSetMissing":
                case "PasswordLastSetInvalid":
                case "PasswordLastSetUnavailable":
                    return "Verify the password-last-set observation for this account under the approved reader view.";
                case "UserAccountControlInvalid":
                case "UserAccountControlMissing":
                    return "Obtain a usable account-control fact for the same subject and approved reader view.";
                case "PopulationSourceUnverified":
                    return "Verify the page source and cohort against the approved population.";
                case "PopulationBudgetExhausted":
                    return "Check the inventory size and the approved collection budget.";
                case "PositionMismatch":
                    return "Reconcile issued check positions with the approved population and check settings.";
                case "PopulationRosterMismatch":
                    return "Reconcile returned identities with the sealed population before relying on aggregate coverage.";
                case "PopulationCoverageUnverified":
                    return "Confirm population coverage for the approved OU and reader before drawing a population conclusion.";
                case "PageIncomplete":
                    return "Establish terminal coverage for the same approved scope before drawing an absence conclusion.";
                default:
                    return null;
            }
        }
    }
}
