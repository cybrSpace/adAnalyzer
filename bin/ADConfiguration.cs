using System;
using System.Collections;

namespace ADAnalyzer
{
    // Public methods deliberately expose no automatically serialized properties.
    // This is a serialization contract, not an access-control boundary.
    public sealed class ConfigurationState
    {
        private readonly object profile;

        public ConfigurationState(object profile)
        {
            if (profile == null)
            {
                throw new ArgumentNullException("profile");
            }

            this.profile = profile;
        }

        public object GetProfile()
        {
            return this.profile;
        }
    }

    // Reusable internal state without properties that serializers enumerate.
    public sealed class InternalState
    {
        private readonly object value;

        public InternalState(object value)
        {
            if (value == null)
            {
                throw new ArgumentNullException("value");
            }

            this.value = value;
        }

        public object GetValue()
        {
            return this.value;
        }
    }
}

namespace ADAnalyzer.Directory
{
    public static class DomainSettings
    {
        // The schema-defined quota at the domain root is a single 32-bit count.
        public static object BindMachineAccountQuota(string expectedRoot, object reportedRoot, object quota)
        {
            if (string.IsNullOrEmpty(expectedRoot) ||
                !string.Equals(expectedRoot, reportedRoot as string, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            if (quota is int && (int)quota >= 0 ||
                quota is uint && (uint)quota <= int.MaxValue ||
                quota is long && (long)quota >= 0 && (long)quota <= int.MaxValue)
            {
                return quota;
            }

            return null;
        }

        public static Hashtable EvaluateMachineAccountQuota(string target, long? quota, long maximum)
        {
            string status = "Unknown";
            if (quota.HasValue && quota.Value >= 0 && quota.Value <= int.MaxValue)
            {
                status = quota.Value > maximum ? "Fail" : "Pass";
            }

            return new Hashtable(StringComparer.OrdinalIgnoreCase)
            {
                { "RuleId", "DOMAIN.MACHINE_ACCOUNT_QUOTA" },
                { "Status", status },
                { "Severity", "High" },
                { "Category", "Domain" },
                { "Target", target },
                { "Evidence", new object[0] },
                { "Message", "Configured quota; join rights may also be delegated through directory ACLs." },
                { "Object", null },
                { "Applicability", "Configured" }
            };
        }
    }
}
