using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Management.Automation;
using System.Numerics;
using System.Reflection;

namespace ADAnalyzer
{
    public static class ReviewedPlanInput
    {
        private const int MaximumDepth = 40;
        private const string PassiveDataRequired = "Reviewed remediation plans must contain only passive data.";
        private const string InvalidConsentTarget =
            "Remediation target distinguished name is missing or differs from the verified identity.";
        private const PSMemberTypes ExtendedScalarMembers = PSMemberTypes.AliasProperty | PSMemberTypes.NoteProperty |
            PSMemberTypes.ScriptProperty | PSMemberTypes.CodeProperty | PSMemberTypes.ScriptMethod | PSMemberTypes.CodeMethod;
        private static readonly Type HalfType = typeof(object).Assembly.GetType("System.Half");
        private static readonly Type Signed128Type = typeof(object).Assembly.GetType("System.Int128");
        private static readonly Type Unsigned128Type = typeof(object).Assembly.GetType("System.UInt128");
        private static readonly PropertyInfo HashtableComparer = typeof(Hashtable).GetProperty(
            "EqualityComparer", BindingFlags.Instance | BindingFlags.NonPublic);
        // OrderedDictionary keeps its comparer private on both supported .NET families.
        private static readonly FieldInfo OrderedComparer = typeof(OrderedDictionary).GetField(
            "_comparer", BindingFlags.Instance | BindingFlags.NonPublic);

        public static object Capture(PSObject plan)
        {
            return CaptureValue(plan, 0);
        }

        private static object CaptureValue(object value, int depth)
        {
            if (value == null)
            {
                return null;
            }
            if (depth > MaximumDepth)
            {
                throw new ArgumentException(PassiveDataRequired);
            }

            PSObject input = PSObject.AsPSObject(value);
            object data = input.BaseObject;
            Type type = data.GetType();
            if (type == typeof(PSCustomObject))
            {
                return CaptureRecord(input, depth);
            }
            if (type == typeof(Hashtable) || type == typeof(OrderedDictionary) ||
                (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Dictionary<,>) &&
                    type.GetGenericArguments()[0] == typeof(string)))
            {
                return CaptureDictionary((IDictionary)data, type, depth);
            }
            if (type.IsArray)
            {
                var array = (Array)data;
                if (array.Rank != 1)
                {
                    throw new ArgumentException(PassiveDataRequired);
                }

                var copy = new object[array.Length];
                int lowerBound = array.GetLowerBound(0);
                for (int index = 0; index < copy.Length; index++)
                {
                    copy[index] = CaptureValue(array.GetValue(lowerBound + index), depth + 1);
                }
                return copy;
            }
            if (type.IsPrimitive || type.IsEnum || type == typeof(string) || type == typeof(decimal) ||
                type == typeof(Guid) || type == typeof(DateTime) || type == typeof(DateTimeOffset) ||
                type == typeof(TimeSpan) || type == typeof(BigInteger) || type == HalfType ||
                type == Signed128Type || type == Unsigned128Type)
            {
                foreach (PSMemberInfo member in input.Members.Match("*", ExtendedScalarMembers))
                {
                    if (member.IsInstance)
                    {
                        throw new ArgumentException(PassiveDataRequired);
                    }
                }
                return data;
            }

            throw new ArgumentException(PassiveDataRequired);
        }

        private static PSObject CaptureRecord(PSObject input, int depth)
        {
            var copy = new PSObject();
            foreach (PSPropertyInfo property in input.Properties)
            {
                if (property.GetType() != typeof(PSNoteProperty))
                {
                    bool isConsentTarget = String.Equals(property.Name, "DistinguishedName", StringComparison.OrdinalIgnoreCase);
                    throw new ArgumentException(isConsentTarget ? InvalidConsentTarget : PassiveDataRequired);
                }
                copy.Properties.Add(new PSNoteProperty(property.Name, CaptureValue(property.Value, depth + 1)));
            }
            return copy;
        }

        private static OrderedDictionary CaptureDictionary(IDictionary input, Type type, int depth)
        {
            var copy = new OrderedDictionary(ReadStandardComparer(input, type));
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry entry in input)
            {
                string name = entry.Key as string;
                if (String.IsNullOrEmpty(name) || !names.Add(name))
                {
                    throw new ArgumentException(PassiveDataRequired);
                }
                copy.Add(name, CaptureValue(entry.Value, depth + 1));
            }
            return copy;
        }

        private static StringComparer ReadStandardComparer(IDictionary input, Type type)
        {
            // The exact supported native types are checked before reaching this method.
            // Read their comparer references without looking up any caller-owned keys.
            object comparer;
            if (type == typeof(Hashtable) && HashtableComparer != null)
            {
                comparer = HashtableComparer.GetValue(input, null);
            }
            else if (type == typeof(OrderedDictionary) && OrderedComparer != null)
            {
                comparer = OrderedComparer.GetValue(input);
            }
            else if (type.IsGenericType)
            {
                comparer = type.GetProperty("Comparer").GetValue(input, null);
            }
            else
            {
                throw new ArgumentException(PassiveDataRequired);
            }

            if (comparer == null || Object.ReferenceEquals(comparer, EqualityComparer<string>.Default))
            {
                return StringComparer.Ordinal;
            }
            var standard = comparer as StringComparer;
            if (standard == null || standard.GetType().Assembly != typeof(string).Assembly)
            {
                throw new ArgumentException(PassiveDataRequired);
            }
            return standard;
        }
    }
}
