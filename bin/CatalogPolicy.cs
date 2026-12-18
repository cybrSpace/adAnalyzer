using System;
using System.Collections.Generic;
using System.Linq;

namespace ADAnalyzer.Assessment
{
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

        internal PolicyReference(PolicyCandidate selected, DateTimeOffset from, DateTimeOffset through, Guid collection)
        {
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

    internal static class ResultantPolicy
    {
        // A missing assignment is not proof of default applicability. An incomplete
        // membership graph cannot displace a complete direct assignment.
        private static PolicyCandidate Select(Dictionary<string, object> evidence)
        {
            var input = CatalogInput.Require(evidence, "Candidates") as object[];
            if (input == null || input.Length == 0 || input.Length > 256)
                return null;
            var candidates = new List<PolicyCandidate>();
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
                if (!true.Equals(CatalogInput.Require(evidence, "MembershipComplete")))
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
            Dictionary<string, object> facts)
        {
            if (request == null || input == null)
                return null;
            try
            {
                var fields = CatalogInput.Map(input, 19);
                if (!request.PolicyAuthority.Matches(fields, request, row))
                    return null;
                var selected = Select(fields);
                if (selected == null)
                    return null;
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
                return new PolicyReference(selected, (DateTimeOffset)fields["ObservedFrom"],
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
}
