using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace ADAnalyzer.Assessment
{
    public sealed partial class ScanCoordinator
    {
        private Route recordingRoute;
        private int recordingBudget;
        private RecordedReport lastRecording;

        // Trusted broker registration only. No new pipe command or file destination.
        public void EnableCatalogCapture(Guid routeId, int maximumBytes)
        {
            lock (gate)
            {
                Route route;
                if (closing || server != null || recordingRoute != null || operatorReader == null ||
                    !routes.TryGetValue(routeId, out route) || route.PilotPlan == null)
                    throw new InvalidOperationException("Select one restricted catalog before listening.");
                if (maximumBytes <= 0 || maximumBytes > RecordedReport.Maximum)
                    throw new ArgumentOutOfRangeException("maximumBytes");
                recordingRoute = route;
                recordingBudget = maximumBytes;
            }
        }

        // Called once before releasing the reservation. Neither the grant nor encoding owns a coordinator lock.
        private RecordedReport RecordSelected(IssuedCatalog issued, Route route, int budget)
        {
            try
            {
                if (!Approved(route, issued.OperatorSid, "Capture"))
                    return new RecordedReport(issued, "CaptureRefused");
                return RecordedReport.Create(issued, budget);
            }
            catch (RecordedReport.LimitExceeded)
            {
                return new RecordedReport(issued, "CaptureLimitExceeded");
            }
            catch (Exception)
            {
                // A corrupt projection must not hide a successful scan or replay its reads.
                return new RecordedReport(issued, "CaptureFailed");
            }
        }

        public RecordedReport GetCatalogCapture(Guid route, Guid revision, Guid request)
        {
            RecordedReport recording;
            lock (controls)
            {
                recording = lastRecording;
                if (closing || faulted || recording == null || recording.RequestId != request ||
                    recording.RouteId != route || recording.Revision != revision)
                    return null;
            }
            if (!Approved(recordingRoute, recording.OperatorSid, "Disclose"))
                throw new UnauthorizedAccessException();
            lock (controls)
                return !closing && !faulted && lastRecording == recording ? recording : null;
        }

        // An exact selection is trusted broker input, never authority supplied by the XML.
        internal static XmlReader ReadReport(byte[] payload, string selection)
        {
            if (payload == null || payload.Length == 0 || payload.Length > RecordedReport.Maximum)
                throw new InvalidDataException("Invalid recorded catalog size.");
            return RecordedReport.Open((byte[])payload.Clone(), payload.Length, selection);
        }

        public sealed class RecordedReport
        {
            internal const int Maximum = 16 * 1024 * 1024;
            private static readonly Encoding Utf8 = new UTF8Encoding(false, true);
            private readonly byte[] payload;
            private readonly int length;
            internal readonly string Selection;
            // Never serialize private registration metadata into the inspectable report.
            internal readonly string OperatorSid, BrokerSid, ReaderSid, Intent;
            internal const string Role = "RecordedOriginal";
            internal readonly string Audience;
            public Guid RequestId { get; private set; }
            public Guid RouteId { get; private set; }
            public Guid Revision { get; private set; }
            public Guid OperationId { get; private set; }
            public Guid CollectionId { get; private set; }
            public Guid EvaluationId { get; private set; }
            public string ProfileId { get; private set; }
            public DateTimeOffset CompletedAt { get; private set; }
            public string Status { get; private set; }

            internal RecordedReport(IssuedCatalog source, string status, byte[] data = null,
                int size = 0, string selection = null)
            {
                RequestId = source.Summary.RequestId;
                RouteId = source.Summary.RouteId;
                Revision = source.Revision;
                OperationId = source.OperationId;
                ProfileId = source.Result.Plan.ProfileId;
                CollectionId = source.Result.Evidence.CollectionId;
                EvaluationId = source.Result.EvaluationId;
                CompletedAt = source.CompletedAt;
                OperatorSid = source.OperatorSid;
                ReaderSid = source.ReaderSid;
                BrokerSid = source.BrokerSid;
                Intent = source.Intent;
                Audience = source.Audience;
                Status = status;
                payload = data;
                length = size;
                Selection = selection;
            }

            public XmlReader Read()
            {
                if (payload == null)
                    throw new InvalidOperationException("No recorded answer was issued.");
                return Open(payload, length, Selection);
            }

            // Stream the issuer-owned payload without publishing the mutable backing array.
            internal void WriteTo(FileStream stage)
            {
                if (stage == null || stage.Position != 0 || stage.Length != 0)
                    throw new InvalidOperationException("Select an issued recording and an empty protected stage.");
                if (indexedSource != null)
                {
                    Encode(indexedSource, stage, new DirectoryIndex(stage));
                    if (stage.Length != indexedLength ||
                        DecodedPositions(OpenIndexed(stage, null, null)) != Selection.Split(':')[3])
                        throw Invalid();
                    return;
                }
                using (Read()) { }
                stage.Write(payload, 0, length);
            }

            internal byte[] Copy()
            {
                if (payload == null)
                    throw new InvalidOperationException("No recorded answer was issued.");
                var copy = new byte[length];
                System.Buffer.BlockCopy(payload, 0, copy, 0, length);
                return copy;
            }

            // The receipt binds one file. Count and hash the deterministic encoding before
            // reserving capacity, then write it only to the broker's protected stage.
            private readonly IssuedCatalog indexedSource;
            private readonly long indexedLength;

            private RecordedReport(IssuedCatalog issued, string selection, long size)
                : this(issued, "Captured", null, 0, selection)
            {
                indexedSource = issued;
                indexedLength = size;
            }

            internal static RecordedReport CreateIndexed(IssuedCatalog issued, long budget)
            {
                using (var output = new Measure(budget))
                {
                    var authority = Encode(issued, output, new DirectoryIndex(output));
                    string selection = "Catalog2:" + Text(output.Length) + ":" + output.Finish() +
                        ":" + IssuedPositions(issued, authority);
                    return new RecordedReport(issued, selection, output.Length);
                }
            }

            private sealed class Measure : Stream
            {
                private readonly SHA256 hash = SHA256.Create();
                private readonly long budget;
                private long written;
                internal Measure(long budget) { this.budget = budget; }
                public override bool CanRead { get { return false; } }
                public override bool CanSeek { get { return false; } }
                public override bool CanWrite { get { return true; } }
                public override long Length { get { return written; } }
                public override long Position { get { return written; } set { throw new NotSupportedException(); } }
                public override void Flush() { }
                public override int Read(byte[] b, int i, int n) { throw new NotSupportedException(); }
                public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
                public override void SetLength(long n) { throw new NotSupportedException(); }

                public override void Write(byte[] bytes, int offset, int count)
                {
                    if (budget - written < count)
                        throw new LimitExceeded();
                    hash.TransformBlock(bytes, offset, count, bytes, offset);
                    written += count;
                }

                internal string Finish()
                {
                    hash.TransformFinalBlock(new byte[0], 0, 0);
                    return Convert.ToBase64String(hash.Hash);
                }

                protected override void Dispose(bool disposing)
                {
                    if (disposing) hash.Dispose();
                    base.Dispose(disposing);
                }
            }

            private const int IndexMagic = 0x32584449; // IDX2
            private const int FooterSize = 32;

            // XML first, then each object's ordered spans, sorted offsets, then a fixed footer.
            // A span includes all dependent rows until the next object's first row.
            private sealed class DirectoryIndex
            {
                private readonly Stream output;
                private readonly Dictionary<string, List<long>> positions =
                    new Dictionary<string, List<long>>(StringComparer.Ordinal);
                private string family, subject;
                private List<long> current;
                private long header, tail;

                internal DirectoryIndex(Stream output) { this.output = output; }

                internal void Mark(XmlWriter writer, string nextFamily, string nextSubject)
                {
                    if (header != 0 && family == nextFamily && subject == nextSubject)
                        return;
                    writer.Flush();
                    long position = output.Position;
                    if (header == 0)
                        header = position;
                    if (current != null)
                        current.Add(position);
                    family = nextFamily;
                    subject = nextSubject;
                    current = null;
                    if (String.IsNullOrEmpty(family) || String.IsNullOrEmpty(subject))
                        return;
                    // NUL cannot occur in an XML attribute. Match the exact pair with ordinal comparison.
                    string key = family + "\0" + subject;
                    if (!positions.TryGetValue(key, out current))
                        positions.Add(key, current = new List<long>(2));
                    current.Add(position);
                }

                internal void EndRows(XmlWriter writer)
                {
                    writer.Flush();
                    tail = output.Position;
                    if (current != null)
                        current.Add(tail);
                    if (header == 0)
                        header = tail;
                }

                internal void Append()
                {
                    long xmlLength = output.Position;
                    var offsets = new long[positions.Count];
                    int i = 0;
                    using (var writer = new BinaryWriter(output, Utf8, true))
                    {
                        foreach (string key in positions.Keys.OrderBy(value => value, StringComparer.Ordinal))
                        {
                            offsets[i++] = output.Position;
                            var bytes = Utf8.GetBytes(key);
                            writer.Write(bytes.Length);
                            writer.Write(bytes);
                            var spans = positions[key];
                            writer.Write(spans.Count / 2);
                            foreach (long offset in spans)
                                writer.Write(offset);
                        }
                        foreach (long offset in offsets)
                            writer.Write(offset);
                        writer.Write(xmlLength);
                        writer.Write(header);
                        writer.Write(tail);
                        writer.Write(offsets.Length);
                        writer.Write(IndexMagic);
                    }
                }
            }

            // One borrowed, verified file. Expose only complete XML rows and never index bytes.
            private sealed class RowStream : Stream
            {
                private readonly Stream input;
                private readonly IEnumerator<long> ranges;
                private long remaining;
                internal RowStream(Stream input, IEnumerable<long> ranges)
                {
                    this.input = input;
                    this.ranges = ranges.GetEnumerator();
                    Next();
                }
                public override bool CanRead { get { return true; } }
                public override bool CanSeek { get { return false; } }
                public override bool CanWrite { get { return false; } }
                public override long Length { get { throw new NotSupportedException(); } }
                public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
                public override void Flush() { }
                public override void Write(byte[] b, int i, int n) { throw new NotSupportedException(); }
                public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
                public override void SetLength(long n) { throw new NotSupportedException(); }

                private bool Next()
                {
                    if (!ranges.MoveNext())
                        return false;
                    long start = ranges.Current;
                    if (!ranges.MoveNext() || ranges.Current <= start)
                        throw Invalid();
                    remaining = ranges.Current - start;
                    input.Position = start;
                    return true;
                }

                public override int Read(byte[] bytes, int offset, int count)
                {
                    if (count == 0 || (remaining == 0 && !Next()))
                        return 0;
                    int n = input.Read(bytes, offset, (int)Math.Min(remaining, count));
                    if (n <= 0)
                        throw Invalid();
                    remaining -= n;
                    return n;
                }

                protected override void Dispose(bool disposing)
                {
                    if (disposing) ranges.Dispose();
                    base.Dispose(disposing);
                }
            }

            private static IEnumerable<long> Ranges(Stream file, string family, string subject)
            {
                if (file.Length <= FooterSize || (family == null) != (subject == null))
                    throw Invalid();
                using (var reader = new BinaryReader(file, Utf8, true))
                {
                    file.Position = file.Length - FooterSize;
                    long xmlLength = reader.ReadInt64(), header = reader.ReadInt64(), tail = reader.ReadInt64();
                    int count = reader.ReadInt32();
                    long directory = file.Length - FooterSize - 8L * count;
                    if (reader.ReadInt32() != IndexMagic || count < 0 || header <= 0 || tail < header ||
                        tail >= xmlLength || xmlLength > directory)
                        throw Invalid();
                    if (family == null)
                    {
                        yield return 0;
                        yield return xmlLength;
                        yield break;
                    }

                    string key = family + "\0" + subject;
                    int first = 0, last = count;
                    while (first < last)
                    {
                        int mid = first + (last - first) / 2;
                        file.Position = directory + 8L * mid;
                        long position = reader.ReadInt64();
                        if (position < xmlLength || position >= directory)
                            throw Invalid();
                        file.Position = position;
                        int size = reader.ReadInt32();
                        if (size < 3 || size > 3 * (128 + 256) + 1 || size > directory - file.Position)
                            throw Invalid();
                        int compare = String.CompareOrdinal(key, Utf8.GetString(reader.ReadBytes(size)));
                        if (compare < 0) { last = mid; continue; }
                        if (compare > 0) { first = mid + 1; continue; }

                        int n = reader.ReadInt32();
                        long cursor = file.Position;
                        if (n < 1 || 16L * n > directory - cursor)
                            throw Invalid();
                        yield return 0;
                        yield return header;
                        long previous = header;
                        for (int i = 0; i < n; i++)
                        {
                            file.Position = cursor + 16L * i;
                            long start = reader.ReadInt64(), end = reader.ReadInt64();
                            if (start < previous || end <= start || end > tail)
                                throw Invalid();
                            previous = end;
                            yield return start;
                            yield return end;
                        }
                        yield return tail;
                        yield return xmlLength;
                        yield break;
                    }
                    throw Invalid();
                }
            }

            internal static XmlReader OpenIndexed(Stream input, string family, string subject)
            {
                var rows = new RowStream(input, Ranges(input, family, subject));
                try { return Reader(rows, input.Length); }
                catch { rows.Dispose(); throw; }
            }

            internal sealed class LimitExceeded : IOException { }

            // Allocate once on explicit selection. Keep the owned array and exact length, not a second full copy.
            private sealed class Buffer : MemoryStream
            {
                internal Buffer(int budget) : base(new byte[budget], 0, budget, true, true)
                {
                    SetLength(0);
                }

                public override void Write(byte[] bytes, int offset, int count)
                {
                    if (count > Capacity - Position)
                        throw new LimitExceeded();
                    base.Write(bytes, offset, count);
                }

                public override void WriteByte(byte value)
                {
                    if (Position >= Capacity)
                        throw new LimitExceeded();
                    base.WriteByte(value);
                }
            }

            private static string Text(object value)
            {
                return value is DateTimeOffset ? ((DateTimeOffset)value).ToString("o", CultureInfo.InvariantCulture) :
                    Convert.ToString(value, CultureInfo.InvariantCulture);
            }

            private static void Attributes(XmlWriter writer, object[] fields)
            {
                for (int i = 0; i < fields.Length; i += 2)
                    if (fields[i + 1] != null)
                        writer.WriteAttributeString((string)fields[i], Text(fields[i + 1]));
            }

            private static void Row(XmlWriter writer, string kind, params object[] fields)
            {
                writer.WriteStartElement(kind);
                Attributes(writer, fields);
                writer.WriteEndElement();
            }

            private static string Digest(byte[] bytes, int length)
            {
                using (var hash = SHA256.Create())
                    return Convert.ToBase64String(hash.ComputeHash(bytes, 0, length));
            }

            // Only the broker holds the private principals. Bind, but do not emit, those labels.
            private static string Authority(string operation, string broker, string issuer, string reader,
                string intent, string audience)
            {
                var credentials = Utf8.GetBytes(String.Join("\0", operation, broker, issuer, reader, intent, audience, Role));
                try { return Digest(credentials, credentials.Length); }
                finally { Array.Clear(credentials, 0, credentials.Length); }
            }

            // ReadReport has already validated this private payload against the issued selection.
            internal static void VerifyPublication(XmlReader header, CatalogApproval original, string issuer,
                Guid request, string[] issued)
            {
                using (header)
                {
                    if (issued.Length != 5 || !header.Read() || header.Name != "Catalog" ||
                        header["Route"] != original.Route.ToString("D") || header["Request"] != request.ToString("D") ||
                        header["Profile"] != original.ProfileId || header["Revision"] != original.Revision.ToString("D") ||
                        header["Operation"] != issued[1] || header["Collection"] != issued[2] ||
                        header["Evaluation"] != issued[3] || header["CompletedAt"] != issued[4] ||
                        header["Authority"] != Authority(issued[1], original.Broker, issuer,
                            original.Reader, original.Intent, CatalogPublication.Audience))
                        throw Invalid();
                }
            }

            internal static RecordedReport Create(IssuedCatalog issued, int budget)
            {
                using (var buffer = new Buffer(budget))
                {
                    string authority = Encode(issued, buffer, null);
                    int length = checked((int)buffer.Length);
                    var bytes = buffer.GetBuffer();
                    string selection = Prefix(bytes, length) + IssuedPositions(issued, authority);
                    using (Open(bytes, length, selection)) { }
                    return new RecordedReport(issued, "Captured", bytes, length, selection);
                }
            }

            private static string Encode(IssuedCatalog issued, Stream output, DirectoryIndex index)
            {
                var answer = issued.Result;
                var plan = answer.Plan;
                var evidence = answer.Evidence;
                var summary = issued.Summary;
                string authority = Authority(issued.OperationId.ToString("D"), issued.BrokerSid,
                    issued.OperatorSid, issued.ReaderSid, issued.Intent, issued.Audience);
                var settings = new XmlWriterSettings { Encoding = Utf8, OmitXmlDeclaration = true,
                    NewLineHandling = NewLineHandling.Entitize, WriteEndDocumentOnClose = false };
                using (var writer = XmlWriter.Create(output, settings))
                {
                    writer.WriteStartElement("Catalog");
                    Attributes(writer, new object[] {
                        "Version", 1, "Route", summary.RouteId, "Request", summary.RequestId,
                        "Operation", issued.OperationId, "Authority", authority,
                        "Profile", plan.ProfileId, "Revision", issued.Revision, "Domain", plan.DomainId,
                        "Scope", plan.ScopeId, "ReaderView", plan.ReaderViewId,
                        "InventorySource", plan.InventorySourceId, "InventoryVersion", plan.InventoryVersion,
                        "LifecycleVersion", plan.LifecycleVersion, "Collection", evidence.CollectionId,
                        "CompletedAt", issued.CompletedAt, "SealedAt", evidence.SealedAt, "Evaluation", answer.EvaluationId, "EvaluatedAt", answer.EvaluatedAt,
                        "Status", answer.Status, "Coverage", summary.PopulationCoverage, "Families", plan.Families.Count,
                        "Checks", plan.ActiveChecks.Count, "Disabled", plan.DisabledChecks.Count,
                        "Pages", evidence.PagesAttempted, "Excluded", evidence.Excluded,
                        "Dependencies", evidence.Dependencies, "Repeated", evidence.DuplicateObservations,
                        "Blocked", summary.BlockedChecks, "Gaps", summary.DimensionGaps,
                        "Decisions", summary.Decisions, "Findings", summary.Findings, "Unknown", summary.Unknown,
                        "Diagnostics", summary.Diagnostics, "Exceptions", summary.ActiveExceptions
                    });
                    WriteCoverage(writer, answer);
                    WritePositions(writer, answer, index);
                    if (index != null) index.EndRows(writer);
                    writer.WriteEndElement();
                }
                if (index != null) index.Append();
                return authority;
            }

            private static void WriteCoverage(XmlWriter writer, CatalogResult answer)
            {
                var plan = answer.Plan;
                foreach (string family in plan.Families)
                {
                    var proof = answer.Evidence.Population[family];
                    var binding = plan.PopulationBindings[family];
                    var window = proof.Reference;
                    Row(writer, "Family", "Family", family, "State", answer.Evidence.FamilyStatus[family],
                        "Checks", plan.Rules[family].Count, "Reason", proof.Reason, "ApprovedSource", binding.SourceId,
                        "Authority", binding.AuthorityId, "Source", window == null ? null : window.Source,
                        "Cohort", window == null ? null : window.Cohort,
                        "ValidFrom", window == null ? (DateTimeOffset?)null : window.From,
                        "ValidUntil", window == null ? (DateTimeOffset?)null : window.Until,
                        "Admitted", proof.AdmittedRows, "Repeated", proof.RepeatedRows, "Conflicts", proof.IdentityConflicts,
                        "Unqualified", proof.UnqualifiedPositions, "Expected", proof.Expected, "Observed", proof.Observed,
                        "Matched", proof.Matched, "Missing", proof.Missing, "Unexpected", proof.Unexpected);
                }
                foreach (string check in plan.ActiveChecks)
                {
                    string blocked;
                    answer.BlockedChecks.TryGetValue(check, out blocked);
                    var owner = plan.CheckOwners[check];
                    Row(writer, "Check", "Family", owner.Family, "Check", check, "Rule", owner.Id,
                        "Version", CatalogLabels.Version, "Blocked", blocked);
                    CatalogPositionCoverage proof;
                    if (answer.PositionCoverage.TryGetValue(check, out proof))
                        Row(writer, "Proof", "Check", check, "Reason", proof.Reason, "Expected", proof.Expected,
                            "Observed", proof.Observed, "Matched", proof.Matched, "Missing", proof.Missing,
                            "Unexpected", proof.Unexpected, "Replayed", proof.Replayed);
                }
                foreach (string check in plan.DisabledChecks)
                {
                    var owner = plan.CheckOwners[check];
                    Row(writer, "Disabled", "Family", owner.Family, "Check", check, "Rule", owner.Id,
                        "Version", CatalogLabels.Version);
                }
            }

            private static void WritePositions(XmlWriter writer, CatalogResult answer, DirectoryIndex index)
            {
                int inventory = 0, gapId = 0, ordinal = 0, annotations = 0;
                foreach (var row in answer.Inventory())
                {
                    if (index != null) index.Mark(writer, row.Family, row.Subject);
                    Row(writer, "Inventory", "Index", ++inventory, "Family", row.Family, "Subject", row.Subject,
                        "Position", row.Position, "Evidence", row.EvidenceId, "Reason", row.Reason);
                }

                foreach (var gap in answer.DimensionGaps)
                {
                    if (index != null) index.Mark(writer, gap.Family, gap.SubjectId);
                    Row(writer, "Gap", "Index", ++gapId, "Family", gap.Family, "Subject", gap.SubjectId,
                        "Check", gap.CheckId, "Rule", gap.RuleId, "Expected", gap.ExpectedPositions,
                        "Observed", gap.ObservedPositions, "Missing", gap.MissingPositions);
                    foreach (var axis in gap.Context.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                        Row(writer, "Context", "Index", gapId, "Axis", axis.Key, "Value", axis.Value);
                }
                foreach (var decision in answer.Decisions)
                {
                    if (index != null) index.Mark(writer, decision.Family, decision.SubjectId);
                    Row(writer, "Decision", "Index", ++ordinal, "Family", decision.Family, "Subject", decision.SubjectId,
                        "Check", decision.CheckId, "Rule", decision.RuleId, "Version", decision.DefinitionVersion,
                        "Kind", decision.Kind, "Outcome", decision.Outcome, "Reason", decision.Reason,
                        "Severity", decision.Severity, "Evidence", decision.EvidenceId, "GuidanceDisclosure", "Withheld");
                    foreach (var axis in decision.Dimensions.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                        Row(writer, "Dimension", "Index", ordinal, "Axis", axis.Key, "Value", axis.Value);
                    var policy = decision.Policy;
                    if (policy != null)
                        Row(writer, "Policy", "Index", ordinal, "Id", policy.PolicyId, "Version", policy.Version,
                            "Basis", policy.Basis, "From", policy.ObservedFrom, "Through", policy.ObservedThrough,
                            "Collection", policy.CollectionId);
                    if (annotations < answer.ActiveExceptions.Count &&
                        Object.ReferenceEquals(answer.ActiveExceptions[annotations].Finding, decision))
                    {
                        var exception = answer.ActiveExceptions[annotations++];
                        Row(writer, "Exception", "Index", ordinal, "Approval", exception.ApprovalId,
                            "Expires", exception.ExpiresUtc, "Entry", exception.LifecycleEntryId,
                            "OwnerDisclosure", "Withheld", "ReasonDisclosure", "Withheld");
                    }
                }
                if (annotations != answer.ActiveExceptions.Count)
                    throw Invalid();
            }

            private static InvalidDataException Invalid()
            {
                return new InvalidDataException("The recorded catalog is invalid or incomplete.");
            }

            internal static XmlReader Reader(byte[] bytes, int length)
            {
                return Reader(new MemoryStream(bytes, 0, length, false), length);
            }

            private static XmlReader Reader(Stream input, long length)
            {
                return XmlReader.Create(input, new XmlReaderSettings {
                    CloseInput = true, DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
                    MaxCharactersInDocument = length
                });
            }

            private static string Prefix(byte[] bytes, int length)
            {
                return "Catalog1:" + Text(length) + ":" + Digest(bytes, length) + ":";
            }

            internal static XmlReader Open(byte[] bytes, int length, string selection)
            {
                if (selection == null || selection.Length > 128)
                    throw Invalid();
                var prefix = Prefix(bytes, length);
                if (!selection.StartsWith(prefix, StringComparison.Ordinal))
                    throw Invalid();
                try
                {
                    if (selection != prefix + DecodedPositions(Reader(bytes, length)))
                        throw new InvalidDataException("The recorded catalog position sequence changed.");
                }
                catch (XmlException) { throw Invalid(); }
                // Validate and inspect the same immutable bytes. No clock or evaluator at read time.
                return Reader(bytes, length);
            }

            private sealed class Order : IDisposable
            {
                private readonly SHA256 hash = SHA256.Create();
                private readonly CryptoStream stream;
                private readonly BinaryWriter writer;

                internal Order()
                {
                    stream = new CryptoStream(Stream.Null, hash, CryptoStreamMode.Write);
                    writer = new BinaryWriter(stream, Utf8);
                }

                internal void Add(string kind, params object[] fields)
                {
                    writer.Write(kind);
                    writer.Write(fields.Length);
                    foreach (var field in fields)
                    {
                        writer.Write(field != null);
                        if (field != null)
                            writer.Write(Text(field));
                    }
                }

                internal string Finish()
                {
                    writer.Flush();
                    stream.FlushFinalBlock();
                    return Convert.ToBase64String(hash.Hash);
                }

                public void Dispose()
                {
                    try { writer.Dispose(); }
                    finally { hash.Dispose(); }
                }
            }

            // Compute the independent position commitment from the final evaluation, never from XML.
            private static string IssuedPositions(IssuedCatalog issued, string authority)
            {
                using (var keys = new Order())
                {
                    var answer = issued.Result;
                    var plan = answer.Plan;
                    keys.Add("Catalog", issued.Summary.RouteId, issued.Summary.RequestId, issued.OperationId, authority,
                        plan.ProfileId, issued.Revision, plan.ScopeId, plan.ReaderViewId,
                        answer.Evidence.CollectionId, answer.EvaluationId, issued.CompletedAt);
                    foreach (string family in plan.Families)
                        keys.Add("Family", family);
                    foreach (string check in plan.ActiveChecks)
                    {
                        var owner = plan.CheckOwners[check];
                        keys.Add("Check", owner.Family, check, owner.Id, CatalogLabels.Version);
                        if (answer.PositionCoverage.ContainsKey(check))
                            keys.Add("Proof", check);
                    }
                    foreach (string check in plan.DisabledChecks)
                    {
                        var owner = plan.CheckOwners[check];
                        keys.Add("Disabled", owner.Family, check, owner.Id, CatalogLabels.Version);
                    }
                    int index = 0;
                    foreach (var row in answer.Inventory())
                        keys.Add("Inventory", ++index, row.Family, row.Subject, row.Position, row.EvidenceId, row.Reason);
                    for (int i = 0; i < answer.DimensionGaps.Count; i++)
                    {
                        var gap = answer.DimensionGaps[i];
                        keys.Add("Gap", i + 1, gap.Family, gap.SubjectId, gap.CheckId, gap.RuleId);
                        foreach (var axis in gap.Context.OrderBy(item => item.Key, StringComparer.Ordinal))
                            keys.Add("Context", i + 1, axis.Key, axis.Value);
                    }
                    int annotation = 0;
                    for (int i = 0; i < answer.Decisions.Count; i++)
                    {
                        var decision = answer.Decisions[i];
                        keys.Add("Decision", i + 1, decision.Family, decision.SubjectId, decision.CheckId,
                            decision.RuleId, decision.DefinitionVersion);
                        foreach (var axis in decision.Dimensions.OrderBy(item => item.Key, StringComparer.Ordinal))
                            keys.Add("Dimension", i + 1, axis.Key, axis.Value);
                        if (decision.Policy != null)
                            keys.Add("Policy", i + 1, decision.Policy.PolicyId, decision.Policy.Version, decision.Policy.CollectionId);
                        if (annotation < answer.ActiveExceptions.Count &&
                            Object.ReferenceEquals(answer.ActiveExceptions[annotation].Finding, decision))
                            keys.Add("Exception", i + 1, answer.ActiveExceptions[annotation++].ApprovalId);
                    }
                    if (annotation != answer.ActiveExceptions.Count)
                        throw Invalid();
                    return keys.Finish();
                }
            }

            private static string DecodedPositions(XmlReader xml)
            {
                using (xml)
                using (var keys = new Order())
                {
                    if (!xml.Read() || xml.Name != "Catalog" || xml["Version"] != "1")
                        throw Invalid();
                    keys.Add("Catalog", xml["Route"], xml["Request"], xml["Operation"], xml["Authority"],
                        xml["Profile"], xml["Revision"], xml["Scope"], xml["ReaderView"], xml["Collection"],
                        xml["Evaluation"], xml["CompletedAt"]);
                    var declarations = new[] { "Family", "Check", "Disabled", "Decision", "Exception", "Gap" };
                    var totals = new[] { xml["Families"], xml["Checks"], xml["Disabled"], xml["Decisions"],
                        xml["Exceptions"], xml["Gaps"] };
                    var counts = new int[totals.Length];
                    bool finding = false;
                    while (xml.Read() && xml.NodeType != XmlNodeType.EndElement)
                    {
                        if (xml.Depth != 1 || !xml.IsEmptyElement || xml.AttributeCount > 32)
                            throw Invalid();
                        string kind = xml.Name;
                        int slot = Array.IndexOf(declarations, kind);
                        if (slot >= 0)
                            counts[slot]++;
                        switch (kind)
                        {
                            case "Family": keys.Add(kind, xml["Family"]); break;
                            case "Check":
                            case "Disabled": keys.Add(kind, xml["Family"], xml["Check"], xml["Rule"], xml["Version"]); break;
                            case "Proof": keys.Add(kind, xml["Check"]); break;
                            case "Inventory":
                                keys.Add(kind, xml["Index"], xml["Family"], xml["Subject"], xml["Position"],
                                    xml["Evidence"], xml["Reason"]);
                                break;
                            case "Gap":
                                keys.Add(kind, xml["Index"], xml["Family"], xml["Subject"], xml["Check"], xml["Rule"]);
                                break;
                            case "Context":
                            case "Dimension": keys.Add(kind, xml["Index"], xml["Axis"], xml["Value"]); break;
                            case "Decision":
                                finding = xml["Outcome"] == "Finding";
                                keys.Add(kind, xml["Index"], xml["Family"], xml["Subject"], xml["Check"],
                                    xml["Rule"], xml["Version"]);
                                break;
                            case "Policy": keys.Add(kind, xml["Index"], xml["Id"], xml["Version"], xml["Collection"]); break;
                            case "Exception":
                                if (!finding) throw Invalid();
                                finding = false;
                                keys.Add(kind, xml["Index"], xml["Approval"]);
                                break;
                            default: throw Invalid();
                        }
                    }
                    if (xml.NodeType != XmlNodeType.EndElement || xml.Read())
                        throw Invalid();
                    for (int i = 0; i < counts.Length; i++)
                        if (Text(counts[i]) != totals[i])
                            throw Invalid();
                    return keys.Finish();
                }
            }
        }
    }
}
