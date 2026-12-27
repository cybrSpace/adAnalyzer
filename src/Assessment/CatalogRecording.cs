using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Threading;
using System.Threading.Tasks;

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

    public sealed partial class ScanCoordinator
    {
        private CheckpointProfile reportStore;
        private CatalogApproval reportApproval;
        private string reportCustody;
        private Guid reportPartition;
        private long hostBudget, profileBudget;
        private int reportRetentionDays;
        private Func<DateTimeOffset> reportClock = () => DateTimeOffset.UtcNow;
        private readonly SemaphoreSlim reportWake = new SemaphoreSlim(0, 1);
        private int completedReportSweeps;

        // Trusted host provisioning only. The interactive client never supplies a path or a partition.
        public static string InspectReportStore(CheckpointProfile store)
        {
            if (store == null)
                throw new ArgumentNullException("store");
            using (var directory = store.Open())
            {
                if (String.Equals(directory.Root, StoragePath, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Keep the report store separate from the host journal.");
                return Convert.ToBase64String(CheckpointStore.HashCustody(directory));
            }
        }

        public void EnableReportStore(CheckpointProfile store, string approvedCustody, Guid partition,
            CatalogApproval approval, long hostBytes, long profileBytes)
        {
            EnableReportStore(store, approvedCustody, partition, approval, hostBytes, profileBytes, 30);
        }

        public void EnableReportStore(CheckpointProfile store, string approvedCustody, Guid partition,
            CatalogApproval approval, long hostBytes, long profileBytes, int retentionDays)
        {
            if (approval == null || partition == Guid.Empty || hostBytes < 1 ||
                retentionDays < 1 || retentionDays > (DateTimeOffset.MaxValue - DateTimeOffset.UtcNow).Days ||
                profileBytes < 1 || profileBytes > hostBytes || String.IsNullOrEmpty(approvedCustody) ||
                InspectReportStore(store) != approvedCustody)
                throw new ArgumentException("Approve a private report store, profile and capacity.");
            using (var directory = store.Open())
            {
                if (directory.OwnerSid != approval.Broker)
                    throw new UnauthorizedAccessException();
            }
            lock (gate)
            {
                if (closing || server != null || reportStore != null || sharedRoute == null ||
                    approval.Route != sharedRoute.Id || approval.Revision != operatorRevision ||
                    approval.Reader != sharedRoute.ReaderSid || approval.ProfileId != sharedRoute.PilotPlan.ProfileId ||
                    approval.Intent != Convert.ToBase64String(sharedRoute.Intent))
                    throw new InvalidOperationException("Select the approved shared profile before listening.");
                reportCustody = approvedCustody;
                reportPartition = partition;
                reportApproval = approval;
                hostBudget = hostBytes;
                profileBudget = profileBytes;
                reportRetentionDays = retentionDays;
                reportStore = store;
            }
        }

        private bool CanSaveReport(Guid route, string caller)
        {
            return reportStore != null && !closing && !faulted && CurrentEdition &&
                reportApproval.Route == route && reportApproval.Broker == brokerSid &&
                Approved(sharedRoute, caller, "SaveOffer");
        }

        private bool PermitReport(CatalogPublication operation, string purpose, string selection)
        {
            return !closing && !faulted && Object.ReferenceEquals(operation.Original, reportApproval) &&
                operation.Partition == reportPartition && operation.Custody == reportCustody &&
                CurrentEdition && Approved(sharedRoute, operation.OperatorSid, "Save" + purpose) &&
                !closing && !faulted && CurrentEdition;
        }

        private CatalogPublication BindReport(string caller, Guid request, Guid attempt)
        {
            return new CatalogPublication(reportStore, reportCustody, reportPartition, reportApproval, caller,
                request, attempt, hostBudget, profileBudget, PermitReport) { RetentionDays = reportRetentionDays };
        }

        // Recovery is a broker duty. Revoking a starter or draining a revision must not strand a
        // settled claim. This authority cannot issue, publish or disclose a report.
        private bool PermitRecovery(CatalogPublication operation, string purpose, string selection)
        {
            return (purpose == "Reconcile" || purpose == "Release" || purpose == "Retention") && !closing && !faulted &&
                operation.Custody == reportCustody && operation.Partition == reportPartition &&
                operation.Original.Broker == brokerSid && operation.Original.Route == reportApproval.Route &&
                operation.Original.ProfileId == reportApproval.ProfileId;
        }

        private bool SelectReport(ForegroundSession session, Route route, CoordinatorRequest request)
        {
            if (route != sharedRoute || request.Id != session.RequestId || !CanSaveReport(route.Id, request.OperatorSid))
                return false;
            var publication = BindReport(request.OperatorSid, request.Id, Guid.NewGuid());
            try
            {
                publication.Select();
                session.Publication = publication;
                return true;
            }
            catch (Exception error)
            {
                if (!IsJournalFailure(error) && !(error is InvalidOperationException))
                    throw;
                return false;
            }
        }

        private void FinishReport(ForegroundSession session, RecordedReport recording, IssuedCatalog issued)
        {
            if (session.Publication == null)
                return;
            // A Save owns its streamed representation. Never retain it as an in-memory capture.
            if (recording != null && recording.Status == "CaptureLimitExceeded")
            {
                try { recording = RecordedReport.CreateIndexed(issued, profileBudget); }
                catch (Exception) { recording = new RecordedReport(issued, "CaptureFailed"); }
            }
            try
            {
                session.SaveOutcome = recording != null && recording.Status == "Captured"
                    ? session.Publication.Publish(recording) : session.Publication.NoReport(recording == null);
            }
            catch (Exception)
            {
                // A rename or a receipt may already have committed. Leave recovery to exact readback.
                session.SaveOutcome = "Unresolved";
            }
        }

        // Only the trusted broker can reconcile. Reading a receipt grants no access to its report.
        public string ReconcileReport(Guid request)
        {
            if (request == Guid.Empty || reportStore == null || brokerSid != reportApproval.Broker || closing || faulted)
                throw new InvalidOperationException("Select a report request on its registered broker.");
            var operation = RecoverReport(request, PermitRecovery);
            if (operation == null)
                return "Unresolved/Unverified";
            string visible;
            var outcome = operation.Reconcile(true, out visible);
            if (outcome == "Published" && visible == "OriginalBytes")
                RepairReportSettlement(operation);
            return outcome + "/" + visible;
        }

        // A crash after the terminal journal write can leave a published report without its ticket.
        // Restore it only while the exact completed request is still independently provable.
        private void RepairReportSettlement(CatalogPublication saved, bool retiringBatch = false)
        {
            try
            {
                var log = journal;
                if (log == null || closing || faulted || log.Outstanding != null || (Retiring && !retiringBatch))
                    return;
                var completed = log.FindCompleted(saved.Request);
                if (completed == null || completed.Skipped || !completed.Progress.Settled ||
                    !completed.Request.Matches(new CoordinatorRequest(saved.Request, saved.Original.Route,
                        saved.OperatorSid, Convert.FromBase64String(saved.Original.Intent))))
                    return;
                if (!closing && !faulted && log == journal && log.Outstanding == null && (!Retiring || retiringBatch))
                    saved.ConfirmSettlement();
            }
            catch (Exception error)
            {
                if (!RetentionUnavailable(error))
                    throw;
            }
        }

        private CatalogPublication RecoverReport(Guid request, Func<CatalogPublication, string, string, bool> permit)
        {
            string issuer;
            Guid attempt;
            var selected = CatalogPublication.RecoverChoice(reportStore, reportCustody, reportPartition, request,
                out issuer, out attempt);
            var original = reportApproval;
            if (selected != original.Intent &&
                (profileHistory == null || !profileHistory.TryPrior(Convert.FromBase64String(selected), out original)))
                return null;
            return new CatalogPublication(reportStore, reportCustody, reportPartition, original,
                issuer, request, attempt, hostBudget, profileBudget, permit);
        }

        // Only after journal.Complete returns. A published file alone cannot establish settlement.
        private void ConfirmReportSettlement(ForegroundSession session)
        {
            try
            {
                var issued = session.Publication;
                var saved = RecoverReport(issued.Request, PermitRecovery);
                if (saved != null && saved.Attempt == issued.Attempt && saved.OperatorSid == issued.OperatorSid)
                    saved.ConfirmSettlement();
            }
            catch (Exception e)
            {
                if (!RetentionUnavailable(e))
                    throw;
                // Keep the original Save outcome. Missing retirement proof always preserves the payload.
            }
        }

        internal static bool RetentionUnavailable(Exception e)
        {
            return IsJournalFailure(e) || e is InvalidOperationException || e is FormatException || e is ArgumentException;
        }

        // One coalesced retry after an expired reader lets go, and a periodic pass on idle hosts.
        private void WakeReportMaintenance()
        {
            if (closing)
                return;
            try { reportWake.Release(); }
            catch (SemaphoreFullException) { }
            catch (ObjectDisposedException) { }
        }

        private async Task MaintainReports()
        {
            var token = stopping.Token;
            while (!token.IsCancellationRequested)
            {
                try { await reportWake.WaitAsync(TimeSpan.FromHours(1), token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                SweepExpiredReports();
                Interlocked.Increment(ref completedReportSweeps);
            }
        }

        private bool MaintenanceAllowed()
        {
            if (!Monitor.TryEnter(gate))
                return false;
            try { return !closing && !faulted && activeWork == null && !Retiring && CurrentEdition; }
            finally { Monitor.Exit(gate); }
        }

        private void RestoreSettlement(Guid request, bool retiringBatch)
        {
            var operation = RecoverReport(request, PermitRecovery);
            if (operation != null)
                RepairReportSettlement(operation, retiringBatch);
        }

        // Broker maintenance only. Never run under the admission, status or cancellation locks.
        internal void SweepExpiredReports()
        {
            MaintainReportStore(false);
        }

        private void MaintainReportStore(bool retiringBatch)
        {
            if (reportStore == null || reportApproval.Broker != brokerSid || journal == null)
                return;
            try
            {
                // At turnover the journal belongs to this task. Repair missing tickets before
                // discarding their independent terminal receipts, without expiring reports here.
                CatalogPublication.Sweep(reportStore, reportCustody, reportPartition, reportApproval,
                    reportClock, () => retiringBatch ? !closing && !faulted && CurrentEdition : MaintenanceAllowed(),
                    id => RestoreSettlement(id, retiringBatch), retiringBatch);
            }
            catch (Exception e)
            {
                if (!RetentionUnavailable(e))
                    throw;
            }
        }

        // The publisher stays in the authenticated choice. Only the connected peer receives a grant.
        private bool MayReadReport(string caller, CatalogApproval original, string purpose)
        {
            var prior = Object.ReferenceEquals(reportApproval, original) ? null : original;
            return !closing && !faulted && CurrentEdition && original.Broker == brokerSid &&
                original.ProfileId == reportApproval.ProfileId && original.Route == sharedRoute.Id &&
                original.Reader == sharedRoute.ReaderSid && Approved(sharedRoute, caller, purpose, prior) &&
                !closing && !faulted && CurrentEdition;
        }

        private SavedCatalog OpenSavedCatalog(Guid route, Guid request, string caller)
        {
            return OpenReportSelection(route, request, caller, null, null);
        }

        private SavedCatalog OpenReportSelection(Guid route, Guid request, string caller, string family, string subject)
        {
            if (request == Guid.Empty || reportStore == null || route != reportApproval.Route ||
                !MayReadReport(caller, reportApproval, "ReportLookup"))
                throw new UnauthorizedAccessException();
            var operation = RecoverReport(request, (selected, purpose, selection) =>
                purpose == "ReportRead" && MayReadReport(caller, selected.Original, purpose));
            if (operation == null)
                throw new UnauthorizedAccessException();
            return operation.OpenPublished(() => MayReadReport(caller, operation.Original, "ReportDisclose"),
                reportClock, WakeReportMaintenance, family, subject);
        }

        internal sealed class SavedCatalog : IDisposable
        {
            private readonly FileStream pin;
            private readonly Func<bool> permitted;
            private readonly Action afterClose;
            private readonly byte[] bytes;
            internal readonly XmlReader Reader;

            internal SavedCatalog(FileStream pin, XmlReader reader, Func<bool> permitted, byte[] bytes, Action afterClose)
            {
                this.pin = pin;
                this.afterClose = afterClose;
                Reader = reader;
                this.permitted = permitted;
                this.bytes = bytes;
            }

            internal void RequireDisclosure()
            {
                if (!pin.CanRead || !permitted())
                    throw new UnauthorizedAccessException();
            }

            public void Dispose()
            {
                try { Reader.Dispose(); }
                finally
                {
                    if (bytes != null) Array.Clear(bytes, 0, bytes.Length);
                    pin.Dispose();
                    afterClose();
                }
            }
        }
    }

    // Internal broker component. Store selection, grants and issued bytes never come from a pipe client.
    internal sealed class CatalogPublication
    {
        internal const string Audience = "BrokerMediated/DirectOperators/S-1-5-32-544";
        private const int MetadataLimit = 4096;
        private const string Outstanding = "catalog-publication.active";
        private readonly CheckpointProfile store;
        private readonly Func<CatalogPublication, string, string, bool> approve;
        private readonly string prefix, stageName, destination;
        private readonly byte[] choice;
        internal readonly string Custody, OperatorSid;
        private readonly long hostBytes, profileBytes;
        internal readonly CatalogApproval Original;
        internal readonly Guid Partition, Request, Attempt;
        internal int RetentionDays = 30;

        internal CatalogPublication(CheckpointProfile store, string custody, Guid partition, CatalogApproval original,
            string operatorSid, Guid request, Guid attempt, long hostLimit, long profileLimit,
            Func<CatalogPublication, string, string, bool> approve)
        {
            if (store == null || String.IsNullOrWhiteSpace(custody) || partition == Guid.Empty ||
                original == null || String.IsNullOrWhiteSpace(original.ProfileId) ||
                String.IsNullOrWhiteSpace(operatorSid) || request == Guid.Empty || attempt == Guid.Empty ||
                hostLimit < 1 || profileLimit < 1 || profileLimit > hostLimit || approve == null)
                throw new ArgumentException("Supply the approved host, profile, request and Save choice.");

            this.store = store;
            this.approve = approve;
            Custody = custody;
            Original = original;
            OperatorSid = operatorSid;
            Partition = partition;
            Request = request;
            Attempt = attempt;
            hostBytes = hostLimit;
            profileBytes = profileLimit;
            prefix = Key(partition, request);
            stageName = prefix + "-" + attempt.ToString("N") + ".stage";
            destination = prefix + ".catalog";
            choice = Encode("Choice", Custody, Partition.ToString("D"), Original.ProfileId,
                Original.Route.ToString("D"), Original.Revision.ToString("D"), Original.Intent,
                Original.Broker, OperatorSid, Original.Reader, Request.ToString("D"), Attempt.ToString("D"),
                ScanCoordinator.RecordedReport.Role, Audience, stageName, destination);
        }

        private static string Key(Guid partition, Guid request)
        {
            return "report-" + partition.ToString("N") + "-" + request.ToString("N");
        }

        // Recover only the selectors for this exact choice. Reconcile separately authenticates
        // the entire choice against the reapproved host, profile, role, issuer and revision.
        internal static string RecoverChoice(CheckpointProfile store, string custody, Guid partition,
            Guid request, out string caller, out Guid attempt)
        {
            using (var directory = store.Open())
            {
                if (Convert.ToBase64String(CheckpointStore.HashCustody(directory)) != custody)
                    throw new UnauthorizedAccessException();
                var saved = Read(directory, Key(partition, request) + ".choice");
                if (saved == null)
                    throw new InvalidOperationException("The selected report choice is unavailable.");
                using (var input = new BinaryReader(new MemoryStream(saved, false), new UTF8Encoding(false, true)))
                {
                    if (input.ReadString() != "ADAnalyzer.CatalogPublication.1" || input.ReadString() != "Choice" ||
                        input.ReadString() != custody || input.ReadString() != partition.ToString("D"))
                        throw new InvalidDataException("The report choice has changed.");
                    // Select the independently approved edition. Reconcile checks the full bytes.
                    for (int i = 0; i < 3; ++i)
                        input.ReadString();
                    string intent = input.ReadString();
                    input.ReadString(); // Broker.
                    caller = input.ReadString();
                    input.ReadString(); // Reader.
                    if (input.ReadString() != request.ToString("D") || !Guid.TryParseExact(input.ReadString(), "D", out attempt))
                        throw new InvalidDataException("Missing original report attempt.");
                    return intent;
                }
            }
        }

        // All broker publications use this same lease. Quotas charge saved catalog bytes across revisions,
        // separately from the space needed to keep recovery metadata when a scan cannot be saved.
        private bool HasCapacity(CheckpointDirectory directory, long length)
        {
            long host = hostBytes, profile = profileBytes;
            string family = "report-" + Partition.ToString("N") + "-";
            foreach (string path in Directory.EnumerateFiles(directory.Root, "*.catalog"))
            {
                string name = Path.GetFileName(path);
                using (var input = directory.OpenChild(name, FileMode.Open, FileAccess.Read))
                {
                    host -= input.Length;
                    if (name.StartsWith(family, StringComparison.OrdinalIgnoreCase))
                        profile -= input.Length;
                    if (host < length || profile < length)
                        return false;
                }
            }
            return length <= host && length <= profile;
        }

        // Before dispatch. This record cannot authorize an unrequested save on another scan.
        internal void Select()
        {
            using (var directory = store.Open())
            {
                Require(directory, "Select", null);
                using (var lease = directory.TryAcquireScanLease())
                {
                    if (lease == null || Read(directory, Outstanding) != null || Read(directory, prefix + ".choice") != null ||
                        Read(directory, prefix + ".settled") != null || Read(directory, prefix + ".retiring") != null)
                        throw new InvalidOperationException("Resolve the existing report request first.");
                    Require(directory, "Select", null);
                    Confirm(directory, prefix + ".choice", choice);
                }
            }
        }

        // A settled cancellation or capture refusal is different from interruption before intent.
        internal string NoReport(bool withheld)
        {
            using (var directory = store.Open())
            using (var lease = directory.TryAcquireScanLease(false))
            {
                if (lease == null)
                    throw new InvalidOperationException("The report store is occupied.");
                Require(directory, "NoReport", null);
                Match(Read(directory, prefix + ".choice"), choice);
                if (Read(directory, Outstanding) != null || Read(directory, prefix + ".intent") != null)
                    throw new InvalidOperationException("Reconcile the existing intent.");
                string outcome = withheld ? "Withheld" : "Failed";
                Confirm(directory, prefix + ".failed", Encode("NoReport", Digest(choice), outcome));
                return outcome;
            }
        }

        // Only the broker's exact recording supplies both the issued selection and the payload.
        // A failed or interrupted call requires explicit reconciliation, never automatic re-entry.
        internal string Publish(ScanCoordinator.RecordedReport issued)
        {
            if (issued == null || issued.Status != "Captured" || issued.Audience != Audience || issued.RequestId != Request ||
                issued.RouteId != Original.Route || issued.Revision != Original.Revision ||
                issued.OperatorSid != OperatorSid || issued.BrokerSid != Original.Broker ||
                issued.ReaderSid != Original.Reader || issued.Intent != Original.Intent ||
                issued.ProfileId != Original.ProfileId || issued.CompletedAt == default(DateTimeOffset) ||
                issued.OperationId == Guid.Empty || issued.CollectionId == Guid.Empty || issued.EvaluationId == Guid.Empty)
                throw new InvalidDataException("The selected scan and the issued answer differ.");

            string selection = issued.Selection;
            var content = new Content(selection);
            byte[] intent = Encode("Intent", Digest(choice), selection, issued.OperationId.ToString("D"),
                issued.CollectionId.ToString("D"), issued.EvaluationId.ToString("D"),
                issued.CompletedAt.ToString("o", CultureInfo.InvariantCulture),
                RetentionDays.ToString(CultureInfo.InvariantCulture));
            using (var directory = store.Open())
            {
                Require(directory, "Reserve", selection);
                using (var lease = directory.TryAcquireScanLease(false))
                {
                    if (lease == null)
                        throw new InvalidOperationException("The report store is occupied.");
                    Match(Read(directory, prefix + ".choice"), choice);
                    if (Read(directory, Outstanding) != null || Read(directory, prefix + ".intent") != null ||
                        Read(directory, prefix + ".failed") != null)
                        throw new InvalidOperationException("A report attempt needs reconciliation.");
                    if (!HasCapacity(directory, content.Length))
                    {
                        Confirm(directory, prefix + ".failed", Encode("NoReport", Digest(choice), "Failed"));
                        return "Failed";
                    }

                    // Confirm both the exact attempt and its exclusive stage reservation before creating a file.
                    Require(directory, "Reserve", selection);
                    Confirm(directory, prefix + ".intent", intent);
                    Confirm(directory, Outstanding, intent);
                    Require(directory, "Stage", selection);
                    using (var stage = directory.OpenChild(stageName, FileMode.CreateNew, FileAccess.ReadWrite))
                    {
                        string identity = directory.GetProtectedChildIdentity(stage, stageName);
                        byte[] owned = Encode("Owned", Digest(intent), identity);
                        Confirm(directory, prefix + ".owned", owned);
                        Require(directory, "Write", selection);
                        if (directory.GetProtectedChildIdentity(stage, stageName) != identity)
                            throw new IOException("Lost the protected report stage.");
                        issued.WriteTo(stage);
                        stage.Flush(true);
                        if (!content.Matches(stage))
                            throw new InvalidDataException("The protected report differs from the issued answer.");

                        // An exception from the rename leaves attribution unresolved. Never remove by name.
                        Require(directory, "Prepare", selection);
                        byte[] ready = Encode("Prepared", Digest(owned), destination);
                        Confirm(directory, prefix + ".prepared", ready);
                        Match(Read(directory, Outstanding), intent);
                        Require(directory, "Publish", selection);
                        string outcome;
                        // Pin ownership through final approval, create-only rename and durable outcome.
                        using (Pin(directory, prefix + ".choice", choice))
                        using (Pin(directory, prefix + ".intent", intent))
                        using (Pin(directory, prefix + ".owned", owned))
                        using (Pin(directory, prefix + ".prepared", ready))
                        using (Pin(directory, Outstanding, intent))
                        {
                            Require(directory, "Commit", selection);
                            if (directory.GetProtectedChildIdentity(stage, stageName) != identity ||
                                !content.Matches(stage) || !HasCapacity(directory, content.Length))
                                throw new InvalidDataException("Report staging or capacity changed.");
                            if (directory.CommitChild(stage, destination))
                            {
                                if (directory.GetProtectedChildIdentity(stage, destination) != identity || !content.Matches(stage))
                                    throw new IOException("The publication could not be attributed.");
                                outcome = "Published";
                            }
                            else
                            {
                                directory.DiscardChild(stage);
                                outcome = "Conflict";
                            }
                            Require(directory, "Settle", selection);
                            Confirm(directory, prefix + ".done", Encode("Done", Digest(ready), outcome));
                        }
                        Require(directory, "Release", selection);
                        Release(directory, intent);
                        return outcome;
                    }
                }
            }
        }

        // Authenticate the same receipt chain for read-only inspection and explicit recovery.
        // An identity is usable only after the exact stage reached the prepared state.
        private string ReadOutcome(CheckpointDirectory directory, string purpose,
            out byte[] intent, out Content content, out string identity)
        {
            content = null;
            identity = null;
            Match(Read(directory, prefix + ".choice"), choice);
            intent = Read(directory, prefix + ".intent");
            byte[] failed = Read(directory, prefix + ".failed");
            if (intent == null)
            {
                if (Read(directory, Outstanding) != null || Read(directory, prefix + ".owned") != null ||
                    Read(directory, prefix + ".prepared") != null || Read(directory, prefix + ".done") != null)
                    return "Unresolved";
                if (failed != null)
                {
                    string reason = Fields(failed, "NoReport", Digest(choice), 3)[0];
                    if (reason != "Failed" && reason != "Withheld")
                        throw new InvalidDataException("Unexpected terminal report reason.");
                    return reason;
                }
                return "NoConfirmedIntent";
            }
            if (failed != null)
                return "Unresolved";
            content = new Content(Fields(intent, "Intent", Digest(choice), 7));
            Require(directory, purpose, content.Selection);
            byte[] owned = Read(directory, prefix + ".owned");
            if (owned == null)
                return "Unresolved";
            string owner = Fields(owned, "Owned", Digest(intent), 3)[0];
            byte[] ready = Read(directory, prefix + ".prepared");
            if (ready == null)
                return "Unresolved";
            Match(ready, Encode("Prepared", Digest(owned), destination));
            identity = owner;
            byte[] done = Read(directory, prefix + ".done");
            string outcome = "Unresolved";
            if (done != null)
            {
                outcome = Fields(done, "Done", Digest(ready), 3)[0];
                if (outcome != "Published" && outcome != "Conflict")
                    throw new InvalidDataException("Unexpected report outcome.");
            }
            return outcome;
        }

        // Restart needs only the exact host approval, saved choice and original attempt. No source or rescan.
        // An attributable outcome and the current state of its file are deliberately separate.
        internal string Reconcile(bool releaseSettledClaim, out string visibility)
        {
            visibility = "Unverified";
            using (var directory = store.Open())
            {
                Require(directory, "Reconcile", null);
                using (var lease = directory.TryAcquireScanLease(false))
                {
                    if (lease == null)
                        throw new InvalidOperationException("The report store is occupied.");
                    byte[] intent;
                    Content content;
                    string identity;
                    string outcome = ReadOutcome(directory, "Reconcile", out intent, out content, out identity);
                    if (identity == null)
                        return outcome;
                    using (var file = CheckpointStore.OpenExisting(directory, destination))
                    {
                        if (file == null)
                            visibility = "Missing";
                        else if (directory.GetProtectedChildIdentity(file, destination) != identity)
                            visibility = "OtherFile";
                        else
                            visibility = content.Matches(file) ? "OriginalBytes" : "Changed";
                    }
                    Require(directory, "Reconcile", content.Selection);
                    if (releaseSettledClaim && (outcome == "Published" || outcome == "Conflict"))
                    {
                        byte[] active = Read(directory, Outstanding);
                        if (active != null && active.SequenceEqual(intent))
                        {
                            Require(directory, "Release", content.Selection);
                            Release(directory, intent);
                        }
                    }
                    return outcome;
                }
            }
        }

        private static string PartitionBinding(string custody, string key, CatalogApproval approval)
        {
            return Digest(Encode("ReportPartition", custody, key, approval.Broker,
                approval.ProfileId, approval.Route.ToString("D")));
        }

        // This ticket survives request-batch turnover. Each digest binds the receipt for this
        // exact publication, including its original edition and attempt, even after partial removal.
        internal void ConfirmSettlement()
        {
            using (var directory = store.Open())
            using (var lease = directory.TryAcquireScanLease(false))
            {
                if (lease == null || Read(directory, Outstanding) != null)
                    return;
                byte[] intent;
                Content content;
                string identity;
                if (ReadOutcome(directory, "Retention", out intent, out content, out identity) != "Published" ||
                    !content.Expires.HasValue || Read(directory, prefix + ".retiring") != null)
                    return;
                string owned = Digest(Encode("Owned", Digest(intent), identity));
                string prepared = Digest(Encode("Prepared", owned, destination));
                var ticket = Encode("Settled", PartitionBinding(Custody, prefix, Original),
                    content.Expires.Value.ToString("o", CultureInfo.InvariantCulture), content.Selection,
                    identity, Attempt.ToString("N"), Digest(choice), Digest(intent), owned, prepared,
                    Digest(Encode("Done", prepared, "Published")));
                Require(directory, "Retention", content.Selection);
                Confirm(directory, prefix + ".settled", ticket);
            }
        }

        internal static void Sweep(CheckpointProfile store, string custody, Guid partition, CatalogApproval approval,
            Func<DateTimeOffset> clock, Func<bool> current, Action<Guid> repair, bool repairOnly)
        {
            var now = clock();
            if (now.Offset != TimeSpan.Zero || !current())
                return;
            using (var directory = store.Open())
            {
                if (directory.OwnerSid != approval.Broker || Convert.ToBase64String(CheckpointStore.HashCustody(directory)) != custody)
                    return;
                string start = "report-" + partition.ToString("N") + "-";
                foreach (string suffix in repairOnly ? new[] { ".done" } : new[] { ".retiring", ".done", ".settled" })
                foreach (string path in Directory.EnumerateFiles(directory.Root, start + "*" + suffix))
                {
                    if (!current())
                        return;
                    string name = Path.GetFileName(path);
                    Guid id;
                    if (name.Length != start.Length + 32 + suffix.Length ||
                        !Guid.TryParseExact(name.Substring(start.Length, 32), "N", out id) ||
                        id == Guid.Empty || name != Key(partition, id) + suffix)
                        continue;
                    string key = Key(partition, id);
                    try
                    {
                        if (suffix == ".done")
                        {
                            if (!File.Exists(Path.Combine(directory.Root, key + ".settled")) &&
                                !File.Exists(Path.Combine(directory.Root, key + ".retiring")))
                                repair(id);
                            continue;
                        }
                        using (var lease = directory.TryAcquireScanLease(false))
                        {
                            if (lease == null || Read(directory, Outstanding) != null)
                                return;
                            Retire(directory, key, PartitionBinding(custody, key, approval),
                                suffix == ".retiring", now, clock, current);
                        }
                    }
                    catch (Exception e)
                    {
                        if (!ScanCoordinator.RetentionUnavailable(e))
                            throw;
                        // Busy readers, changed files and malformed tickets never grant deletion.
                    }
                }
            }
        }

        private static void Retire(CheckpointDirectory directory, string key, string binding, bool resume,
            DateTimeOffset now, Func<DateTimeOffset> clock, Func<bool> current)
        {
            var pending = Read(directory, key + ".retiring");
            if (resume != (pending != null) || Read(directory, key + ".failed") != null)
                return;
            var settled = Read(directory, key + ".settled");
            byte[] ticket = resume ? Convert.FromBase64String(Fields(pending, "Retiring", binding, 3)[0]) : settled;
            if (ticket == null)
                return;
            if (settled != null)
                Match(settled, ticket);
            var fields = Fields(ticket, "Settled", binding, 11);
            var due = DateTimeOffset.ParseExact(fields[0], "o", CultureInfo.InvariantCulture);
            if (due.Offset != TimeSpan.Zero || now < due)
                return;
            var content = new Content(fields[1]);
            var attempt = Guid.ParseExact(fields[3], "N");
            using (var stage = CheckpointStore.OpenExisting(directory, key + "-" + attempt.ToString("N") + ".stage"))
                if (stage != null)
                    return;

            Action guard = () =>
            {
                var observed = clock();
                if (!current() || observed.Offset != TimeSpan.Zero || observed < now || Read(directory, Outstanding) != null)
                    throw new InvalidOperationException("Report retirement is no longer current.");
                now = observed;
            };
            var children = new[] { ".choice", ".intent", ".owned", ".prepared", ".done" };
            for (int i = 0; i < children.Length; i++)
            {
                var record = Read(directory, key + children[i]);
                if (record == null ? !resume : Digest(record) != fields[4 + i])
                    return;
            }
            // An active reader denies this exclusive open. A durable retirement claim is
            // required before deleting the original and for every restart with missing children.
            string destination = key + ".catalog";
            if (!directory.DiscardAuthenticatedChild(destination, file =>
            {
                if (directory.GetProtectedChildIdentity(file, destination) != fields[2] || !content.Matches(file))
                    throw new InvalidDataException("Report ownership or content changed.");
                guard();
                if (!resume)
                {
                    pending = Encode("Retiring", binding, Convert.ToBase64String(ticket));
                    Confirm(directory, key + ".retiring", pending);
                }
                guard();
            }) && !resume)
                return;

            // Keep the restart claim pinned while removing exactly the authenticated receipt set.
            directory.DiscardAuthenticatedChild(key + ".retiring", claim =>
            {
                Match(CheckpointStore.ReadProtected(claim, MetadataLimit), pending);
                for (int i = children.Length - 1; i >= 0; --i)
                    directory.DiscardAuthenticatedChild(key + children[i], file =>
                    {
                        if (Digest(CheckpointStore.ReadProtected(file, MetadataLimit)) != fields[4 + i])
                            throw new InvalidDataException("A retained report receipt changed.");
                        guard();
                    });
                directory.DiscardAuthenticatedChild(key + ".settled", file =>
                {
                    Match(CheckpointStore.ReadProtected(file, MetadataLimit), ticket);
                    guard();
                });
                guard();
            });
        }

        // A read never releases a pending claim. Keep only the approved file pinned during disclosure.
        internal ScanCoordinator.SavedCatalog OpenPublished(Func<bool> permitted, Func<DateTimeOffset> clock,
            Action expired, string family, string subject)
        {
            FileStream file = null;
            byte[] bytes = null;
            try
            {
                Content content;
                using (var directory = store.Open())
                {
                    Require(directory, "ReportRead", null);
                    using (var lease = directory.TryAcquireScanLease(false))
                    {
                        if (lease == null)
                            throw new InvalidOperationException("The report store is occupied.");
                        byte[] intent;
                        string identity;
                        if (ReadOutcome(directory, "ReportRead", out intent, out content, out identity) != "Published" ||
                            !content.CanRead(clock()) || Read(directory, prefix + ".retiring") != null)
                            throw new InvalidDataException("A settled report is required.");
                        var active = Read(directory, Outstanding);
                        if (active != null && active.SequenceEqual(intent))
                            throw new InvalidDataException("The publication requires reconciliation.");
                        file = directory.OpenChild(destination, FileMode.Open, FileAccess.Read);
                        if (directory.GetProtectedChildIdentity(file, destination) != identity ||
                            file.Length != content.Length || (!content.Indexed && content.Length > ScanCoordinator.RecordedReport.Maximum))
                            throw new InvalidDataException("The report does not match its publication.");
                    }
                }

                XmlReader reader;
                if (content.Indexed)
                {
                    // Authenticate both XML and index under the same file pin before selecting any spans.
                    if (!content.Matches(file))
                        throw new InvalidDataException("The report does not match its publication.");
                    ScanCoordinator.RecordedReport.VerifyPublication(
                        ScanCoordinator.RecordedReport.OpenIndexed(file, null, null), Original, OperatorSid, Request, content.Issued);
                    reader = ScanCoordinator.RecordedReport.OpenIndexed(file, family, subject);
                }
                else
                {
                    bytes = new byte[checked((int)content.Length)];
                    int position = 0;
                    while (position < bytes.Length)
                    {
                        int count = file.Read(bytes, position, bytes.Length - position);
                        if (count == 0)
                            throw new EndOfStreamException();
                        position += count;
                    }
                    // This private buffer belongs to the reader until disposal.
                    reader = ScanCoordinator.RecordedReport.Open(bytes, bytes.Length, content.Selection);
                }
                try
                {
                    if (!content.Indexed)
                        ScanCoordinator.RecordedReport.VerifyPublication(
                            ScanCoordinator.RecordedReport.Reader(bytes, bytes.Length), Original, OperatorSid, Request, content.Issued);
                    if (family != null && !content.Indexed)
                    {
                        using (var lookup = ScanCoordinator.RecordedReport.Reader(bytes, bytes.Length))
                        {
                            while (lookup.Read() && (lookup["Family"] != family || lookup["Subject"] != subject)) { }
                            if (lookup.EOF)
                                throw new InvalidDataException("Saved report unavailable.");
                        }
                    }
                    var saved = new ScanCoordinator.SavedCatalog(file, reader,
                        () => permitted() && content.CanRead(clock()), bytes,
                        () => { if (content.Expires.HasValue && clock() >= content.Expires.Value) expired(); });
                    bytes = null;
                    return saved;
                }
                catch
                {
                    reader.Dispose();
                    throw;
                }
            }
            catch
            {
                if (file != null)
                    file.Dispose();
                throw;
            }
            finally
            {
                if (bytes != null)
                    Array.Clear(bytes, 0, bytes.Length);
            }
        }

        private static FileStream Pin(CheckpointDirectory directory, string name, byte[] expected)
        {
            var file = directory.OpenChild(name, FileMode.Open, FileAccess.Read);
            try
            {
                Match(CheckpointStore.ReadProtected(file, MetadataLimit), expected);
                return file;
            }
            catch
            {
                file.Dispose();
                throw;
            }
        }

        private static void Release(CheckpointDirectory directory, byte[] intent)
        {
            if (!directory.DiscardAuthenticatedChild(Outstanding, input =>
                Match(CheckpointStore.ReadProtected(input, MetadataLimit), intent)))
                throw new IOException("The exact report claim could not be released.");
        }

        private void Require(CheckpointDirectory directory, string purpose, string selection)
        {
            if (Original.Broker != directory.OwnerSid ||
                Custody != Convert.ToBase64String(CheckpointStore.HashCustody(directory)) ||
                !approve(this, purpose, selection))
                throw new UnauthorizedAccessException("Current report authority could not be established.");
            directory.RequireOwner();
        }

        private static byte[] Read(CheckpointDirectory directory, string name)
        {
            return CheckpointStore.ReadProtected(directory, name, MetadataLimit);
        }

        private static void Confirm(CheckpointDirectory directory, string name, byte[] record)
        {
            CheckpointStore.EnsureProtected(directory, name, record, MetadataLimit);
        }

        private static void Match(byte[] actual, byte[] expected)
        {
            if (actual == null || !actual.SequenceEqual(expected))
                throw new InvalidDataException("The protected report record does not identify this attempt.");
        }

        private static string Digest(byte[] bytes)
        {
            using (var hash = SHA256.Create())
                return Convert.ToBase64String(hash.ComputeHash(bytes));
        }

        private static byte[] Encode(params string[] fields)
        {
            using (var bytes = new MemoryStream())
            using (var writer = new BinaryWriter(bytes, new UTF8Encoding(false, true)))
            {
                writer.Write("ADAnalyzer.CatalogPublication.1");
                foreach (string field in fields)
                    writer.Write(field);
                writer.Flush();
                if (bytes.Length > MetadataLimit)
                    throw new InvalidDataException("The report approval exceeds its metadata envelope.");
                return bytes.ToArray();
            }
        }

        private static string[] Fields(byte[] record, string kind, string predecessor, int fields)
        {
            using (var bytes = new MemoryStream(record, false))
            using (var reader = new BinaryReader(bytes, new UTF8Encoding(false, true)))
            {
                if (reader.ReadString() != "ADAnalyzer.CatalogPublication.1" ||
                    reader.ReadString() != kind || reader.ReadString() != predecessor)
                    throw new InvalidDataException("The report receipt chain changed.");
                var result = new string[fields - 2];
                for (int i = 0; i < result.Length; i++)
                    result[i] = reader.ReadString();
                // Older authenticated intents have no retirement authority.
                if (kind == "Intent" && bytes.Position < bytes.Length)
                    result = result.Concat(new[] { reader.ReadString() }).ToArray();
                if (bytes.Position != bytes.Length)
                    throw new InvalidDataException("Unexpected report receipt data.");
                return result;
            }
        }

        private sealed class Content
        {
            private readonly long length;
            internal long Length { get { return length; } }
            private readonly string hash;
            internal readonly string[] Issued;
            internal string Selection { get { return Issued[0]; } }
            internal readonly bool Indexed;
            internal readonly DateTimeOffset? Expires;
            private readonly DateTimeOffset completed;

            internal bool CanRead(DateTimeOffset now)
            {
                return !Expires.HasValue ||
                    (now.Offset == TimeSpan.Zero && now >= completed && now < Expires.Value);
            }

            internal Content(string selection) : this(new[] { selection }) { }

            internal Content(string[] issued)
            {
                if (issued.Length == 6)
                {
                    int days;
                    completed = DateTimeOffset.ParseExact(issued[4], "o", CultureInfo.InvariantCulture);
                    if (completed.Offset != TimeSpan.Zero || !Int32.TryParse(issued[5], NumberStyles.None,
                        CultureInfo.InvariantCulture, out days) || days <= 0)
                        throw new InvalidDataException("Invalid report expiry.");
                    Expires = completed.AddDays(days);
                    issued = issued.Take(5).ToArray();
                }
                Issued = issued;
                string selection = issued[0];
                long length;
                if (String.IsNullOrEmpty(selection) || selection.Length > 128)
                    throw new InvalidDataException("Missing report selection.");
                var parts = selection.Split(':');
                Indexed = parts[0] == "Catalog2";
                if (parts.Length != 4 || (!Indexed && parts[0] != "Catalog1") ||
                    !Int64.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out length) ||
                    length < 1 || parts[1] != length.ToString(CultureInfo.InvariantCulture) ||
                    Convert.FromBase64String(parts[2]).Length != 32 || Convert.FromBase64String(parts[3]).Length != 32)
                    throw new InvalidDataException("Invalid report selection.");
                this.length = length;
                hash = parts[2];
            }

            internal bool Matches(Stream stream)
            {
                if (stream.Length != length)
                    return false;
                stream.Position = 0;
                using (var digest = SHA256.Create())
                    return Convert.ToBase64String(digest.ComputeHash(stream)) == hash;
            }
        }
    }
}
