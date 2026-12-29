using Microsoft.Win32.SafeHandles;
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Management.Automation;
using System.Runtime.InteropServices;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace ADAnalyzer.Assessment
{
    public static class Documents
    {
        internal const int MaximumBytes = 64 * 1024;

        public static ArtifactSaveReceipt Save(PreparedAccountEvidence artifact, ArtifactSaveApproval approval)
        {
            return ArtifactSave.Execute(artifact, approval);
        }

        public static ArtifactSaveReceipt InspectSave(ArtifactSaveApproval approval)
        {
            return ArtifactSave.Inspect(approval);
        }

        public static PreparedAccountEvidence Prepare(ScanResult scan, Guid subject,
            string artifactId, string artifactVersion)
        {
            if (scan == null)
                throw new ArgumentNullException("scan");
            if (subject == Guid.Empty)
                throw new ArgumentException("Select a nonempty observed subject GUID.", "subject");
            if (!SavedFields.IsText(artifactId) || !SavedFields.IsText(artifactVersion))
                throw new ArgumentException("Select an artifact ID and version.");

            var profile = scan.Plan.Profile;
            string ruleVersion = SavedAccountEvidence.RecordableRuleVersion(profile.RuleId);
            if (ruleVersion == null || scan.CaptureId == Guid.Empty ||
                scan.EvaluationId == Guid.Empty || !scan.ObservedAt.HasValue)
            {
                if (profile.AccountRule.IsDisabledState)
                    throw new ArgumentException("Select an issued disabled-state evaluation with a bound observation.", "scan");
                if (profile.AccountRule.ReadsPasswordLastSet)
                    throw new ArgumentException("Select an issued next-logon evaluation with a bound observation.", "scan");
                throw new ArgumentException("Select an issued Password never expires evaluation with a bound observation.", "scan");
            }
            if (profile.AccountRule.RequiresSubjectGuid && scan.Plan.SubjectGuid != subject)
                throw new ArgumentException("Select the named subject bound to this evaluation.", "subject");

            AccountResult selected = null;
            foreach (var account in scan.Results)
            {
                if (account.ObjectGuid != subject)
                    continue;
                if (account.Eligible != true || selected != null)
                    throw new ArgumentException("Select one unambiguous in-scope observed account.", "subject");
                selected = account;
            }
            if (selected == null)
                throw new ArgumentException("The selected account was not observed in this evaluation.", "subject");

            return WritePrepared(profile, ruleVersion, subject, scan.ObservedAt.Value, selected,
                scan.ReaderViewVerified, scan.TerminalPage, scan.CaptureId, scan.EvaluationId,
                scan.Status, artifactId, artifactVersion);
        }

        public static PreparedAccountEvidence PreparePopulation(ScanResult scan, string checkId, Guid subject,
            string artifactId, string artifactVersion)
        {
            if (!SavedFields.IsText(artifactId) || !SavedFields.IsText(artifactVersion))
                throw new ArgumentException("Select an artifact ID and version.");
            var row = PopulationRecheckPlan.RequireFinding(scan, checkId, subject);
            var collection = scan.Domain.Collection;
            return WritePrepared(scan.Plan.Profile, SavedAccountEvidence.PasswordExpiryRuleVersion, subject,
                row.Observation.ObservedAt, row, true, collection.Coverage == "Complete", collection.CollectionId,
                scan.EvaluationId, scan.Status, artifactId, artifactVersion,
                PopulationRecheckPlan.SelectCheck(scan.Plan, checkId), collection.RunId);
        }

        internal static PreparedAccountEvidence PrepareCheckpointReceipt(Profile profile, CheckpointWorkReceipt receipt,
            string artifactId, string artifactVersion)
        {
            if (!profile.AccountRule.IsDisabledState || receipt.RuleVersion != CheckpointProgressStore.RecordedRuleVersion)
                throw new ArgumentException("Checkpoint preparation supports only disabled-state receipts.");
            if (!receipt.ObservedAt.HasValue || receipt.CaptureId == Guid.Empty || receipt.EvaluationId == Guid.Empty ||
                receipt.Result.Eligible != true || receipt.Result.ObjectGuid != receipt.SubjectGuid)
                throw new ArgumentException("The checkpoint does not contain a recordable observation for the selected account.");

            return WritePrepared(profile, CheckpointProgressStore.RecordedRuleVersion, receipt.SubjectGuid,
                receipt.ObservedAt.Value, receipt.Result, receipt.ReaderViewVerified, receipt.TerminalPage,
                receipt.CaptureId, receipt.EvaluationId, receipt.Coverage, artifactId, artifactVersion);
        }

        private static PreparedAccountEvidence WritePrepared(Profile profile, string ruleVersion,
            Guid subject, DateTimeOffset observedAt, AccountResult selected, bool readerViewVerified,
            bool terminalPage, Guid captureId, Guid evaluationId, string coverage,
            string artifactId, string artifactVersion, DomainCheck check = null, Guid? runId = null)
        {
            byte[] bytes;
            using (var output = new MemoryStream())
            {
                using (var writer = JsonReaderWriterFactory.CreateJsonWriter(output, new UTF8Encoding(false, true), false))
                {
                    writer.WriteStartElement("root");
                    writer.WriteAttributeString("type", "object");
                    WriteField(writer, "schemaVersion", "number", "1");
                    WriteText(writer, "artifactId", artifactId);
                    WriteText(writer, "artifactVersion", artifactVersion);
                    WriteText(writer, "ruleId", check == null ? profile.RuleId : check.RuleId);
                    WriteText(writer, "ruleVersion", ruleVersion);
                    WriteText(writer, "profileId", profile.ProfileId);
                    WriteText(writer, "checkId", check == null ? profile.CheckId : check.CheckId);
                    WriteText(writer, "directoryAuthority", profile.DirectoryAuthority);
                    WriteText(writer, "sourceId", profile.SourceId);
                    WriteText(writer, "server", profile.Server);
                    WriteText(writer, "namingContext", profile.NamingContext);
                    WriteText(writer, "readerViewId", profile.ReaderViewId);
                    WriteText(writer, "scopeId", profile.ScopeId);
                    WriteText(writer, "searchBase", profile.SearchBase);
                    WriteBoolean(writer, "allowPasswordNeverExpires",
                        check == null ? profile.AllowPasswordNeverExpires : check.AllowPasswordNeverExpires);
                    WriteText(writer, "subjectGuid", subject.ToString("D"));
                    WriteText(writer, "observedAt", observedAt.ToString("o", CultureInfo.InvariantCulture));
                    WriteBoolean(writer, "eligible", selected.Eligible);
                    WriteBoolean(writer, "enabled", selected.Enabled);
                    WriteBoolean(writer, "flagSet", selected.PasswordNeverExpires);
                    WriteBoolean(writer, "readerViewVerified", readerViewVerified);
                    WriteBoolean(writer, "terminalCoverageVerified", terminalPage);
                    WriteText(writer, "provenanceIdentifier", "capture:" + captureId.ToString("D"));
                    WriteText(writer, "recordedEvaluationId", evaluationId.ToString("D"));
                    if (check != null)
                    {
                        WriteText(writer, "populationRunId", runId.Value.ToString("D"));
                        WriteField(writer, "populationCollectionVersion", "number",
                            CollectionExecution.Version.ToString(CultureInfo.InvariantCulture));
                        WriteText(writer, "recordedFindingId", selected.GetFindingId().Value.ToString("D"));
                        WriteText(writer, "collectionObservationId", selected.GetObservationId().Value.ToString("D"));
                    }
                    WriteText(writer, "recordedOutcome", selected.Outcome);
                    WriteText(writer, "recordedCoverage", coverage);
                    WriteText(writer, "recordedReason", selected.Reason);
                    writer.WriteEndElement();
                }
                if (output.Length > MaximumBytes)
                    throw new InvalidDataException("The selected account evidence has an unsupported byte length.");
                bytes = output.ToArray();
            }

            return new PreparedAccountEvidence(artifactId, artifactVersion, ComputeSha256(bytes, bytes.Length), bytes,
                evaluationId, subject, check == null ? null : check.CheckId);
        }

        public static PreparedAccountOrigin PrepareOrigin(ScanResult scan, PreparedAccountEvidence artifact)
        {
            return PrepareOriginRecord(scan, artifact, null);
        }

        public static PreparedAccountOrigin PrepareOrigin(ScanResult scan, PreparedAccountEvidence artifact,
            byte[] readerBindingKey)
        {
            if (scan == null)
                throw new ArgumentNullException("scan");
            return PrepareOriginRecord(scan, artifact, ReaderBinding.Compute(scan.Plan.Profile, readerBindingKey));
        }

        private static PreparedAccountOrigin PrepareOriginRecord(ScanResult scan, PreparedAccountEvidence artifact,
            string readerBinding)
        {
            if (scan == null)
                throw new ArgumentNullException("scan");
            if (artifact == null)
                throw new ArgumentNullException("artifact");

            var observation = scan.OriginalObservation;
            var findingId = scan.OriginalFindingId;
            DomainCheck check = null;
            string epoch = null;
            if (artifact.PopulationCheckId != null)
            {
                var row = PopulationRecheckPlan.RequireFinding(scan, artifact.PopulationCheckId, artifact.SubjectGuid);
                check = PopulationRecheckPlan.SelectCheck(scan.Plan, artifact.PopulationCheckId);
                findingId = row.GetFindingId().Value;
                var receipt = row.Observation;
                if (!receipt.WithinDispatch || !receipt.Window.Contains(receipt.ObservedAt))
                    throw new ArgumentException("Select an original observation bound to its population read.", "scan");
                observation = new QualifiedAccountObservation(receipt.Subject, receipt.Id.ToString("D"), receipt.Window);
                epoch = receipt.ViewEpoch;
            }
            if (observation == null || findingId == Guid.Empty)
                throw new ArgumentException("Select an issued finding with a qualified original observation.", "scan");
            if (artifact.EvaluationId != scan.EvaluationId || artifact.SubjectGuid != observation.SubjectGuid)
                throw new ArgumentException("Select the artifact prepared from that exact issued finding.", "artifact");

            var profile = scan.Plan.Profile;
            byte[] bytes;
            using (var output = new MemoryStream())
            {
                using (var writer = JsonReaderWriterFactory.CreateJsonWriter(output, new UTF8Encoding(false, true), false))
                {
                    writer.WriteStartElement("root");
                    writer.WriteAttributeString("type", "object");
                    WriteField(writer, "originSchemaVersion", "number", "1");
                    WriteText(writer, "artifactId", artifact.ArtifactId);
                    WriteText(writer, "artifactVersion", artifact.ArtifactVersion);
                    WriteText(writer, "artifactSha256", artifact.Sha256);
                    WriteText(writer, "ruleId", check == null ? profile.RuleId : check.RuleId);
                    WriteText(writer, "ruleVersion", SavedAccountEvidence.PasswordExpiryRuleVersion);
                    WriteText(writer, "evaluationId", scan.EvaluationId.ToString("D"));
                    WriteText(writer, "findingId", findingId.ToString("D"));
                    WriteText(writer, "observationId", observation.ObservationId);
                    WriteText(writer, "subjectGuid", observation.SubjectGuid.ToString("D"));
                    WriteText(writer, "directoryAuthority", profile.DirectoryAuthority);
                    WriteText(writer, "sourceId", profile.SourceId);
                    WriteText(writer, "scopeId", profile.ScopeId);
                    WriteText(writer, "readerViewId", profile.ReaderViewId);
                    if (readerBinding != null)
                        WriteText(writer, "readerBinding", readerBinding);
                    if (epoch != null)
                        WriteText(writer, "viewEpoch", epoch);
                    WriteBoolean(writer, "selectedCoverageVerified", check == null || epoch != null);
                    WriteText(writer, "observationEarliest", observation.Window.Earliest.ToString("o", CultureInfo.InvariantCulture));
                    WriteText(writer, "observationLatest", observation.Window.Latest.ToString("o", CultureInfo.InvariantCulture));
                    writer.WriteEndElement();
                }
                if (output.Length > MaximumBytes)
                    throw new InvalidDataException("The selected account origin has an unsupported byte length.");
                bytes = output.ToArray();
            }

            return new PreparedAccountOrigin(ComputeSha256(bytes, bytes.Length), bytes);
        }

        public static SavedAccountEvidence Read(FileStream input, string sourcePath, string sha256,
            string artifactId, string artifactVersion)
        {
            ValidateSelection(input, sourcePath, sha256, artifactId, artifactVersion);

            // Borrow one independently authorized local handle. Never resolve a path or reopen it.
            return ReadEvidence(ReadApprovedBytes(input, sha256), sha256, artifactId, artifactVersion, sourcePath);
        }

        private static byte[] ReadApprovedBytes(FileStream input, string sha256)
        {
            var buffer = new byte[MaximumBytes + 1];
            int count = 0;
            while (count < buffer.Length)
            {
                int read = input.Read(buffer, count, buffer.Length - count);
                if (read == 0)
                    break;
                count += read;
            }
            if (count == 0 || count > MaximumBytes)
                throw new InvalidDataException("The selected account evidence has an unsupported byte length.");

            if (!StringComparer.OrdinalIgnoreCase.Equals(ComputeSha256(buffer, count), sha256))
                throw new InvalidDataException("The selected account evidence does not match the approved bytes.");

            var bytes = new byte[count];
            Buffer.BlockCopy(buffer, 0, bytes, 0, count);
            return bytes;
        }

        private static SavedAccountEvidence ReadEvidence(byte[] bytes, string sha256, string artifactId,
            string artifactVersion, string sourcePath)
        {
            var fields = SavedFields.Parse(bytes);
            fields.RequireNumber("schemaVersion", "1");
            if (!StringComparer.Ordinal.Equals(fields.ReadText("artifactId"), artifactId) ||
                !StringComparer.Ordinal.Equals(fields.ReadText("artifactVersion"), artifactVersion))
                throw new InvalidDataException("The selected account evidence does not match the approved artifact version.");

            var evidence = new SavedAccountEvidence(bytes, sha256.ToLowerInvariant(), artifactId,
                artifactVersion, fields, SourceDigest(sourcePath));
            fields.RequireConsumed();
            return evidence;
        }

        internal static OriginAdmission AdmitOrigin(AccountOriginSelection approval, Profile profile, string readerBinding,
            DomainCheck check = null)
        {
            // Hold the original handle until both approved byte selections have been captured.
            using (var artifactHandle = ApprovedLocalFile.Open(approval.ArtifactPath))
            {
                var selected = approval.Finding;
                var original = Read(artifactHandle, approval.ArtifactPath, selected.Sha256,
                    selected.ArtifactId, selected.ArtifactVersion);
                if (!original.MatchesOriginalSelection(selected) || !original.MatchesPopulation(profile, check, selected))
                    throw new InvalidDataException("The approved selection does not identify the admitted original.");

                byte[] originBytes;
                try
                {
                    using (var originHandle = ApprovedLocalFile.Open(approval.OriginPath))
                        originBytes = ReadApprovedBytes(originHandle, approval.OriginSha256);
                }
                catch (UnauthorizedAccessException)
                {
                    return new OriginAdmission(original, "OriginalOriginUnavailable");
                }
                catch (IOException)
                {
                    return new OriginAdmission(original, "OriginalOriginUnavailable");
                }

                // Compare selectors before interpreting evidence from the independently approved origin.
                var fields = SavedFields.Parse(originBytes);
                fields.RequireNumber("originSchemaVersion", "1");
                string artifactId = fields.ReadText("artifactId");
                string artifactVersion = fields.ReadText("artifactVersion");
                string artifactDigest = fields.ReadText("artifactSha256");
                string rule = fields.ReadText("ruleId");
                string ruleVersion = fields.ReadText("ruleVersion");
                string evaluation = fields.ReadText("evaluationId");
                string finding = fields.ReadText("findingId");
                string observation = fields.ReadText("observationId");
                Guid subject = fields.ReadGuid("subjectGuid");
                string authority = fields.ReadText("directoryAuthority");
                string source = fields.ReadText("sourceId");
                string scope = fields.ReadText("scopeId");
                string readerView = fields.ReadText("readerViewId");
                string actualReaderBinding = fields.ReadOptionalText("readerBinding", allowNull: false);
                var epoch = check == null ? null : fields.ReadOptionalText("viewEpoch", allowNull: false);
                bool coverage = fields.ReadBoolean("selectedCoverageVerified", false) == true;
                var earliest = fields.ReadTime("observationEarliest");
                var latest = fields.ReadTime("observationLatest");
                fields.RequireConsumed();

                if (artifactId != selected.ArtifactId || artifactVersion != selected.ArtifactVersion ||
                    !StringComparer.OrdinalIgnoreCase.Equals(artifactDigest, selected.Sha256) || rule != original.RuleId ||
                    ruleVersion != selected.RuleVersion || evaluation != selected.EvaluationId ||
                    finding != selected.FindingId || observation != selected.ObservationId || subject != selected.SubjectGuid ||
                    authority != original.DirectoryAuthority || source != original.SourceId || scope != original.ScopeId ||
                    !earliest.EqualsExact(selected.OriginalWindow.Earliest) || !latest.EqualsExact(selected.OriginalWindow.Latest))
                    throw new InvalidDataException("The approved origin does not bind the selected original finding and observation.");
                bool sufficient = check == null
                    ? original.HasOriginalFindingFacts(profile)
                    : original.HasPopulationFinding();
                if (!sufficient)
                    return new OriginAdmission(original, "OriginalFindingEvidenceUnverified");
                if (check != null && (string.IsNullOrWhiteSpace(epoch) || epoch.Length > 128))
                    return new OriginAdmission(original, "OriginalSelectedCoverageUnverified");
                if (readerView != original.ReaderViewId || readerView != profile.ReaderViewId ||
                    !ReaderBinding.Matches(actualReaderBinding, readerBinding))
                    return new OriginAdmission(original, "OriginalReaderBindingUnverified");
                if (!coverage)
                    return new OriginAdmission(original, "OriginalSelectedCoverageUnverified");

                return new OriginAdmission(original, null, approval, originBytes, epoch);
            }
        }

        internal static void RequireApprovals(object approvedReaderView, object approvedTerminalCoverage)
        {
            // A shell can coerce a nonempty string such as "false" to true before binding a Boolean parameter.
            if (!(approvedReaderView is bool) || !(approvedTerminalCoverage is bool))
                throw new ArgumentException("Supply Boolean reader and coverage approvals.");
        }

        public static OpenedAccountEvidence Open(FileStream input, string sourcePath, string sha256,
            string artifactId, string artifactVersion)
        {
            return new OpenedAccountEvidence(Read(input, sourcePath, sha256, artifactId, artifactVersion), null);
        }

        public static OpenedAccountEvidence Open(FileStream input, string sourcePath, string sha256,
            string artifactId, string artifactVersion, Profile approvedProfile, string approvedRuleVersion,
            Guid approvedSubject, DateTimeOffset approvedObservation, object approvedReaderView,
            object approvedTerminalCoverage)
        {
            RequireApprovals(approvedReaderView, approvedTerminalCoverage);
            var evidence = Read(input, sourcePath, sha256, artifactId, artifactVersion);
            var evaluation = evidence.Evaluate(approvedProfile, approvedRuleVersion, approvedSubject,
                approvedObservation, approvedReaderView, approvedTerminalCoverage);
            return new OpenedAccountEvidence(evidence, evaluation);
        }

        private static void ValidateSelection(FileStream input, string sourcePath, string sha256,
            string artifactId, string artifactVersion)
        {
            if (input == null || input.GetType() != typeof(FileStream))
                throw new ArgumentException("Select an independently approved, open local FileStream.", "input");
            if (!IsExactLocalPathShape(sourcePath) || !StringComparer.Ordinal.Equals(sourcePath, input.Name))
                throw new ArgumentException("Select the exact absolute local path of the approved handle.", "sourcePath");
            if (!IsDigest(sha256))
                throw new ArgumentException("An independently approved SHA-256 is required.", "sha256");
            if (!SavedFields.IsText(artifactId) || !SavedFields.IsText(artifactVersion))
                throw new ArgumentException("An independently approved artifact ID and version are required.");
            if (!input.CanRead || !input.CanSeek || input.CanWrite || input.Position != 0)
                throw new ArgumentException("The approved handle must be read-only, seekable, and at position zero.", "input");
        }

        private static void WriteText(XmlDictionaryWriter writer, string name, string value)
        {
            if (!SavedFields.IsText(value))
                throw new InvalidDataException("The selected account evidence contains unsupported text.");
            WriteField(writer, name, "string", value);
        }

        private static void WriteBoolean(XmlDictionaryWriter writer, string name, bool? value)
        {
            if (value.HasValue)
                WriteField(writer, name, "boolean", value.Value ? "true" : "false");
            else
                WriteField(writer, name, "null", null);
        }

        private static void WriteField(XmlDictionaryWriter writer, string name, string type, string value)
        {
            writer.WriteStartElement(name);
            writer.WriteAttributeString("type", type);
            if (value != null)
                writer.WriteString(value);
            writer.WriteEndElement();
        }

        private static string ComputeSha256(byte[] bytes, int count)
        {
            using (var hash = SHA256.Create())
                return BitConverter.ToString(hash.ComputeHash(bytes, 0, count)).Replace("-", string.Empty).ToLowerInvariant();
        }

        // Preserve ordinal source identity without retaining the caller's local path.
        internal static string SourceDigest(string path)
        {
            var bytes = new byte[checked(path.Length * sizeof(char))];
            Buffer.BlockCopy(path.ToCharArray(), 0, bytes, 0, bytes.Length);
            return ComputeSha256(bytes, bytes.Length);
        }

        internal static bool IsExactLocalPathShape(string value)
        {
            if (string.IsNullOrWhiteSpace(value) || value != value.Trim())
                return false;

            char separator = Path.DirectorySeparatorChar;
            int start = 1;
            if (separator == '\\')
            {
                if (value.Length < 4 || value[1] != ':' || value[2] != separator ||
                    !((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')))
                    return false;
                start = 3;
            }
            else if (value[0] != separator || value.Length < 2)
                return false;

            foreach (var part in value.Substring(start).Split(separator))
            {
                if (part.Length == 0 || part == "." || part == ".." ||
                    part.IndexOfAny(new[] { ':', '/', '\\', '*', '?' }) >= 0)
                    return false;
                foreach (char character in part)
                    if (char.IsControl(character))
                        return false;
            }
            return true;
        }

        internal static bool IsDigest(string value)
        {
            if (value == null || value.Length != 64)
                return false;
            foreach (char c in value)
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
                    return false;
            return true;
        }
    }

    public sealed class OpenedAccountEvidence
    {
        internal OpenedAccountEvidence(SavedAccountEvidence evidence, SavedEvaluation evaluation)
        {
            Evidence = evidence;
            Evaluation = evaluation;
        }

        public SavedAccountEvidence Evidence { get; private set; }
        public SavedEvaluation Evaluation { get; private set; }
    }

    // Admission is complete before selection. No path, credential or new source is accepted here.
    public sealed class AccountSelection
    {
        internal readonly SavedAccountEvidence Evidence;
        internal readonly Profile Profile;
        internal readonly string Version;
        internal readonly Guid Subject;
        internal readonly DateTimeOffset Observation;
        internal readonly bool Reader, Terminal;

        public AccountSelection(SavedAccountEvidence evidence, Profile approvedProfile, string approvedRuleVersion,
            Guid approvedSubject, DateTimeOffset approvedObservation, object approvedReaderView, object approvedTerminalCoverage)
        {
            if (evidence == null) throw new ArgumentNullException("evidence");
            Documents.RequireApprovals(approvedReaderView, approvedTerminalCoverage);
            Evidence = evidence;
            Profile = approvedProfile;
            Version = approvedRuleVersion;
            Subject = approvedSubject;
            Observation = approvedObservation;
            Reader = (bool)approvedReaderView;
            Terminal = (bool)approvedTerminalCoverage;
        }
    }

    public sealed class AccountBatch
    {
        public string Execution { get; private set; }
        public string Coverage { get; private set; }
        public int Findings { get; private set; }
        public int Unknown { get; private set; }
        public IList<OpenedAccountEvidence> Positions { get; private set; }

        private AccountBatch() { }

        public static AccountBatch Evaluate(AccountSelection[] selection)
        {
            if (selection == null || selection.Length == 0)
                throw new ArgumentException("Select at least one admitted original.", "selection");
            var inputs = (AccountSelection[])selection.Clone();
            var originals = new HashSet<Tuple<string, string>>();
            var gaps = new string[inputs.Length];
            bool supported = true;
            // No rule call or new evaluation ID until every original has been classified.
            for (int i = 0; i < inputs.Length; i++)
            {
                var input = inputs[i];
                if (input == null || !originals.Add(Tuple.Create(input.Evidence.ArtifactId, input.Evidence.ArtifactVersion)))
                    throw new ArgumentException("Select distinct admitted artifact versions.", "selection");
                if (!input.Evidence.Preflight(input, out gaps[i]))
                    supported = false;
            }
            if (!supported)
                return new AccountBatch { Execution = "UnsupportedImplementation", Coverage = "Limited",
                    Positions = Array.AsReadOnly(new OpenedAccountEvidence[0]) };

            var rows = new OpenedAccountEvidence[inputs.Length];
            var batch = new AccountBatch { Execution = "Completed", Coverage = "Complete", Positions = Array.AsReadOnly(rows) };
            for (int i = 0; i < inputs.Length; i++)
            {
                var input = inputs[i];
                var result = gaps[i] == null
                    ? input.Evidence.EvaluateQualified(input.Profile, input.Terminal)
                    : new SavedEvaluation(input.Evidence, null, "NotEvaluated", "Unknown", gaps[i], "Limited");
                rows[i] = new OpenedAccountEvidence(input.Evidence, result);
                if (result.Coverage == "Limited") batch.Coverage = "Limited";
                if (result.Outcome == "Finding") batch.Findings++;
                if (result.Outcome == "Unknown") batch.Unknown++;
            }
            return batch;
        }
    }

    public sealed class SavedAccountEvidence
    {
        private const string PasswordExpiryRule = "ACCOUNT.PASSWORD_NEVER_EXPIRES";
        internal const string PasswordExpiryRuleVersion = "1";
        private const string DisabledStateRule = "ACCOUNT.DISABLED_STATE";
        private const string DisabledStateRuleVersion = "disabled-state-v1";
        private const string NextLogonRule = "ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING";
        private const string NextLogonRecordedVersion = "next-logon-recorded-v1";

        private readonly byte[] original;
        private readonly string sourceDigest;
        private readonly string recordedFindingId;
        private readonly string collectionObservationId;
        private readonly string originalReaderIdentity;
        private readonly string server;
        private readonly string namingContext;
        private readonly string searchBase;
        private readonly bool allowed;
        private readonly bool? eligible;
        private readonly bool? enabled;
        private readonly bool? flagSet;
        private readonly bool readerViewVerified;
        private readonly bool terminalCoverageVerified;

        internal SavedAccountEvidence(byte[] bytes, string sha256, string artifactId, string artifactVersion,
            SavedFields fields, string sourceDigest)
        {
            this.sourceDigest = sourceDigest;
            original = bytes;
            Sha256 = sha256;
            ArtifactId = artifactId;
            ArtifactVersion = artifactVersion;
            RuleId = fields.ReadText("ruleId");
            RuleVersion = fields.ReadText("ruleVersion");
            ProfileId = fields.ReadText("profileId");
            CheckId = fields.ReadText("checkId");
            DirectoryAuthority = fields.ReadText("directoryAuthority");
            SourceId = fields.ReadText("sourceId");
            ReaderViewId = fields.ReadText("readerViewId");
            originalReaderIdentity = fields.ReadOptionalText("readerIdentity", allowNull: false);
            ScopeId = fields.ReadText("scopeId");
            server = fields.ReadText("server");
            namingContext = fields.ReadText("namingContext");
            searchBase = fields.ReadText("searchBase");
            allowed = fields.ReadBoolean("allowPasswordNeverExpires", false).Value;
            ObjectGuid = fields.ReadGuid("subjectGuid");
            ObservedAt = fields.ReadTime("observedAt");
            eligible = fields.ReadBoolean("eligible", true);
            enabled = fields.ReadBoolean("enabled", true);
            flagSet = fields.ReadBoolean("flagSet", true);
            readerViewVerified = fields.ReadBoolean("readerViewVerified", true) == true;
            terminalCoverageVerified = fields.ReadBoolean("terminalCoverageVerified", true) == true;
            ProvenanceIdentifier = fields.ReadOptionalText("provenanceIdentifier");

            string evaluationId = fields.ReadText("recordedEvaluationId");
            var run = fields.ReadOptionalText("populationRunId", allowNull: false);
            if (run != null)
            {
                Guid runId;
                Guid collectionId;
                const string prefix = "capture:";
                if (!Guid.TryParseExact(run, "D", out runId) || runId == Guid.Empty ||
                    ProvenanceIdentifier == null || !ProvenanceIdentifier.StartsWith(prefix, StringComparison.Ordinal) ||
                    !Guid.TryParseExact(ProvenanceIdentifier.Substring(prefix.Length), "D", out collectionId) ||
                    collectionId == Guid.Empty)
                    throw new InvalidDataException("The population record requires an issued run and collection.");
                fields.RequireNumber("populationCollectionVersion",
                    CollectionExecution.Version.ToString(CultureInfo.InvariantCulture));
                PopulationVersion = CollectionExecution.Version;
                PopulationRun = runId;
                PopulationCollection = collectionId;
            }
            recordedFindingId = fields.ReadOptionalText("recordedFindingId");
            collectionObservationId = fields.ReadOptionalText("collectionObservationId");
            string outcome = fields.ReadText("recordedOutcome");
            if (outcome != "Finding" && outcome != "ScopedNonfinding" && outcome != "Unknown" &&
                outcome != "NotApplicable")
                throw new InvalidDataException("The recorded account evaluation has an unsupported outcome.");
            string coverage = fields.ReadText("recordedCoverage");
            if (coverage != "Complete" && coverage != "Limited")
                throw new InvalidDataException("The recorded account evaluation has unsupported coverage.");
            Recorded = new SavedEvaluation(this, evaluationId, "Recorded", outcome,
                fields.ReadText("recordedReason"), coverage);
        }

        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string Sha256 { get; private set; }
        public string RuleId { get; private set; }
        public string RuleVersion { get; private set; }
        public string ProfileId { get; private set; }
        public string CheckId { get; private set; }
        public string DirectoryAuthority { get; private set; }
        public string SourceId { get; private set; }
        public string ReaderViewId { get; private set; }
        public string ScopeId { get; private set; }
        public Guid ObjectGuid { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }
        public string ProvenanceIdentifier { get; private set; }
        public SavedEvaluation Recorded { get; private set; }

        internal string SearchBase { get { return searchBase; } }
        internal bool? Enabled { get { return enabled; } }
        internal bool? FlagSet { get { return flagSet; } }
        internal bool ReaderViewVerified { get { return readerViewVerified; } }
        internal bool TerminalCoverageVerified { get { return terminalCoverageVerified; } }
        internal bool IsRecordedNextLogon { get { return RuleId == NextLogonRule && RuleVersion == NextLogonRecordedVersion; } }

        public byte[] GetOriginalBytes()
        {
            return (byte[])original.Clone();
        }

        public SavedEvaluation Evaluate(Profile approvedProfile, string approvedRuleVersion, Guid approvedSubject,
            DateTimeOffset approvedObservation, object approvedReaderView, object approvedTerminalCoverage)
        {
            Documents.RequireApprovals(approvedReaderView, approvedTerminalCoverage);
            if (!HasEvaluator(approvedRuleVersion))
                return new SavedEvaluation(this, null, "UnsupportedImplementation", "Unknown",
                    "CompatibleAccountRuleUnavailable", "Limited");

            var gap = EvidenceGap(approvedProfile, approvedSubject, approvedObservation, (bool)approvedReaderView);
            return gap == null ? EvaluateQualified(approvedProfile, (bool)approvedTerminalCoverage)
                : NewEvaluation("Unknown", gap, "Limited");
        }

        private bool HasEvaluator(string approvedRuleVersion)
        {
            string version = ColdRuleVersion(RuleId);
            return version != null && version == RuleVersion && version == approvedRuleVersion;
        }

        internal bool Preflight(AccountSelection input, out string gap)
        {
            gap = null;
            // An unknown evidence contract cannot establish answerability. An approved
            // original with a known missing fact needs no executable rule.
            var contract = ColdRuleVersion(RuleId);
            if (PopulationRun.HasValue || contract == null || contract != RuleVersion)
                return false;
            gap = EvidenceGap(input.Profile, input.Subject, input.Observation, input.Reader);
            return HasEvaluator(input.Version) || gap == "DecisiveAccountFactUnavailable";
        }

        private string EvidenceGap(Profile approvedProfile, Guid approvedSubject,
            DateTimeOffset approvedObservation, bool approvedReaderView)
        {
            bool disabledState = RuleId == DisabledStateRule;
            if (!MatchesApproval(approvedProfile, approvedSubject, approvedObservation) ||
                (disabledState && approvedProfile.SubjectGuid != ObjectGuid) || !approvedReaderView || !readerViewVerified)
                return "IndependentDecisionProvenanceUnavailable";
            if (eligible != true)
                return "SubjectEligibilityUnverified";
            if (!enabled.HasValue || (disabledState ? flagSet.HasValue : !flagSet.HasValue))
                return "DecisiveAccountFactUnavailable";
            return null;
        }

        internal SavedEvaluation EvaluateQualified(Profile approvedProfile, bool approvedTerminalCoverage)
        {
            bool disabledState = RuleId == DisabledStateRule;
            bool terminal = approvedTerminalCoverage && terminalCoverageVerified;
            // Disabled state comes from the issued Enabled fact. Its saved flag slot belongs to password expiry.
            bool observedFlag = disabledState ? !enabled.Value : flagSet.Value;
            var result = new AccountSettingEvaluator().EvaluateSetting(
                approvedProfile, ObjectGuid, enabled.Value, observedFlag, true, terminal);
            return NewEvaluation(result.Outcome, result.Reason, terminal ? "Complete" : "Limited");
        }

        internal static string RecordableRuleVersion(string ruleId)
        {
            // A next-logon record preserves an issued decision without retaining its decisive password timestamp.
            return ruleId == NextLogonRule ? NextLogonRecordedVersion : ColdRuleVersion(ruleId);
        }

        internal static string ColdRuleVersion(string ruleId)
        {
            switch (ruleId)
            {
                case PasswordExpiryRule:
                    return PasswordExpiryRuleVersion;
                case DisabledStateRule:
                    return DisabledStateRuleVersion;
                default:
                    return null;
            }
        }

        public AccountEvidenceComparison Compare(SavedAccountEvidence candidate, Profile approvedProfile,
            string approvedRuleVersion, Guid approvedSubject, DateTimeOffset approvedReferenceObservation,
            DateTimeOffset approvedCandidateObservation, object bothReaderViewsQualified,
            object bothTerminalCoveragesQualified)
        {
            Documents.RequireApprovals(bothReaderViewsQualified, bothTerminalCoveragesQualified);
            if (candidate == null)
                throw new ArgumentNullException("candidate");
            if (ArtifactId == candidate.ArtifactId && ArtifactVersion == candidate.ArtifactVersion &&
                Sha256 != candidate.Sha256)
                return new AccountEvidenceComparison(this, candidate, "Incomparable", "ArtifactVersionConflict");
            bool disabledState = RuleId == DisabledStateRule;
            string comparableRuleVersion = disabledState ? DisabledStateRuleVersion : PasswordExpiryRuleVersion;
            if ((!disabledState && RuleId != PasswordExpiryRule) || candidate.RuleId != RuleId ||
                RuleVersion != comparableRuleVersion || candidate.RuleVersion != comparableRuleVersion ||
                approvedRuleVersion != comparableRuleVersion)
                return new AccountEvidenceComparison(this, candidate, "Incomparable", "AccountRuleNotComparable");
            if (approvedProfile == null)
                return new AccountEvidenceComparison(this, candidate, "Limited", "IndependentComparisonContextUnavailable");
            if ((disabledState && approvedProfile.SubjectGuid != approvedSubject) ||
                !MatchesApproval(approvedProfile, approvedSubject, approvedReferenceObservation) ||
                !candidate.MatchesApproval(approvedProfile, approvedSubject, approvedCandidateObservation))
                return new AccountEvidenceComparison(this, candidate, "Incomparable", "ComparisonProvenanceMismatch");
            if (candidate.ObservedAt <= ObservedAt)
                return new AccountEvidenceComparison(this, candidate, "Incomparable", "CandidateObservationNotNewer");

            // Admission binds bytes. The comparison still requires independent qualification for both records.
            if (!(bool)bothReaderViewsQualified || !readerViewVerified || !candidate.readerViewVerified)
                return new AccountEvidenceComparison(this, candidate, "Limited", "ReaderViewUnverified");
            if (!(bool)bothTerminalCoveragesQualified || !terminalCoverageVerified || !candidate.terminalCoverageVerified)
                return new AccountEvidenceComparison(this, candidate, "Limited", "PageIncomplete");
            if (eligible != true || candidate.eligible != true)
                return new AccountEvidenceComparison(this, candidate, "Limited", "SubjectEligibilityUnverified");
            // Named disabled-state evidence records Enabled and carries no password-expiry fact.
            bool comparableFlags = disabledState
                ? !flagSet.HasValue && !candidate.flagSet.HasValue
                : flagSet.HasValue && candidate.flagSet.HasValue;
            if (!enabled.HasValue || !candidate.enabled.HasValue || !comparableFlags)
                return new AccountEvidenceComparison(this, candidate, "Limited", "DecisiveAccountFactUnavailable");

            bool enabledChanged = enabled.Value != candidate.enabled.Value;
            bool? flagChanged = null;
            if (!disabledState)
                flagChanged = flagSet.Value != candidate.flagSet.Value;
            bool changed = enabledChanged || flagChanged == true;
            return new AccountEvidenceComparison(this, candidate, changed ? "Changed" : "Unchanged",
                changed ? "DecisiveAccountFactsChanged" : "DecisiveAccountFactsUnchanged", enabledChanged, flagChanged);
        }

        internal bool MatchesRecheckSelection(Profile profile, AccountRecheckSelection selection,
            AccountOriginSelection origin)
        {
            if (PopulationRun.HasValue || !MatchesOriginalSelection(selection))
                return false;

            // The paired plan cannot dispatch until the current approval and actual
            // origin establish this finding's coverage, observation and reader.
            if (origin != null)
            {
                return profile.AccountRule.IsPasswordNeverExpires && selection.Matches(origin.Finding) &&
                    sourceDigest == Documents.SourceDigest(origin.ArtifactPath);
            }

            // The legacy direct format has no independent selected-coverage proof.
            return Recorded.Coverage == "Complete" && recordedFindingId == selection.FindingId &&
                collectionObservationId == selection.ObservationId &&
                StringComparer.OrdinalIgnoreCase.Equals(originalReaderIdentity, profile.ReaderIdentity) &&
                HasOriginalFindingFacts(profile);
        }

        internal bool MatchesOriginalSelection(AccountRecheckSelection selection)
        {
            return ArtifactId == selection.ArtifactId && ArtifactVersion == selection.ArtifactVersion &&
                StringComparer.OrdinalIgnoreCase.Equals(Sha256, selection.Sha256) &&
                Recorded.EvaluationId == selection.EvaluationId && ObjectGuid == selection.SubjectGuid &&
                RuleId == PasswordExpiryRule && RuleVersion == PasswordExpiryRuleVersion &&
                selection.RuleVersion == RuleVersion && ObservedAt.EqualsExact(selection.ObservedAt) &&
                selection.OriginalWindow.Contains(ObservedAt) &&
                (recordedFindingId == null || recordedFindingId == selection.FindingId) &&
                (collectionObservationId == null || collectionObservationId == selection.ObservationId);
        }

        internal int PopulationVersion { get; private set; }
        internal Guid? PopulationRun { get; private set; }
        internal Guid? PopulationCollection { get; private set; }

        internal bool MatchesPopulation(Profile profile, DomainCheck check, AccountRecheckSelection selection)
        {
            if (check == null)
                return !PopulationRun.HasValue;

            return PopulationRun.HasValue && recordedFindingId == selection.FindingId &&
                collectionObservationId == selection.ObservationId && CheckId == check.CheckId &&
                RuleId == check.RuleId && allowed == check.AllowPasswordNeverExpires &&
                ProfileId == profile.ProfileId && DirectoryAuthority == profile.DirectoryAuthority &&
                SourceId == profile.SourceId && server == profile.Server && namingContext == profile.NamingContext &&
                ScopeId == profile.ScopeId && searchBase == profile.SearchBase;
        }

        internal bool HasPopulationFinding()
        {
            return Recorded.Outcome == "Finding" && Recorded.Reason == AccountRule.PasswordNeverExpires.SetReason &&
                eligible == true && enabled == true && flagSet == true && readerViewVerified && !allowed;
        }

        internal bool HasOriginalFindingFacts(Profile profile)
        {
            if (PopulationRun.HasValue || Recorded.Outcome != "Finding" || Recorded.Reason != AccountRule.PasswordNeverExpires.SetReason ||
                !MatchesApproval(profile, ObjectGuid, ObservedAt) ||
                eligible != true || enabled != true || flagSet != true || !readerViewVerified || !terminalCoverageVerified)
                return false;

            var result = new AccountSettingEvaluator().EvaluateSetting(profile, ObjectGuid, true, true, true, true);
            return result.Outcome == "Finding" && result.Reason == Recorded.Reason;
        }

        private bool MatchesApproval(Profile profile, Guid subject, DateTimeOffset observation)
        {
            return !PopulationRun.HasValue && profile != null && subject == ObjectGuid && observation.EqualsExact(ObservedAt) &&
                profile.RuleId == RuleId && profile.ProfileId == ProfileId && profile.CheckId == CheckId &&
                profile.DirectoryAuthority == DirectoryAuthority && profile.SourceId == SourceId &&
                profile.ReaderViewId == ReaderViewId && profile.ScopeId == ScopeId &&
                profile.Server == server && profile.NamingContext == namingContext &&
                profile.SearchBase == searchBase && profile.AllowPasswordNeverExpires == allowed;
        }

        private SavedEvaluation NewEvaluation(string outcome, string reason, string coverage)
        {
            return new SavedEvaluation(this, Guid.NewGuid().ToString("D"), "Reevaluated", outcome, reason, coverage);
        }
    }

    internal static class ReaderBinding
    {
        internal static string Compute(Profile profile, byte[] key)
        {
            if (key == null || key.Length != 32)
                throw new ArgumentException("Supply the independently authorized 32-byte reader binding key.", "readerBindingKey");
            byte[] identity;
            try
            {
                identity = new UTF8Encoding(false, true).GetBytes(
                    "ADAnalyzer account-origin reader v1\0" + profile.ReaderIdentity);
            }
            catch (EncoderFallbackException)
            {
                throw new ArgumentException("The selected reader identity is not valid Unicode.");
            }

            // Preserve the exact effective identity without serializing it or using an enumerable unkeyed digest.
            using (var hmac = new HMACSHA256(key))
            {
                return BitConverter.ToString(hmac.ComputeHash(identity)).Replace("-", string.Empty).ToLowerInvariant();
            }
        }

        internal static bool Matches(string actual, string expected)
        {
            if (actual == null || expected == null || actual.Length != expected.Length)
                return false;
            int difference = 0;
            for (int i = 0; i < actual.Length; i++)
                difference |= actual[i] ^ expected[i];
            return difference == 0;
        }
    }

    internal static class ApprovedLocalFile
    {
        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint length, uint flags);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern uint GetFileType(SafeFileHandle file);

        internal static FileStream Open(string path)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("Protected origin recheck requires Windows local file admission.");

            string root = Path.GetPathRoot(path);
            if (new DriveInfo(root).DriveType != DriveType.Fixed)
                throw new IOException("The approved file must be on a fixed local drive.");
            string component = root;
            FileAttributes attributes = 0;
            foreach (string part in path.Substring(root.Length).Split(Path.DirectorySeparatorChar))
            {
                if (LocalFileAdmission.HasInvalidName(part))
                    throw new IOException("The approved file must use its exact ordinary local name.");
                if (LocalFileAdmission.IsProtectedDeviceName(part))
                    throw new IOException("The approved source cannot name a device.");
                component = Path.Combine(component, part);
                attributes = File.GetAttributes(component);
                if (LocalFileAdmission.IsReparsePoint(attributes))
                    throw new IOException("The approved file cannot traverse a symbolic link or reparse point.");
            }
            if (!LocalFileAdmission.IsOrdinaryFile(attributes))
                throw new IOException("The approved source must be an ordinary file.");

            var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            try
            {
                var resolved = new StringBuilder(path.Length + 6);
                uint length = GetFinalPathNameByHandleW(stream.SafeFileHandle, resolved, (uint)resolved.Capacity, 0);
                if (GetFileType(stream.SafeFileHandle) != 1 || length == 0 || length >= resolved.Capacity ||
                    !StringComparer.Ordinal.Equals(resolved.ToString(), @"\\?\" + path))
                    throw new IOException("The opened file does not match the exact approved local source.");
                return stream;
            }
            catch
            {
                stream.Dispose();
                throw;
            }
        }
    }

    public sealed class LocalAccountOriginal
    {
        internal readonly string Path;
        internal readonly int Length;
        internal readonly DateTimeOffset Observation;
        private readonly string sha256;
        private readonly string artifact;
        private readonly string version;

        public LocalAccountOriginal(string path, int length, string sha256, string artifactId,
            string artifactVersion, DateTimeOffset observation)
        {
            if (!Documents.IsExactLocalPathShape(path) || !Documents.IsDigest(sha256) ||
                !SavedFields.IsText(artifactId) || !SavedFields.IsText(artifactVersion))
                throw new ArgumentException("Select the independently approved local artifact, version and digest.");
            if (length < 1 || length > Documents.MaximumBytes)
                throw new ArgumentOutOfRangeException("length");
            Path = path;
            Length = length;
            Observation = observation;
            this.sha256 = sha256;
            artifact = artifactId;
            version = artifactVersion;
        }

        internal SavedAccountEvidence Admit(FileStream stream)
        {
            if (stream.Length != Length)
                throw new InvalidDataException("The selected account evidence does not match the approved length.");
            return Documents.Read(stream, Path, sha256, artifact, version);
        }
    }

    public sealed class LocalAccountComparer
    {
        private int reservedBytes;

        public AccountEvidenceComparison Compare(LocalAccountOriginal reference, LocalAccountOriginal candidate,
            Profile approvedProfile, string approvedRuleVersion, Guid approvedSubject,
            object bothReaderViewsQualified, object bothTerminalCoveragesQualified)
        {
            Documents.RequireApprovals(bothReaderViewsQualified, bothTerminalCoveragesQualified);
            if (reference == null || candidate == null ||
                StringComparer.OrdinalIgnoreCase.Equals(reference.Path, candidate.Path))
                throw new ArgumentException("Select two independently approved local originals.");
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("Exact local account comparison requires Windows.");

            // Reserve one bounded pair per consumer before opening either file. Never wait with one pin.
            int bytes = checked(reference.Length + candidate.Length);
            if (System.Threading.Interlocked.CompareExchange(ref reservedBytes, bytes, 0) != 0)
                throw new InvalidOperationException("This comparer already holds a pair.");
            try
            {
                using (var left = ApprovedLocalFile.Open(reference.Path))
                using (var right = ApprovedLocalFile.Open(candidate.Path))
                {
                    var earlier = reference.Admit(left);
                    var later = candidate.Admit(right);
                    return earlier.Compare(later, approvedProfile, approvedRuleVersion, approvedSubject,
                        reference.Observation, candidate.Observation, bothReaderViewsQualified,
                        bothTerminalCoveragesQualified);
                }
            }
            catch (UnauthorizedAccessException)
            {
                throw new UnauthorizedAccessException("Access to the approved pair was denied.");
            }
            catch (IOException)
            {
                throw new IOException("The approved pair could not be read.");
            }
            finally
            {
                System.Threading.Interlocked.Exchange(ref reservedBytes, 0);
            }
        }
    }

    public sealed class AccountEvidenceComparison
    {
        internal AccountEvidenceComparison(SavedAccountEvidence reference, SavedAccountEvidence candidate,
            string status, string reason, bool? enabledChanged = null, bool? passwordNeverExpiresChanged = null)
        {
            ReferenceSha256 = reference.Sha256;
            CandidateSha256 = candidate.Sha256;
            ReferenceObservedAt = reference.ObservedAt;
            CandidateObservedAt = candidate.ObservedAt;
            Status = status;
            Reason = reason;
            if (enabledChanged.HasValue)
                ObjectGuid = reference.ObjectGuid;
            EnabledChanged = enabledChanged;
            PasswordNeverExpiresChanged = passwordNeverExpiresChanged;
        }

        public string ReferenceSha256 { get; private set; }
        public string CandidateSha256 { get; private set; }
        public DateTimeOffset ReferenceObservedAt { get; private set; }
        public DateTimeOffset CandidateObservedAt { get; private set; }
        public string Status { get; private set; }
        public string Reason { get; private set; }
        public Guid? ObjectGuid { get; private set; }
        public bool? EnabledChanged { get; private set; }
        public bool? PasswordNeverExpiresChanged { get; private set; }
    }

    public sealed class SavedEvaluation
    {
        internal SavedEvaluation(SavedAccountEvidence evidence, string evaluationId, string execution,
            string outcome, string reason, string coverage)
        {
            ArtifactId = evidence.ArtifactId;
            ArtifactVersion = evidence.ArtifactVersion;
            EvidenceSha256 = evidence.Sha256;
            EvaluationId = evaluationId;
            Execution = execution;
            Outcome = outcome;
            Reason = reason;
            Coverage = coverage;
        }

        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string EvidenceSha256 { get; private set; }
        public string EvaluationId { get; private set; }
        public string Execution { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public string Coverage { get; private set; }
    }

    public sealed class PreparedAccountEvidence
    {
        private readonly byte[] bytes;

        internal PreparedAccountEvidence(string artifactId, string artifactVersion, string sha256, byte[] bytes,
            Guid evaluationId, Guid subjectGuid, string populationCheckId = null)
        {
            PopulationCheckId = populationCheckId;
            ArtifactId = artifactId;
            ArtifactVersion = artifactVersion;
            Sha256 = sha256;
            EvaluationId = evaluationId;
            SubjectGuid = subjectGuid;
            this.bytes = bytes;
        }

        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string Sha256 { get; private set; }
        internal string PopulationCheckId { get; private set; }
        internal Guid EvaluationId { get; private set; }
        internal Guid SubjectGuid { get; private set; }

        public byte[] GetBytes()
        {
            return (byte[])bytes.Clone();
        }
    }

    public sealed class PreparedAccountOrigin
    {
        private readonly byte[] bytes;

        internal PreparedAccountOrigin(string sha256, byte[] bytes)
        {
            Sha256 = sha256;
            this.bytes = bytes;
        }

        public string Sha256 { get; private set; }

        public byte[] GetBytes()
        {
            return (byte[])bytes.Clone();
        }
    }

    internal sealed class SavedFields
    {
        private readonly Dictionary<string, KeyValuePair<string, string>> fields =
            new Dictionary<string, KeyValuePair<string, string>>(StringComparer.Ordinal);

        internal static SavedFields Parse(byte[] bytes)
        {
            var result = new SavedFields();
            var quotas = new XmlDictionaryReaderQuotas
            {
                MaxDepth = 2,
                MaxStringContentLength = 1024,
                MaxNameTableCharCount = 4096
            };
            try
            {
                // A strict UTF-8 check prevents replacement characters changing admitted evidence.
                int offset = HasUtf8Preamble(bytes) ? 3 : 0;
                int count = bytes.Length - offset;
                new UTF8Encoding(false, true).GetCharCount(bytes, offset, count);
                RequireExactEnvelope(bytes, offset);
                using (var reader = JsonReaderWriterFactory.CreateJsonReader(bytes, offset, count, quotas))
                {
                    if (reader.MoveToContent() != XmlNodeType.Element || reader.LocalName != "root" ||
                        reader.GetAttribute("type") != "object" || reader.AttributeCount != 1)
                        throw InvalidRecord();
                    reader.ReadStartElement();
                    while (reader.MoveToContent() == XmlNodeType.Element)
                    {
                        string name = reader.LocalName;
                        string type = reader.GetAttribute("type");
                        if (reader.NamespaceURI.Length != 0 || reader.AttributeCount != 1 || result.fields.ContainsKey(name) ||
                            (type != "string" && type != "number" && type != "boolean" && type != "null"))
                            throw InvalidRecord();
                        if (name == "requiredExternalReference")
                            throw new InvalidDataException("Required account evidence would need external resolution.");
                        string value = reader.ReadElementContentAsString();
                        result.fields.Add(name, new KeyValuePair<string, string>(type, value));
                    }
                    reader.ReadEndElement();
                    if (reader.MoveToContent() != XmlNodeType.None)
                        throw InvalidRecord();
                }
            }
            catch (XmlException)
            {
                throw InvalidRecord();
            }
            catch (DecoderFallbackException)
            {
                throw InvalidRecord();
            }
            return result;
        }

        private static bool HasUtf8Preamble(byte[] bytes)
        {
            return bytes.Length >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf;
        }

        private static void RequireExactEnvelope(byte[] bytes, int index)
        {
            // The framework reader accepts a trailing comma or material after its first object.
            // Reject that ambiguity on the admitted flat scalar format before decoding fields.
            while (index < bytes.Length && IsJsonWhitespace(bytes[index]))
                index++;
            if (index == bytes.Length || bytes[index] != '{')
                throw InvalidRecord();

            bool quoted = false;
            bool escaped = false;
            int previous = '{';
            for (index++; index < bytes.Length; index++)
            {
                int value = bytes[index];
                if (quoted)
                {
                    if (value < 0x20)
                        throw InvalidRecord();
                    if (escaped)
                        escaped = false;
                    else if (value == '\\')
                        escaped = true;
                    else if (value == '"')
                    {
                        quoted = false;
                        previous = value;
                    }
                    continue;
                }

                if (IsJsonWhitespace(value))
                    continue;
                if (value == '}')
                {
                    if (previous == ',')
                        throw InvalidRecord();
                    for (index++; index < bytes.Length; index++)
                        if (!IsJsonWhitespace(bytes[index]))
                            throw InvalidRecord();
                    return;
                }
                if (value == '{' || value == '[' || value == ']' || value < 0x20 ||
                    (value == ',' && (previous == ',' || previous == '{')))
                    throw InvalidRecord();
                if (value == '"')
                    quoted = true;
                previous = value;
            }
            throw InvalidRecord();
        }

        private static bool IsJsonWhitespace(int value)
        {
            return value == 0x20 || value == 0x09 || value == 0x0a || value == 0x0d;
        }

        internal string ReadText(string key)
        {
            string value = ReadOptionalText(key);
            if (value == null)
                throw InvalidRecord();
            return value;
        }

        internal string ReadOptionalText(string key, bool allowNull = true)
        {
            var value = Take(key);
            if (value.Key == null || (allowNull && value.Key == "null"))
                return null;
            if (value.Key != "string" || !IsText(value.Value))
                throw InvalidRecord();
            return value.Value;
        }

        internal bool? ReadBoolean(string key, bool optional)
        {
            var value = Take(key);
            if (optional && (value.Key == null || value.Key == "null"))
                return null;
            if (value.Key != "boolean" || (value.Value != "true" && value.Value != "false"))
                throw InvalidRecord();
            return value.Value == "true";
        }

        internal Guid ReadGuid(string key)
        {
            Guid value;
            if (!Guid.TryParseExact(ReadText(key), "D", out value) || value == Guid.Empty)
                throw InvalidRecord();
            return value;
        }

        internal DateTimeOffset ReadTime(string key)
        {
            DateTimeOffset value;
            if (!DateTimeOffset.TryParseExact(ReadText(key), "o", CultureInfo.InvariantCulture,
                DateTimeStyles.None, out value))
                throw InvalidRecord();
            return value;
        }

        internal void RequireNumber(string key, string expected)
        {
            var value = Take(key);
            if (value.Key != "number" || value.Value != expected)
                throw InvalidRecord();
        }

        internal void RequireConsumed()
        {
            if (fields.Count != 0)
                throw InvalidRecord();
        }

        internal static bool IsText(string value)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Length > 1024 || value != value.Trim())
                return false;
            foreach (char character in value)
                if (char.IsControl(character))
                    return false;
            return true;
        }

        private KeyValuePair<string, string> Take(string key)
        {
            KeyValuePair<string, string> value;
            if (fields.TryGetValue(key, out value))
                fields.Remove(key);
            return value;
        }

        private static InvalidDataException InvalidRecord()
        {
            return new InvalidDataException("The selected account evidence has an invalid or unsupported format.");
        }
    }

    // Independent approval is for this local copy only. Never project the paths,
    // raw versions, reader or approved hash through the operator receipt.
    internal sealed class CopiedPolicyReceipt
    {
        public DateTimeOffset ReadStartedAt { get; private set; }
        public DateTimeOffset ReadFinishedAt { get; private set; }
        public string VersionStatus { get; private set; }
        public bool WithinApprovedInterval { get; private set; }
        public bool FullFileCoverage { get; private set; }
        public string Reason { get; private set; }

        internal static Hashtable Capture(object approval, string path, string sha256)
        {
            var fields = AssessmentInput.CaptureNativeMap(approval, 9, "approved copied policy");
            foreach (var name in new[] { "Path", "Sha256", "PhysicalFileId", "ReaderSid", "ValidFrom",
                                         "ValidThrough", "DirectoryVersion", "CopyVersion", "FullFileCoverage" })
            {
                if (!fields.ContainsKey(name))
                    throw new ArgumentException("The approved copied policy record is incomplete.");
                var wrapper = fields[name] as PSObject;
                if (wrapper != null)
                    fields[name] = wrapper.ImmediateBaseObject;
            }
            if (!StringComparer.Ordinal.Equals(fields["Path"] as string, path) ||
                !StringComparer.OrdinalIgnoreCase.Equals(fields["Sha256"] as string, sha256))
                throw new InvalidDataException("The approved copied policy does not match this selection.");
            return fields;
        }

        internal static void RequireSource(Hashtable fields, string identity, string reader)
        {
            if (!StringComparer.Ordinal.Equals(fields["PhysicalFileId"] as string, identity) ||
                !StringComparer.Ordinal.Equals(fields["ReaderSid"] as string, reader))
                throw new InvalidDataException("The approved copied policy does not match this file and reader.");
        }

        private static bool TryVersion(object raw, out uint version)
        {
            version = 0;
            var token = raw as string;
            if (string.IsNullOrEmpty(token) || token.Length > 32)
                return false;
            foreach (char c in token)
                if (c < '0' || c > '9')
                    return false;
            return uint.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out version);
        }

        internal CopiedPolicyReceipt(Hashtable fields, DateTimeOffset start, DateTimeOffset finish)
        {
            ReadStartedAt = start;
            ReadFinishedAt = finish;
            WithinApprovedInterval = fields["ValidFrom"] is DateTimeOffset && fields["ValidThrough"] is DateTimeOffset &&
                (DateTimeOffset)fields["ValidFrom"] > DateTimeOffset.MinValue &&
                (DateTimeOffset)fields["ValidThrough"] < DateTimeOffset.MaxValue &&
                (DateTimeOffset)fields["ValidFrom"] <= start && start <= finish && finish <= (DateTimeOffset)fields["ValidThrough"];
            FullFileCoverage = fields["FullFileCoverage"] is bool && (bool)fields["FullFileCoverage"];
            uint directory, copy;
            if (!TryVersion(fields["DirectoryVersion"], out directory) || !TryVersion(fields["CopyVersion"], out copy))
            {
                VersionStatus = "Unverified";
                Reason = "CopyVersionUnverified";
                return;
            }
            VersionStatus = directory == copy ? "Match" : "Mismatch";
            if (directory != copy)
                Reason = "CopyVersionMismatch";
            else if (!WithinApprovedInterval)
                Reason = "CopyIntervalUnverified";
            else if (!FullFileCoverage)
                Reason = "CopyCoverageUnverified";
        }
    }

    internal sealed class CopiedPreferenceInput : IDisposable
    {
        private const int MaximumBytes = 1024 * 1024;
        private const int MaximumDepth = 64;
        private readonly byte[] bytes;

        private CopiedPreferenceInput(byte[] bytes, string physicalId)
        {
            this.bytes = bytes;
            Content = new MemoryStream(bytes, false);
            PhysicalId = physicalId;
        }

        public MemoryStream Content { get; private set; }
        public string PhysicalId { get; private set; }
        public CopiedPolicyReceipt Provenance { get; private set; }

        internal static CopiedPreferenceInput Read(string path, string sha256)
        {
            return ReadWithApproval(path, sha256, null);
        }

        internal static CopiedPreferenceInput ReadWithApproval(string path, string sha256, object approval)
        {
            if (!Documents.IsExactLocalPathShape(path) || !path.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Select one exact absolute local preference XML file.");
            if (!Documents.IsDigest(sha256))
                throw new ArgumentException("An independently approved SHA-256 digest is required.");
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("Approved copied preferences require Windows local file admission.");

            var fields = approval == null ? null : CopiedPolicyReceipt.Capture(approval, path, sha256);
            byte[] captured = null;
            try
            {
                string identity;
                string leaf = Path.GetFileName(path);
                var start = DateTimeOffset.UtcNow;
                using (var directory = new CheckpointProfile(Path.GetDirectoryName(path)).Open())
                using (var file = directory.OpenChild(leaf, FileMode.Open, FileAccess.Read))
                {
                    identity = directory.GetProtectedChildIdentity(file, leaf);
                    if (fields != null)
                        CopiedPolicyReceipt.RequireSource(fields, identity, directory.OwnerSid);
                    long length = file.Length;
                    if (length < 1 || length > MaximumBytes)
                        throw new InvalidDataException("The approved preference file has an unsupported length.");

                    captured = new byte[(int)length];
                    int offset = 0;
                    while (offset < captured.Length)
                    {
                        int count = file.Read(captured, offset, captured.Length - offset);
                        if (count == 0)
                            throw new InvalidDataException("The approved preference file was not completely observed.");
                        offset += count;
                    }
                    if (file.ReadByte() != -1)
                        throw new InvalidDataException("The approved preference file was not completely observed.");

                    using (var hash = SHA256.Create())
                    {
                        string digest = BitConverter.ToString(hash.ComputeHash(captured)).Replace("-", string.Empty);
                        if (!StringComparer.OrdinalIgnoreCase.Equals(digest, sha256))
                            throw new InvalidDataException("The copied preference file does not match the approved bytes.");
                    }
                }
                var result = new CopiedPreferenceInput(captured, identity);
                if (fields != null)
                    result.Provenance = new CopiedPolicyReceipt(fields, start, DateTimeOffset.UtcNow);
                captured = null;
                return result;
            }
            catch (UnauthorizedAccessException)
            {
                throw new UnauthorizedAccessException("Access to the approved preference file was denied.");
            }
            catch (System.Security.SecurityException)
            {
                throw new UnauthorizedAccessException("Access to the approved preference file was denied.");
            }
            catch (IOException)
            {
                throw new IOException("The approved preference file or its physical identity could not be read.");
            }
            finally
            {
                if (captured != null)
                    Array.Clear(captured, 0, captured.Length);
            }
        }

        public void Dispose()
        {
            Content.Dispose();
            Array.Clear(bytes, 0, bytes.Length);
        }

        public void ValidateDepth(XmlDocument document)
        {
            // The shared redactor clones nodes recursively after the forward XML read.
            XmlNode node = document.DocumentElement;
            int depth = 1;
            while (node != null)
            {
                if (depth > MaximumDepth)
                    throw new InvalidDataException("The approved preference XML exceeds the supported nesting depth.");
                if (node.FirstChild != null)
                {
                    node = node.FirstChild;
                    depth++;
                    continue;
                }
                while (node.NextSibling == null && depth > 1)
                {
                    node = node.ParentNode;
                    depth--;
                }
                if (depth == 1)
                    return;
                node = node.NextSibling;
            }
        }
    }

    public sealed class ArtifactSaveApproval
    {
        internal CheckpointProfile Directory { get; private set; }
        internal string Leaf { get; private set; }

        public Guid RequestId { get; private set; }
        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string Sha256 { get; private set; }
        public string Destination { get; private set; }
        public string OwnerSid { get; private set; }
        public DateTimeOffset ValidThrough { get; private set; }

        public ArtifactSaveApproval(Guid requestId, string artifactId, string artifactVersion, string sha256,
            string destination, string ownerSid, DateTimeOffset validThrough)
        {
            if (requestId == Guid.Empty || !SavedFields.IsText(artifactId) || !SavedFields.IsText(artifactVersion) ||
                !Documents.IsDigest(sha256) || !SavedFields.IsText(ownerSid) ||
                !ownerSid.StartsWith("S-", StringComparison.Ordinal) || validThrough == DateTimeOffset.MinValue)
                throw new ArgumentException("Select the exact artifact, an originating Windows identity, and a Save approval.");

            int separator = destination == null ? -1 : destination.LastIndexOf('\\');
            if (separator < 4)
                throw new ArgumentException("Select an exact absolute Windows destination in an approved directory.", "destination");
            var directory = new CheckpointProfile(destination.Substring(0, separator));
            string leaf = destination.Substring(separator + 1);
            CheckpointDirectory.ValidateComponent(leaf, "destination");
            if (!leaf.EndsWith(".json", StringComparison.OrdinalIgnoreCase) || leaf.Length <= 5)
                throw new ArgumentException("Select an ordinary JSON artifact destination.", "destination");

            Directory = directory;
            Leaf = leaf;
            RequestId = requestId;
            ArtifactId = artifactId;
            ArtifactVersion = artifactVersion;
            Sha256 = sha256.ToLowerInvariant();
            Destination = char.ToUpperInvariant(destination[0]) + destination.Substring(1);
            OwnerSid = ownerSid;
            ValidThrough = validThrough;
        }

        internal void RequireCurrent()
        {
            if (DateTimeOffset.UtcNow > ValidThrough)
                throw new InvalidOperationException("The artifact Save approval is no longer current.");
        }

        internal void RequireOwner(CheckpointDirectory directory)
        {
            if (directory.OwnerSid != OwnerSid)
                throw new UnauthorizedAccessException("The artifact Save requires its approved originating Windows identity.");
            directory.RequireOwner();
        }
    }

    public sealed class ArtifactSaveReceipt
    {
        internal ArtifactSaveReceipt(Guid requestId, Guid? attemptId, string outcome, string destinationState)
        {
            RequestId = requestId;
            AttemptId = attemptId;
            Outcome = outcome;
            DestinationState = destinationState;
        }

        public Guid RequestId { get; private set; }
        public Guid? AttemptId { get; private set; }
        public string Outcome { get; private set; }
        public string DestinationState { get; private set; }
        public bool PublicationAttributed { get { return Outcome == "Published"; } }
    }

    internal static class ArtifactSave
    {
        private const string ActiveFile = "active.artifact-save";
        private const int MaximumBytes = 64 * 1024;
        private const int MaximumRecord = 512;
        private static readonly Encoding Text = new UTF8Encoding(false, true);

        internal static ArtifactSaveReceipt Execute(PreparedAccountEvidence artifact, ArtifactSaveApproval approval)
        {
            if (approval == null)
                throw new ArgumentNullException("approval");
            if (artifact == null)
                throw new ArgumentNullException("artifact");
            if (artifact.ArtifactId != approval.ArtifactId || artifact.ArtifactVersion != approval.ArtifactVersion ||
                !StringComparer.OrdinalIgnoreCase.Equals(artifact.Sha256, approval.Sha256))
                throw new ArgumentException("The prepared evidence does not match the exact artifact Save approval.", "artifact");

            approval.RequireCurrent();
            byte[] bytes = artifact.GetBytes();
            try
            {
                if (bytes.Length == 0 || bytes.Length > MaximumBytes || Digest(bytes) != approval.Sha256)
                    throw new InvalidDataException("The prepared evidence does not match the approved bounded bytes.");
                return ExecuteApproved(approval, bytes);
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
        }

        private static ArtifactSaveReceipt ExecuteApproved(ArtifactSaveApproval approval, byte[] bytes)
        {
            using (var directory = approval.Directory.Open())
            {
                approval.RequireOwner(directory);
                using (var lease = directory.TryAcquireScanLease())
                {
                    if (lease == null)
                        throw new InvalidOperationException("The approved directory is handling another operation.");

                    byte[] intent = Fingerprint(approval);
                    string prefix = approval.RequestId.ToString("N");
                    var previous = CheckpointStore.Read(directory, prefix + ".save", approval.RequestId, intent, bindMachine: true);
                    if (previous != null)
                    {
                        var receipt = ReadReceipt(directory, approval, previous, intent);
                        if (receipt.Outcome != "Unresolved")
                        {
                            // Release a settled attempt's own claim after interruption. The terminal record bars dispatch.
                            byte[] expectedClaim = Encode(previous, intent, "Admitted", "");
                            byte[] retainedClaim = CheckpointStore.ReadProtected(directory, ActiveFile, MaximumRecord);
                            if (retainedClaim != null &&
                                StructuralComparisons.StructuralEqualityComparer.Equals(retainedClaim, expectedClaim))
                            {
                                approval.RequireCurrent();
                                ReleaseOwnClaim(directory, expectedClaim);
                            }
                        }
                        return receipt;
                    }

                    byte[] active = CheckpointStore.ReadProtected(directory, ActiveFile, MaximumRecord);
                    if (active != null)
                        throw new InvalidOperationException("The approved directory retains an unresolved artifact Save.");

                    string visible = ObserveDestination(directory, approval);
                    if (visible != "Missing")
                    {
                        if (visible == "Unavailable")
                            throw new IOException("The approved artifact destination could not be verified.");
                        return new ArtifactSaveReceipt(approval.RequestId, null, "Conflict", visible);
                    }

                    approval.RequireCurrent();
                    var admission = CheckpointStore.Admit(directory, prefix + ".save", approval.RequestId, intent, bindMachine: true);
                    byte[] claim = Encode(admission, intent, "Admitted", "");
                    PublishRecord(directory, ActiveFile, claim);
                    string stageName = admission.RunId.ToString("N") + ".save-stage";
                    using (var stage = directory.OpenChild(stageName, FileMode.CreateNew, FileAccess.ReadWrite))
                    {
                        stage.Write(bytes, 0, bytes.Length);
                        stage.Flush(true);
                        string identity = directory.GetProtectedChildIdentity(stage, stageName);
                        stage.Position = 0;
                        if (!HasExactDigest(stage, approval.Sha256))
                            throw new IOException("The protected stage did not retain the authorized artifact bytes.");

                        PublishRecord(directory, prefix + ".save-staged", Encode(admission, intent, "Staged", identity));
                        approval.RequireCurrent();
                        approval.RequireOwner(directory);
                        if (directory.CommitChild(stage, approval.Leaf))
                        {
                            // The exclusive stage handle follows the new name. Attribute publication before releasing it.
                            if (directory.GetProtectedChildIdentity(stage, approval.Leaf) != identity)
                                throw new IOException("The published artifact no longer has the approved staging identity.");
                            stage.Position = 0;
                            if (!HasExactDigest(stage, approval.Sha256))
                                throw new IOException("The published artifact no longer has the approved bytes.");
                            PublishRecord(directory, prefix + ".save-done", Encode(admission, intent, "Published", identity));
                        }
                        else
                        {
                            directory.DiscardChild(stage);
                            PublishRecord(directory, prefix + ".save-done", Encode(admission, intent, "Conflict", identity));
                        }
                    }

                    ReleaseOwnClaim(directory, claim);
                    return ReadReceipt(directory, approval, admission, intent);
                }
            }
        }

        internal static ArtifactSaveReceipt Inspect(ArtifactSaveApproval approval)
        {
            if (approval == null)
                throw new ArgumentNullException("approval");
            using (var directory = approval.Directory.Open())
            {
                approval.RequireOwner(directory);
                byte[] intent = Fingerprint(approval);
                string prefix = approval.RequestId.ToString("N");
                var admission = CheckpointStore.Read(directory, prefix + ".save", approval.RequestId, intent, bindMachine: true);
                if (admission == null)
                    throw new InvalidOperationException("The exact artifact Save attempt was not found.");
                using (var lease = directory.TryAcquireScanLease(create: false))
                {
                    if (lease == null)
                        throw new InvalidOperationException("The approved directory is handling another operation.");
                    return ReadReceipt(directory, approval, admission, intent);
                }
            }
        }

        private static ArtifactSaveReceipt ReadReceipt(CheckpointDirectory directory, ArtifactSaveApproval approval,
            CheckpointReceipt admission, byte[] intent)
        {
            string prefix = approval.RequestId.ToString("N");
            string outcome = "Unresolved";
            byte[] staged = CheckpointStore.ReadProtected(directory, prefix + ".save-staged", MaximumRecord);
            string stagedIdentity = "";
            if (staged != null)
            {
                if (Decode(staged, admission, intent, out stagedIdentity) != "Staged")
                    throw new InvalidDataException("The protected Save stage record has an invalid state.");
            }

            byte[] done = CheckpointStore.ReadProtected(directory, prefix + ".save-done", MaximumRecord);
            if (done != null)
            {
                string publishedIdentity;
                outcome = Decode(done, admission, intent, out publishedIdentity);
                if ((outcome != "Published" && outcome != "Conflict") ||
                    stagedIdentity.Length == 0 || publishedIdentity != stagedIdentity)
                    throw new InvalidDataException("The terminal Save record does not bind the acknowledged stage.");
            }

            return new ArtifactSaveReceipt(approval.RequestId, admission.RunId, outcome, ObserveDestination(directory, approval));
        }

        private static string ObserveDestination(CheckpointDirectory directory, ArtifactSaveApproval approval)
        {
            try
            {
                using (var input = directory.OpenChild(approval.Leaf, FileMode.Open, FileAccess.Read))
                    return HasExactDigest(input, approval.Sha256) ? "ApprovedBytes" : "DifferentBytes";
            }
            catch (FileNotFoundException)
            {
                return "Missing";
            }
            catch (UnauthorizedAccessException)
            {
                return "Unavailable";
            }
            catch (IOException)
            {
                return "Unavailable";
            }
        }

        private static bool HasExactDigest(Stream input, string expected)
        {
            var buffer = new byte[MaximumBytes + 1];
            try
            {
                int count = 0;
                while (count < buffer.Length)
                {
                    int read = input.Read(buffer, count, buffer.Length - count);
                    if (read == 0)
                        break;
                    count += read;
                }
                if (count == 0 || count > MaximumBytes)
                    return false;
                using (var hash = SHA256.Create())
                    return Hex(hash.ComputeHash(buffer, 0, count)) == expected;
            }
            finally
            {
                Array.Clear(buffer, 0, buffer.Length);
            }
        }

        // A renewed approval changes permission for the call, while the durable request keeps the same selection.
        private static byte[] Fingerprint(ArtifactSaveApproval approval)
        {
            using (var stream = new MemoryStream())
            {
                using (var output = new BinaryWriter(stream, Text, true))
                {
                    output.Write("ADAnalyzer.ArtifactSave.v1");
                    output.Write(approval.Destination);
                    output.Write(approval.OwnerSid);
                    output.Write(approval.ArtifactId);
                    output.Write(approval.ArtifactVersion);
                    output.Write(approval.Sha256);
                }
                using (var hash = SHA256.Create())
                    return hash.ComputeHash(stream.GetBuffer(), 0, (int)stream.Length);
            }
        }

        private static string Digest(byte[] bytes)
        {
            using (var hash = SHA256.Create())
                return Hex(hash.ComputeHash(bytes));
        }

        private static string Hex(byte[] bytes)
        {
            return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
        }

        private static byte[] Encode(CheckpointReceipt admission, byte[] intent, string state, string identity)
        {
            using (var stream = new MemoryStream())
            {
                using (var output = new BinaryWriter(stream, Text, true))
                {
                    output.Write("ADAnalyzer.ArtifactSaveRecord.v1");
                    output.Write(admission.RequestId.ToByteArray());
                    output.Write(admission.RunId.ToByteArray());
                    output.Write(intent);
                    output.Write(state);
                    output.Write(identity);
                }
                return stream.ToArray();
            }
        }

        private static string Decode(byte[] bytes, CheckpointReceipt admission, byte[] intent, out string identity)
        {
            using (var input = new MemoryStream(bytes, false))
            using (var reader = new BinaryReader(input, Text))
            {
                if (reader.ReadString() != "ADAnalyzer.ArtifactSaveRecord.v1" ||
                    new Guid(reader.ReadBytes(16)) != admission.RequestId ||
                    new Guid(reader.ReadBytes(16)) != admission.RunId ||
                    !StructuralComparisons.StructuralEqualityComparer.Equals(reader.ReadBytes(intent.Length), intent))
                    throw new InvalidDataException("The protected Save record does not match the exact approved attempt.");

                string state = reader.ReadString();
                identity = reader.ReadString();
                if (input.Position != input.Length || identity.Length == 0 || identity.Length > 80)
                    throw new InvalidDataException("The protected Save record has an invalid file identity.");
                return state;
            }
        }

        private static void PublishRecord(CheckpointDirectory directory, string name, byte[] expected)
        {
            try
            {
                CheckpointStore.PublishProtected(directory, name, expected);
            }
            catch (IOException publishError)
            {
                // A late error does not authorize a second publish. Check the same protected record.
                try
                {
                    RequireBytes(CheckpointStore.ReadProtected(directory, name, MaximumRecord), expected);
                }
                catch (Exception readError)
                {
                    throw new IOException("The protected Save record could not be reconciled.",
                        new AggregateException(publishError, readError));
                }
                return;
            }
            RequireBytes(CheckpointStore.ReadProtected(directory, name, MaximumRecord), expected);
        }

        private static void RequireBytes(byte[] actual, byte[] expected)
        {
            if (actual == null || !StructuralComparisons.StructuralEqualityComparer.Equals(actual, expected))
                throw new IOException("The protected Save record did not match the acknowledged attempt.");
        }

        private static void ReleaseOwnClaim(CheckpointDirectory directory, byte[] claim)
        {
            if (!directory.DiscardAuthenticatedChild(ActiveFile, input => RequireBytes(
                CheckpointStore.ReadProtected(input, MaximumRecord), claim)))
                throw new IOException("The settled Save could not confirm its active record.");
        }
    }

    public static class Reports
    {
        public static CatalogReport ForCatalogScan(CatalogResult result)
        {
            return new CatalogReport(result);
        }

        public static DomainReport ForDomainScan(ScanResult scan)
        {
            if (scan == null || scan.Domain == null)
                throw new ArgumentException("Select an issued Domain evaluation.", "scan");
            return new DomainReport(scan);
        }

        public static AccountEvidenceReport ForOpened(OpenedAccountEvidence opened)
        {
            if (opened == null)
                throw new ArgumentNullException("opened");

            return Generate(opened.Evidence, opened.Evaluation ?? opened.Evidence.Recorded);
        }

        public static AccountEvidenceReport Generate(SavedAccountEvidence evidence, SavedEvaluation selected)
        {
            if (evidence == null)
                throw new ArgumentNullException("evidence");
            if (selected == null ||
                selected.ArtifactId != evidence.ArtifactId ||
                selected.ArtifactVersion != evidence.ArtifactVersion ||
                selected.EvidenceSha256 != evidence.Sha256)
                throw new ArgumentException("Select a result bound to the admitted account evidence.", "selected");

            return new AccountEvidenceReport(evidence, selected);
        }

        public static AccountRecheckReport Generate(AccountRecheckResult selected)
        {
            if (selected == null)
                throw new ArgumentNullException("selected");
            return new AccountRecheckReport(selected);
        }

        public static PopulationRecheckReport ForPopulationRecheck(PopulationRecheckResult result)
        {
            if (result == null)
                throw new ArgumentNullException("result");
            result.Validity.RequireCurrent();
            return new PopulationRecheckReport(result);
        }

        public static AccountOriginRecheckReport ForOriginRecheck(AccountOriginRecheckResult selected)
        {
            if (selected == null)
                throw new ArgumentNullException("selected");
            return new AccountOriginRecheckReport(selected);
        }
    }

    public sealed class PopulationRecheckReport
    {
        private readonly AccountResult standalone;

        internal PopulationRecheckReport(PopulationRecheckResult result)
        {
            Original = result.Original;
            OriginalRunId = result.OriginalRun;
            OriginalCollectionId = result.OriginalCollection;
            OriginalCollectionVersion = result.OriginalVersion;
            SubjectGuid = result.Subject;
            OriginalOriginSha256 = result.OriginalOriginSha256;
            OriginalFindingId = result.OriginalFindingId;
            OriginalObservationId = result.OriginalObservationId;
            OriginalWindow = result.OriginalWindow;
            Outcome = result.Outcome;
            Reason = result.Reason;
            CheckId = result.CheckId;
            standalone = result.Standalone;
            if (result.Fresh == null)
                return;

            Fresh = Reports.ForDomainScan(result.Fresh);
            FreshRunId = Fresh.Evaluation.Collection.RunId;
            FreshCollectionId = Fresh.Evaluation.Collection.CollectionId;
            FreshCollectionVersion = CollectionExecution.Version;
            FreshEvaluationId = Fresh.Evaluation.EvaluationId;
            if (result.Selected != null)
            {
                FreshObservationId = result.Selected.GetObservationId();
                FreshWindow = result.Selected.GetObservationWindow();
            }
        }

        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public string CheckId { get; private set; }
        public SavedEvaluation Original { get; private set; }
        public Guid OriginalRunId { get; private set; }
        public Guid OriginalCollectionId { get; private set; }
        public int OriginalCollectionVersion { get; private set; }
        public Guid SubjectGuid { get; private set; }
        public string OriginalOriginSha256 { get; private set; }
        public string OriginalFindingId { get; private set; }
        public string OriginalObservationId { get; private set; }
        public ObservationWindow OriginalWindow { get; private set; }
        public DomainReport Fresh { get; private set; }
        public Guid? FreshRunId { get; private set; }
        public Guid? FreshCollectionId { get; private set; }
        public int? FreshCollectionVersion { get; private set; }
        public Guid? FreshEvaluationId { get; private set; }
        public Guid? FreshObservationId { get; private set; }
        public ObservationWindow FreshWindow { get; private set; }

        public AccountResult GetStandaloneObservation()
        {
            return standalone;
        }
    }

    public sealed class AccountOriginRecheckReport
    {
        private readonly FreshAccountObservation standaloneObservation;

        internal AccountOriginRecheckReport(AccountOriginRecheckResult selected)
        {
            Original = selected.Original;
            OriginalOriginSha256 = selected.OriginalOriginSha256;
            Outcome = selected.Outcome;
            Reason = selected.Reason;
            FreshRunId = selected.FreshRunId;
            FreshCollectionId = selected.FreshCollectionId;
            FreshCollectionVersion = selected.FreshCollectionVersion;
            FreshEvaluationId = selected.FreshEvaluationId;
            standaloneObservation = selected.GetStandaloneObservation();
            if (selected.Linked != null)
                Linked = new AccountRecheckReport(selected.Linked);
        }

        public SavedEvaluation Original { get; private set; }
        public string OriginalOriginSha256 { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public Guid? FreshRunId { get; private set; }
        public Guid? FreshCollectionId { get; private set; }
        public int? FreshCollectionVersion { get; private set; }
        public Guid? FreshEvaluationId { get; private set; }
        public AccountRecheckReport Linked { get; private set; }

        public FreshAccountObservation GetStandaloneObservation()
        {
            return standaloneObservation;
        }
    }

    public sealed class AccountEvidenceReport
    {
        internal AccountEvidenceReport(SavedAccountEvidence evidence, SavedEvaluation selected)
        {
            ArtifactId = evidence.ArtifactId;
            ArtifactVersion = evidence.ArtifactVersion;
            EvidenceSha256 = evidence.Sha256;
            EvaluationId = selected.EvaluationId;
            Execution = selected.Execution;
            Coverage = selected.Coverage;
            Outcome = selected.Outcome;
            RuleId = evidence.RuleId;
            DirectoryAuthority = evidence.DirectoryAuthority;
            SourceId = evidence.SourceId;
            ReaderViewId = evidence.ReaderViewId;
            ScopeId = evidence.ScopeId;
            SearchBase = evidence.SearchBase;
            ObjectGuid = evidence.ObjectGuid;
            ObservedAt = evidence.ObservedAt;
            if (Execution == "Recorded" || (Execution == "Reevaluated" && Outcome != "Unknown"))
            {
                Enabled = evidence.Enabled;
                if (evidence.RuleId == "ACCOUNT.PASSWORD_NEVER_EXPIRES")
                    PasswordNeverExpires = evidence.FlagSet;
            }

            if (Execution == "Recorded")
            {
                FactStatus = "Retained";
                Reason = "RecordedDecision";
                Uncertainty = "This is the decision preserved in the saved account evidence.";
                NextSafeObservation = "Explicitly reevaluate only with qualified retained facts and a trusted local rule.";
                if (evidence.IsRecordedNextLogon)
                {
                    NextSafeObservation = "If current state is needed, explicitly request a comparable next-logon observation.";
                    if (Outcome == "Unknown" && Coverage == "Limited")
                        Uncertainty = "The saved decision did not establish next-logon password-change status in the checked scope.";
                }
                else if (Outcome == "Unknown" && Coverage == "Limited")
                    ExplainRecordedEvidenceLimit(evidence, selected.Reason);
            }
            else if (Execution == "UnsupportedImplementation")
            {
                FactStatus = "Unqualified";
                Reason = selected.Reason;
                Uncertainty = "A compatible local rule was unavailable.";
                NextSafeObservation = "Select a compatible trusted local rule before reevaluating.";
            }
            else if (Outcome == "Unknown")
            {
                FactStatus = "Incomplete";
                Reason = selected.Reason;
                Uncertainty = "The retained facts cannot establish a qualified scoped decision.";
                NextSafeObservation = "Obtain the missing account facts with an independently verified reader view and coverage.";
            }
            else
            {
                FactStatus = "QualifiedWithinScope";
                Reason = selected.Reason;
                Uncertainty = Coverage == "Complete"
                    ? "This decision applies at the recorded observation time within the checked scope."
                    : "This decision applies to the observed account. Broader coverage is unverified.";
                NextSafeObservation = "If current state is needed, explicitly request a comparable account observation.";
            }
        }

        private void ExplainRecordedEvidenceLimit(SavedAccountEvidence evidence, string recordedReason)
        {
            if (SavedAccountEvidence.ColdRuleVersion(evidence.RuleId) != evidence.RuleVersion)
            {
                Uncertainty = "A compatible local rule version is unavailable for this saved decision.";
                NextSafeObservation = "Select a compatible trusted local rule before considering explicit reevaluation.";
                return;
            }

            // Explain only recognized causes supported by the retained facts.
            switch (recordedReason)
            {
                case "UserAccountControlMissing":
                case "UserAccountControlInvalid":
                    if (!evidence.Enabled.HasValue && !evidence.FlagSet.HasValue)
                    {
                        Uncertainty = "The saved evidence has no usable account-control fact for the selected account.";
                        NextSafeObservation = "Obtain an independently qualified observation of the selected account setting.";
                    }
                    break;
                case "ReaderViewUnverified":
                    if (!evidence.ReaderViewVerified && evidence.Enabled.HasValue)
                    {
                        Uncertainty = "The saved observation lacks a verified reader view.";
                        NextSafeObservation = "Verify the reader view before obtaining another observation of the selected account.";
                    }
                    break;
                case "PageIncomplete":
                    if (evidence.ReaderViewVerified && !evidence.TerminalCoverageVerified && evidence.Enabled.HasValue)
                    {
                        Uncertainty = "The saved capture did not establish complete coverage of the selected scope.";
                        NextSafeObservation = "Obtain a complete observation of the same scope before drawing an absence conclusion.";
                    }
                    break;
            }
        }

        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string EvidenceSha256 { get; private set; }
        public string EvaluationId { get; private set; }
        public string Execution { get; private set; }
        public string Coverage { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public string RuleId { get; private set; }
        public string DirectoryAuthority { get; private set; }
        public string SourceId { get; private set; }
        public string ReaderViewId { get; private set; }
        public string ScopeId { get; private set; }
        public string SearchBase { get; private set; }
        public Guid ObjectGuid { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }
        public bool? Enabled { get; private set; }
        public bool? PasswordNeverExpires { get; private set; }
        public string FactStatus { get; private set; }
        public string Uncertainty { get; private set; }
        public string NextSafeObservation { get; private set; }
    }

    public sealed class AccountRecheckReport
    {
        internal AccountRecheckReport(AccountRecheckResult selected)
        {
            var original = selected.Selection;
            ArtifactId = original.ArtifactId;
            ArtifactVersion = original.ArtifactVersion;
            OriginalEvidenceSha256 = original.Sha256;
            OriginalEvaluationId = original.EvaluationId;
            OriginalFindingId = original.FindingId;
            OriginalObservationId = original.ObservationId;
            RuleId = selected.RuleId;
            RuleVersion = original.RuleVersion;
            SubjectGuid = original.SubjectGuid;
            OriginalObservedAt = original.ObservedAt;
            OriginalWindow = original.OriginalWindow;
            FreshObservedAt = selected.ObservedAt;
            FreshObservationId = selected.FreshObservationId;
            FreshWindow = selected.FreshWindow;
            RequestedDirectoryAuthority = selected.DirectoryAuthority;
            RequestedSourceId = selected.SourceId;
            RequestedScopeId = selected.ScopeId;
            RequestedSearchBase = selected.SearchBase;
            RequestedSearchScope = selected.SearchScope;
            Outcome = selected.Outcome;
            Reason = selected.Reason;

            bool confirmed = selected.DirectoryAuthority != null &&
                (Outcome == "Persists" || Outcome == "VerifiedAbsentWithinCheckedScope");
            ScopeStatus = confirmed ? "Confirmed" : "Unconfirmed";
            Coverage = confirmed ? "Complete" : "Limited";
            if (confirmed)
            {
                Enabled = selected.ObservedAccount.Enabled;
                PasswordNeverExpires = selected.ObservedAccount.PasswordNeverExpires;
                Uncertainty = "The linked result applies to this account within the checked scope and observation window.";
                NextSafeObservation = "If current state is needed, explicitly request another comparable observation of this account.";
                return;
            }

            Uncertainty = "The fresh evidence does not establish comparable state for this account.";
            switch (Reason)
            {
                case "RecheckClockMovedBackward":
                    NextSafeObservation = "Establish trustworthy observation timing before explicitly rechecking.";
                    break;
                case "RecheckApprovalExpiredDuringCollection":
                case "OriginalApprovalUnavailableBeforeTargetedRead":
                    NextSafeObservation = "Obtain current approval for the original finding before explicitly rechecking.";
                    break;
                case "FreshObservationOutsideDispatch":
                    NextSafeObservation = "Verify when the provider observed this account within the requested read before explicitly rechecking.";
                    break;
                default:
                    NextSafeObservation = "Verify the selected account, directory source, reader visibility and observation timing before explicitly rechecking.";
                    break;
            }
        }

        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string OriginalEvidenceSha256 { get; private set; }
        public string OriginalEvaluationId { get; private set; }
        public string OriginalFindingId { get; private set; }
        public string OriginalObservationId { get; private set; }
        public string RuleId { get; private set; }
        public string RuleVersion { get; private set; }
        public Guid SubjectGuid { get; private set; }
        public DateTimeOffset OriginalObservedAt { get; private set; }
        public ObservationWindow OriginalWindow { get; private set; }
        public DateTimeOffset? FreshObservedAt { get; private set; }
        public string FreshObservationId { get; private set; }
        public ObservationWindow FreshWindow { get; private set; }
        public string RequestedDirectoryAuthority { get; private set; }
        public string RequestedSourceId { get; private set; }
        public string RequestedScopeId { get; private set; }
        public string RequestedSearchBase { get; private set; }
        public string RequestedSearchScope { get; private set; }
        public string ScopeStatus { get; private set; }
        public string Coverage { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public bool? Enabled { get; private set; }
        public bool? PasswordNeverExpires { get; private set; }
        public string Uncertainty { get; private set; }
        public string NextSafeObservation { get; private set; }
    }

    public sealed class ObservationWindow
    {
        public ObservationWindow(DateTimeOffset earliest, DateTimeOffset latest)
        {
            if (earliest == DateTimeOffset.MinValue || earliest > latest)
                throw new ArgumentException("The observation requires ordered, bounded times.");

            Earliest = earliest;
            Latest = latest;
        }

        public DateTimeOffset Earliest { get; private set; }
        public DateTimeOffset Latest { get; private set; }

        internal bool Contains(DateTimeOffset observation)
        {
            return Earliest <= observation && observation <= Latest;
        }
    }

    public sealed class AccountRecheckSelection
    {
        public AccountRecheckSelection(string artifactId, string artifactVersion, string sha256,
            string evaluationId, string findingId, string observationId, string ruleVersion, Guid subjectGuid,
            DateTimeOffset observedAt, ObservationWindow originalWindow, DateTimeOffset validThrough)
        {
            if (!SavedFields.IsText(artifactId) || !SavedFields.IsText(artifactVersion) ||
                !Documents.IsDigest(sha256) || !SavedFields.IsText(evaluationId) || !SavedFields.IsText(findingId) ||
                !SavedFields.IsText(observationId) || !SavedFields.IsText(ruleVersion) || subjectGuid == Guid.Empty)
                throw new ArgumentException("An independently approved original artifact, observation, rule and finding are required.");
            if (originalWindow == null || !originalWindow.Contains(observedAt) || validThrough <= originalWindow.Latest)
                throw new ArgumentException("Approved original observation and retention bounds are required.");

            ArtifactId = artifactId;
            ArtifactVersion = artifactVersion;
            Sha256 = sha256;
            EvaluationId = evaluationId;
            FindingId = findingId;
            ObservationId = observationId;
            RuleVersion = ruleVersion;
            SubjectGuid = subjectGuid;
            ObservedAt = observedAt;
            OriginalWindow = originalWindow;
            ValidThrough = validThrough;
        }

        public string ArtifactId { get; private set; }
        public string ArtifactVersion { get; private set; }
        public string Sha256 { get; private set; }
        public string EvaluationId { get; private set; }
        public string FindingId { get; private set; }
        public string ObservationId { get; private set; }
        public string RuleVersion { get; private set; }
        public Guid SubjectGuid { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }
        public ObservationWindow OriginalWindow { get; private set; }
        public DateTimeOffset ValidThrough { get; private set; }

        internal bool Matches(AccountRecheckSelection other)
        {
            return other != null && ArtifactId == other.ArtifactId && ArtifactVersion == other.ArtifactVersion &&
                StringComparer.OrdinalIgnoreCase.Equals(Sha256, other.Sha256) && EvaluationId == other.EvaluationId &&
                FindingId == other.FindingId && ObservationId == other.ObservationId && RuleVersion == other.RuleVersion &&
                SubjectGuid == other.SubjectGuid && ObservedAt.EqualsExact(other.ObservedAt) &&
                OriginalWindow.Earliest.EqualsExact(other.OriginalWindow.Earliest) &&
                OriginalWindow.Latest.EqualsExact(other.OriginalWindow.Latest) && ValidThrough.EqualsExact(other.ValidThrough);
        }
    }

    public sealed class AccountOriginSelection
    {
        public AccountOriginSelection(AccountRecheckSelection finding, string artifactPath, string originPath,
            string originSha256)
        {
            if (finding == null)
                throw new ArgumentNullException("finding");
            if (!Documents.IsExactLocalPathShape(artifactPath) || !Documents.IsExactLocalPathShape(originPath) ||
                StringComparer.OrdinalIgnoreCase.Equals(artifactPath, originPath) ||
                !StringComparer.Ordinal.Equals(Path.GetDirectoryName(artifactPath), Path.GetDirectoryName(originPath)))
                throw new ArgumentException("Select two different exact files in one approved local directory.");
            if (!Documents.IsDigest(originSha256))
                throw new ArgumentException("An independently approved origin SHA-256 is required.", "originSha256");

            Finding = finding;
            ArtifactPath = artifactPath;
            OriginPath = originPath;
            OriginSha256 = originSha256;
        }

        public AccountRecheckSelection Finding { get; private set; }
        public string ArtifactPath { get; private set; }
        public string OriginPath { get; private set; }
        public string OriginSha256 { get; private set; }

        internal bool Matches(AccountOriginSelection other)
        {
            return other != null && ArtifactPath == other.ArtifactPath && OriginPath == other.OriginPath &&
                StringComparer.OrdinalIgnoreCase.Equals(OriginSha256, other.OriginSha256) && Finding.Matches(other.Finding);
        }
    }

    public sealed class AccountOriginPlan
    {
        internal AccountOriginPlan(AccountRecheckPlan recheck, AccountOriginSelection selection)
        {
            Recheck = recheck;
            Selection = selection;
        }

        internal AccountRecheckPlan Recheck { get; private set; }
        internal AccountOriginSelection Selection { get; private set; }
        public Guid SubjectGuid { get { return Recheck.Selection.SubjectGuid; } }
        public string DirectoryAuthority { get { return Recheck.UserRequest.DirectoryAuthority; } }
        public string SourceId { get { return Recheck.UserRequest.SourceId; } }
        public string ScopeId { get { return Recheck.UserRequest.ScopeId; } }
        public string SearchBase { get { return Recheck.UserRequest.SearchBase; } }
        public string SearchScope { get { return Recheck.UserRequest.SearchScope; } }
        public string PopulationFilter { get { return Recheck.UserRequest.PopulationFilter; } }
        public int PageSize { get { return Recheck.UserRequest.PageSize; } }
    }

    // The grant is local to a controlled read. Revocation applies to all of its outstanding plans.
    public sealed class PopulationApproval
    {
        internal readonly AccountOriginSelection Selection;
        internal readonly string CheckId;
        internal readonly bool Standalone;
        internal readonly PopulationValidity Validity;

        public PopulationApproval(AccountOriginSelection selection, string checkId, bool allowStandalone)
        {
            if (selection == null || !SavedFields.IsText(checkId))
                throw new ArgumentException("Approve the exact original and configured population check.");
            Selection = selection;
            CheckId = checkId;
            Standalone = allowStandalone;
            Validity = new PopulationValidity(selection.Finding);
        }

        public void Revoke()
        {
            Validity.Revoke();
        }

        internal bool Current(DateTimeOffset now)
        {
            return Validity.Current(now);
        }
    }

    // A result can check disclosure authority without retaining paths, keys or the origin bytes.
    internal sealed class PopulationValidity
    {
        private readonly DateTimeOffset after;
        private readonly DateTimeOffset through;
        private int revoked;

        internal PopulationValidity(AccountRecheckSelection selection)
        {
            after = selection.OriginalWindow.Latest;
            through = selection.ValidThrough;
        }

        internal void Revoke()
        {
            System.Threading.Interlocked.Exchange(ref revoked, 1);
        }

        internal bool Current(DateTimeOffset now)
        {
            return now > after && now <= through && System.Threading.Volatile.Read(ref revoked) == 0;
        }

        internal void RequireCurrent()
        {
            if (!Current(DateTimeOffset.UtcNow))
                throw new InvalidOperationException("The population recheck approval has expired or been revoked.");
        }
    }

    public sealed class PopulationRecheckPlan
    {
        internal readonly Plan Population;
        internal readonly DomainCheck Check;
        internal readonly PopulationApproval Approval;

        internal PopulationRecheckPlan(Plan population, PopulationApproval approval)
        {
            if (approval == null)
                throw new ArgumentNullException("approval");
            Check = SelectCheck(population, approval.CheckId);
            Population = population;
            Approval = approval;
        }

        internal static DomainCheck SelectCheck(Plan plan, string checkId)
        {
            if (plan.Domain != null && plan.Domain.OneLevel)
            {
                foreach (var check in plan.Domain.Checks)
                {
                    if (check.CheckId == checkId && check.Rule.IsPasswordNeverExpires && !check.AllowPasswordNeverExpires)
                        return check;
                }
            }
            throw new ArgumentException("Select the approved population and its configured Password never expires check.");
        }

        internal static AccountResult Find(DomainEvaluation evaluation, string checkId, Guid subject)
        {
            foreach (var check in evaluation.Checks)
            {
                if (check.CheckId != checkId)
                    continue;
                foreach (var row in check.Results)
                {
                    // Evaluation has already classified all occurrences of a duplicate as ambiguous.
                    if (row.ObjectGuid == subject)
                        return row;
                }
            }
            return null;
        }

        internal static AccountResult RequireFinding(ScanResult scan, string checkId, Guid subject)
        {
            if (scan == null || scan.Domain == null || subject == Guid.Empty)
                throw new ArgumentException("Select an issued population finding.");
            SelectCheck(scan.Plan, checkId);
            var row = Find(scan.Domain, checkId, subject);
            if (row == null || row.Observation == null || !row.GetFindingId().HasValue ||
                row.Outcome != "Finding" || row.Reason != AccountRule.PasswordNeverExpires.SetReason ||
                row.Eligible != true || row.Enabled != true || row.PasswordNeverExpires != true)
                throw new ArgumentException("Select one observed, in-scope finding for the approved check.");
            return row;
        }
    }

    // Retain the two admitted captures, never their handles or a provider, through worker settlement.
    internal sealed class PopulationPin
    {
        internal readonly OriginAdmission Admission;
        private readonly PopulationApproval authority;

        internal PopulationPin(PopulationApproval authority, OriginAdmission admission)
        {
            this.authority = authority;
            Admission = admission;
        }

        internal void RequireCurrent()
        {
            if (!authority.Current(DateTimeOffset.UtcNow) || !ReferenceEquals(Admission.PinnedOrigin, authority.Selection) ||
                Admission.OriginBytes == null || Admission.Reason != null)
                throw new InvalidOperationException("The population read is no longer authorized.");
        }
    }

    public sealed class PopulationRecheckResult
    {
        internal readonly PopulationValidity Validity;
        internal readonly SavedEvaluation Original;
        internal readonly Guid OriginalRun;
        internal readonly Guid OriginalCollection;
        internal readonly int OriginalVersion;
        internal readonly Guid Subject;
        internal readonly string OriginalOriginSha256;
        internal readonly string OriginalFindingId;
        internal readonly string OriginalObservationId;
        internal readonly ObservationWindow OriginalWindow;
        internal readonly ScanResult Fresh;
        internal readonly AccountResult Selected;
        internal readonly AccountResult Standalone;
        internal readonly string Outcome;
        internal readonly string Reason;
        internal readonly string CheckId;

        internal PopulationRecheckResult(PopulationRecheckPlan plan, OriginAdmission admission,
            ScanResult fresh, TimeSpan maximumAge, bool standalone)
        {
            var original = admission.Original;
            var selection = plan.Approval.Selection.Finding;
            Original = original.Recorded;
            OriginalRun = original.PopulationRun.Value;
            OriginalCollection = original.PopulationCollection.Value;
            OriginalVersion = original.PopulationVersion;
            Subject = selection.SubjectGuid;
            OriginalFindingId = selection.FindingId;
            OriginalObservationId = selection.ObservationId;
            Validity = plan.Approval.Validity;
            CheckId = plan.Check.CheckId;
            Outcome = "Incomplete";
            if (admission.Reason != null)
            {
                Reason = admission.Reason;
                return;
            }

            Validity.RequireCurrent();
            OriginalWindow = selection.OriginalWindow;
            OriginalOriginSha256 = admission.PinnedOrigin.OriginSha256;
            Fresh = fresh;
            var evaluation = fresh.Domain;
            var collection = evaluation.Collection;
            Selected = PopulationRecheckPlan.Find(evaluation, CheckId, selection.SubjectGuid);
            if (Selected == null)
            {
                Reason = collection.TerminalPage ? "SubjectNotObserved" : collection.Reason ?? "PageIncomplete";
                return;
            }
            if (Selected.Observation == null || Selected.Eligible != true || Selected.Enabled != true ||
                !Selected.PasswordNeverExpires.HasValue)
            {
                Reason = Selected.Reason;
                return;
            }

            var now = DateTimeOffset.UtcNow;
            var observation = Selected.Observation;
            var window = observation.Window;
            bool timely = observation.WithinDispatch && window.Latest <= now && now - window.Earliest <= maximumAge;
            bool current = plan.Approval.Current(now);
            if (standalone && current && timely && observation.ViewEpoch != null)
                Standalone = Selected;
            if (!current || !timely || observation.ViewEpoch != admission.ViewEpoch ||
                window.Earliest <= OriginalWindow.Latest || observation.Id.ToString("D") == OriginalObservationId ||
                OriginalRun == collection.RunId || OriginalCollection == collection.CollectionId)
            {
                Reason = "FreshObservationNotComparable";
                return;
            }

            Outcome = Selected.PasswordNeverExpires.Value ? "Persists" : "VerifiedAbsentWithinCheckedScope";
            Reason = Selected.Reason;
        }
    }


    internal sealed class OriginAdmission
    {
        internal readonly byte[] OriginBytes;
        internal readonly string ViewEpoch;

        internal OriginAdmission(SavedAccountEvidence original, string reason, AccountOriginSelection pinnedOrigin = null,
            byte[] originBytes = null, string viewEpoch = null)
        {
            Original = original;
            Reason = reason;
            PinnedOrigin = pinnedOrigin;
            OriginBytes = originBytes;
            ViewEpoch = viewEpoch;
        }

        internal SavedAccountEvidence Original { get; private set; }
        internal string Reason { get; private set; }
        internal AccountOriginSelection PinnedOrigin { get; private set; }
    }

    public sealed class AccountOriginRecheckResult
    {
        internal AccountOriginRecheckResult(OriginAdmission admission, AccountRecheckResult linked, string reason = null)
        {
            Original = admission.Original.Recorded;
            Linked = linked;
            Outcome = linked == null ? "Incomplete" : linked.Outcome;
            Reason = linked == null ? reason ?? admission.Reason : linked.Reason;
            if (admission.PinnedOrigin != null)
                OriginalOriginSha256 = admission.PinnedOrigin.OriginSha256;
            if (linked != null && linked.Collection != null)
            {
                FreshRunId = linked.Collection.RunId;
                FreshCollectionId = linked.Collection.Id;
                FreshCollectionVersion = CollectionExecution.Version;
                FreshEvaluationId = linked.EvaluationId;
            }
        }

        public SavedEvaluation Original { get; private set; }
        public string OriginalOriginSha256 { get; private set; }
        public AccountRecheckResult Linked { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public Guid? FreshRunId { get; private set; }
        public Guid? FreshCollectionId { get; private set; }
        public int? FreshCollectionVersion { get; private set; }
        public Guid? FreshEvaluationId { get; private set; }

        public FreshAccountObservation GetStandaloneObservation()
        {
            return Linked == null ? null : Linked.StandaloneObservation;
        }
    }

    public sealed class DecisiveAccountObservation
    {
        public DecisiveAccountObservation(DirectoryRequest request, string observationId,
            string readerViewId, ObservationWindow window)
        {
            if (request == null || !SavedFields.IsText(observationId) ||
                !SavedFields.IsText(readerViewId) || window == null)
                throw new ArgumentException("The provider observation requires a request, identity, reader view and time bounds.");

            Request = request;
            ObservationId = observationId;
            ReaderViewId = readerViewId;
            Window = window;
        }

        public DecisiveAccountObservation(DirectoryRequest request, Guid observationId,
            string readerViewId, ObservationWindow window, Guid subjectGuid)
            : this(request, observationId.ToString("D"), readerViewId, window)
        {
            if (observationId == Guid.Empty || subjectGuid == Guid.Empty)
                throw new ArgumentException("Original evidence requires opaque observation and subject identifiers.");

            SubjectGuid = subjectGuid;
        }

        internal DirectoryRequest Request { get; private set; }
        internal Guid? SubjectGuid { get; private set; }
        public string ObservationId { get; private set; }
        public string ReaderViewId { get; private set; }
        public ObservationWindow Window { get; private set; }

        internal QualifiedAccountObservation QualifyOriginal(DirectoryRequest dispatch, Guid subjectGuid,
            DateTimeOffset observedAt, DateTimeOffset startedAt, DateTimeOffset completedAt)
        {
            if (!ReferenceEquals(Request, dispatch) || SubjectGuid != subjectGuid ||
                ReaderViewId != dispatch.ReaderViewId || startedAt == DateTimeOffset.MinValue ||
                !Window.Contains(observedAt) || Window.Earliest < startedAt || Window.Latest > completedAt)
                return null;

            return new QualifiedAccountObservation(subjectGuid, ObservationId, Window);
        }
    }

    internal sealed class QualifiedAccountObservation
    {
        internal QualifiedAccountObservation(Guid subjectGuid, string observationId, ObservationWindow window)
        {
            SubjectGuid = subjectGuid;
            ObservationId = observationId;
            Window = window;
        }

        internal Guid SubjectGuid { get; private set; }
        internal string ObservationId { get; private set; }
        internal ObservationWindow Window { get; private set; }
    }

    public sealed class AccountRecheckPlan
    {
        internal AccountRecheckPlan(Plan collectionPlan, AccountRecheckSelection selection)
        {
            CollectionPlan = collectionPlan;
            Selection = selection;
        }

        internal Plan CollectionPlan { get; private set; }
        public AccountRecheckSelection Selection { get; private set; }
        public DirectoryRequest IdentityRequest { get { return CollectionPlan.IdentityRequest; } }
        public DirectoryRequest UserRequest { get { return CollectionPlan.UserRequest; } }
    }

    public sealed class AccountRecheckResult
    {
        private AccountRecheckResult(AccountRecheckPlan plan, ScanResult scan, string outcome,
            string reason, DecisiveAccountObservation observation = null, FreshAccountObservation standalone = null)
        {
            Selection = plan.Selection;
            ObservedAccount = scan.Results[0];
            Outcome = outcome;
            Reason = reason;
            ObservedAt = scan.ObservedAt;
            FreshObservationId = observation == null ? null : observation.ObservationId;
            FreshWindow = observation == null ? null : observation.Window;
            Collection = scan.Collection;
            EvaluationId = scan.EvaluationId;
            StandaloneObservation = standalone;

            // Retain only the reportable scope of the bound scan, never its reader or request.
            if (ReferenceEquals(plan.CollectionPlan.Owner, scan.Plan.Owner) &&
                ReferenceEquals(plan.CollectionPlan.Profile, scan.Plan.Profile) &&
                scan.Plan.SubjectGuid == plan.Selection.SubjectGuid)
            {
                var request = scan.Plan.UserRequest;
                RuleId = scan.Plan.Profile.RuleId;
                DirectoryAuthority = request.DirectoryAuthority;
                SourceId = request.SourceId;
                ScopeId = request.ScopeId;
                SearchBase = request.SearchBase;
                SearchScope = request.SearchScope;
            }
        }

        public AccountRecheckSelection Selection { get; private set; }
        public AccountResult ObservedAccount { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }
        public string FreshObservationId { get; private set; }
        public ObservationWindow FreshWindow { get; private set; }

        internal string RuleId { get; private set; }
        internal string DirectoryAuthority { get; private set; }
        internal string SourceId { get; private set; }
        internal string ScopeId { get; private set; }
        internal string SearchBase { get; private set; }
        internal string SearchScope { get; private set; }
        internal CollectionExecution Collection { get; private set; }
        internal Guid EvaluationId { get; private set; }
        internal FreshAccountObservation StandaloneObservation { get; private set; }

        internal static AccountRecheckResult FromObservation(AccountRecheckPlan approved, DirectoryRequest actualRequest,
            UserPage page, ScanResult scan, DateTimeOffset startedAt, DateTimeOffset completedAt,
            TimeSpan maximumEvidenceAge, bool includeStandaloneObservation)
        {
            var account = scan.Results[0];
            var collection = scan.Collection;
            var observation = collection != null && scan.Status == "Complete" &&
                account.Enabled == true && account.PasswordNeverExpires.HasValue
                ? FindBoundObservation(approved, actualRequest, page, true)
                : null;
            bool userClockMovedBackward = collection != null && collection.UserReadStartedAt.HasValue &&
                (collection.UserReadStartedAt.Value < startedAt ||
                 collection.UserReadCompletedAt.Value < collection.UserReadStartedAt.Value ||
                 completedAt < collection.UserReadCompletedAt.Value);
            if (collection != null && collection.ReadRefusal != null)
                return new AccountRecheckResult(approved, scan, "Incomplete", collection.ReadRefusal);
            if (completedAt < startedAt || userClockMovedBackward)
                return new AccountRecheckResult(approved, scan, "Incomplete", "RecheckClockMovedBackward", observation);
            if (completedAt > approved.Selection.ValidThrough)
                return new AccountRecheckResult(approved, scan, "Incomplete", "RecheckApprovalExpiredDuringCollection", observation);
            var standalone = includeStandaloneObservation
                ? QualifyStandalone(approved, actualRequest, page, scan, completedAt, maximumEvidenceAge)
                : null;
            if (scan.Status != "Complete" && account.Outcome != "Unknown")
                return new AccountRecheckResult(approved, scan, "Incomplete", "FreshCoverageUnverified");
            if (scan.Status != "Complete" || account.Enabled != true || !account.PasswordNeverExpires.HasValue)
                return new AccountRecheckResult(approved, scan, "Incomplete", account.Reason, standalone: standalone);

            if (collection == null)
                observation = FindBoundObservation(approved, actualRequest, page, false);
            if (observation == null)
                return new AccountRecheckResult(approved, scan, "Incomplete", "FreshObservationUnverified");

            var window = observation.Window;
            if (window.Earliest <= approved.Selection.OriginalWindow.Latest || window.Latest > completedAt ||
                completedAt - window.Earliest > maximumEvidenceAge || !window.Contains(page.ObservedAt))
                return new AccountRecheckResult(approved, scan, "Incomplete", "FreshObservationNotComparable", observation);
            if (collection != null && (!collection.UserReadStartedAt.HasValue || !collection.UserReadCompletedAt.HasValue ||
                window.Earliest < collection.UserReadStartedAt.Value || window.Latest > collection.UserReadCompletedAt.Value))
                return new AccountRecheckResult(approved, scan, "Incomplete", "FreshObservationOutsideDispatch", observation);

            return new AccountRecheckResult(approved, scan,
                account.PasswordNeverExpires.Value ? "Persists" : "VerifiedAbsentWithinCheckedScope",
                account.Reason, observation, standalone);
        }

        private static FreshAccountObservation QualifyStandalone(AccountRecheckPlan approved, DirectoryRequest request,
            UserPage page, ScanResult scan, DateTimeOffset completedAt, TimeSpan maximumEvidenceAge)
        {
            var account = scan.Results[0];
            var collection = scan.Collection;
            if (collection == null || scan.Status != "Complete" || account.Eligible != true ||
                account.ObjectGuid != approved.Selection.SubjectGuid || !account.Enabled.HasValue ||
                !account.PasswordNeverExpires.HasValue)
                return null;

            var observation = FindBoundObservation(approved, request, page, true);
            if (observation == null || !collection.UserReadStartedAt.HasValue || !collection.UserReadCompletedAt.HasValue ||
                observation.Window.Earliest < collection.UserReadStartedAt.Value ||
                observation.Window.Latest > collection.UserReadCompletedAt.Value ||
                completedAt - observation.Window.Earliest > maximumEvidenceAge ||
                !observation.Window.Contains(page.ObservedAt))
                return null;

            return new FreshAccountObservation(request, observation, scan);
        }

        private static DecisiveAccountObservation FindBoundObservation(AccountRecheckPlan approved,
            DirectoryRequest actualRequest, UserPage page, bool requireBoundSubject)
        {
            var observation = page == null ? null : page.DecisiveObservation;
            if (observation == null || !ReferenceEquals(actualRequest, observation.Request) ||
                observation.ObservationId == approved.Selection.ObservationId ||
                observation.ReaderViewId != actualRequest.ReaderViewId)
                return null;

            // A legacy receipt can omit its subject, but an explicit subject must always match.
            if ((requireBoundSubject || observation.SubjectGuid.HasValue) &&
                observation.SubjectGuid != approved.Selection.SubjectGuid)
                return null;
            if (!requireBoundSubject && !observation.Window.Contains(page.ObservedAt))
                return null;

            return observation;
        }
    }

    public sealed class FreshAccountObservation
    {
        internal FreshAccountObservation(DirectoryRequest request, DecisiveAccountObservation observation, ScanResult scan)
        {
            var account = scan.Results[0];
            SubjectGuid = account.ObjectGuid.Value;
            Outcome = account.Outcome;
            Reason = account.Reason;
            Enabled = account.Enabled.Value;
            PasswordNeverExpires = account.PasswordNeverExpires.Value;
            ObservedAt = scan.ObservedAt.Value;
            ObservationId = observation.ObservationId;
            Window = observation.Window;
            RuleId = scan.Plan.Profile.RuleId;
            DirectoryAuthority = request.DirectoryAuthority;
            SourceId = request.SourceId;
            ScopeId = request.ScopeId;
            RunId = scan.Collection.RunId;
            CollectionId = scan.Collection.Id;
            CollectionVersion = CollectionExecution.Version;
            EvaluationId = scan.EvaluationId;
        }

        public Guid SubjectGuid { get; private set; }
        public string Outcome { get; private set; }
        public string Reason { get; private set; }
        public bool Enabled { get; private set; }
        public bool PasswordNeverExpires { get; private set; }
        public DateTimeOffset ObservedAt { get; private set; }
        public string ObservationId { get; private set; }
        public ObservationWindow Window { get; private set; }
        public string RuleId { get; private set; }
        public string DirectoryAuthority { get; private set; }
        public string SourceId { get; private set; }
        public string ScopeId { get; private set; }
        public Guid RunId { get; private set; }
        public Guid CollectionId { get; private set; }
        public int CollectionVersion { get; private set; }
        public Guid EvaluationId { get; private set; }
    }
}
