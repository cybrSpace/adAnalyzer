using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using Microsoft.Win32.SafeHandles;
using System.Collections;
using System.Management.Automation;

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

        public static OpenedAccountEvidence Open(FileStream input, string sourcePath, string sha256,
            string artifactId, string artifactVersion)
        {
            return new OpenedAccountEvidence(Read(input, sourcePath, sha256, artifactId, artifactVersion), null);
        }

        public static OpenedAccountEvidence Open(FileStream input, string sourcePath, string sha256,
            string artifactId, string artifactVersion, Profile approvedProfile, string approvedRuleVersion,
            Guid approvedSubject, DateTimeOffset approvedObservation, bool approvedReaderView,
            bool approvedTerminalCoverage)
        {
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
            DateTimeOffset approvedObservation, bool approvedReaderView, bool approvedTerminalCoverage)
        {
            string localRuleVersion = ColdRuleVersion(RuleId);
            if (localRuleVersion == null || RuleVersion != localRuleVersion || approvedRuleVersion != localRuleVersion)
                return new SavedEvaluation(this, null, "UnsupportedImplementation", "Unknown",
                    "CompatibleAccountRuleUnavailable", "Limited");

            // An admitted file authorizes viewing the record. A separately qualified context authorizes reevaluation.
            bool disabledState = RuleId == DisabledStateRule;
            if (!MatchesApproval(approvedProfile, approvedSubject, approvedObservation) ||
                (disabledState && approvedProfile.SubjectGuid != ObjectGuid) || !approvedReaderView || !readerViewVerified)
                return NewEvaluation("Unknown", "IndependentDecisionProvenanceUnavailable", "Limited");
            if (eligible != true)
                return NewEvaluation("Unknown", "SubjectEligibilityUnverified", "Limited");
            if (!enabled.HasValue || (disabledState ? flagSet.HasValue : !flagSet.HasValue))
                return NewEvaluation("Unknown", "DecisiveAccountFactUnavailable", "Limited");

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
            DateTimeOffset approvedCandidateObservation, bool bothReaderViewsQualified,
            bool bothTerminalCoveragesQualified)
        {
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
            if (!bothReaderViewsQualified || !readerViewVerified || !candidate.readerViewVerified)
                return new AccountEvidenceComparison(this, candidate, "Limited", "ReaderViewUnverified");
            if (!bothTerminalCoveragesQualified || !terminalCoverageVerified || !candidate.terminalCoverageVerified)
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
            bool bothReaderViewsQualified, bool bothTerminalCoveragesQualified)
        {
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
}
