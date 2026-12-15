using System;
using System.IO;

namespace ADAnalyzer.Assessment
{
    // Retains a normalized result and its evidence identity across restart.
    public sealed class CheckpointWorkReceipt
    {
        public int Index { get; private set; }
        public Guid AttemptId { get; private set; }
        public Guid SubjectGuid { get; private set; }
        public DateTimeOffset? ObservedAt { get; private set; }
        public string Coverage { get; private set; }
        public bool ReaderViewVerified { get; private set; }
        public bool TerminalPage { get; private set; }
        public Guid CaptureId { get; private set; }
        public Guid EvaluationId { get; private set; }
        public AccountResult Result { get; private set; }

        private CheckpointWorkReceipt(int index, Guid attemptId, Guid subjectGuid,
            DateTimeOffset? observedAt, string coverage, bool readerViewVerified, bool terminalPage,
            Guid captureId, Guid evaluationId, AccountResult result)
        {
            Index = index;
            AttemptId = attemptId;
            SubjectGuid = subjectGuid;
            ObservedAt = observedAt;
            Coverage = coverage;
            ReaderViewVerified = readerViewVerified;
            TerminalPage = terminalPage;
            CaptureId = captureId;
            EvaluationId = evaluationId;
            Result = result;
        }

        internal static CheckpointWorkReceipt Capture(CheckpointScanPlan plan, int index,
            Guid attemptId, ScanResult scan)
        {
            var expected = plan.Subject(index);
            if (scan == null || !scan.Plan.AuthorizedRead || scan.Plan.SubjectGuid != expected.SubjectGuid ||
                !expected.Profile.Matches(scan.Plan.Profile) || scan.Results.Count != 1)
                throw new InvalidOperationException("The returned result does not match the pending checkpoint subject.");

            return new CheckpointWorkReceipt(index, attemptId, expected.SubjectGuid.Value, scan.ObservedAt,
                scan.Status, scan.ReaderViewVerified, scan.TerminalPage, scan.CaptureId, scan.EvaluationId,
                scan.Results[0]);
        }

        internal bool Matches(CheckpointWorkReceipt other)
        {
            return other != null && Index == other.Index && AttemptId == other.AttemptId &&
                SubjectGuid == other.SubjectGuid && ObservedAt == other.ObservedAt &&
                Coverage == other.Coverage && ReaderViewVerified == other.ReaderViewVerified &&
                TerminalPage == other.TerminalPage && CaptureId == other.CaptureId &&
                EvaluationId == other.EvaluationId && Result.Outcome == other.Result.Outcome &&
                Result.Reason == other.Result.Reason && Result.ObjectGuid == other.Result.ObjectGuid &&
                Result.Enabled == other.Result.Enabled && Result.Eligible == other.Result.Eligible;
        }

        internal void Write(BinaryWriter output)
        {
            output.Write(Index);
            output.Write(AttemptId.ToByteArray());
            output.Write(SubjectGuid.ToByteArray());
            output.Write(ObservedAt.HasValue ? ObservedAt.Value.UtcTicks : 0);
            output.Write(Coverage);
            output.Write(ReaderViewVerified);
            output.Write(TerminalPage);
            output.Write(CaptureId.ToByteArray());
            output.Write(EvaluationId.ToByteArray());
            output.Write(Result.Outcome);
            output.Write(Result.Reason);
            output.Write((Result.ObjectGuid ?? Guid.Empty).ToByteArray());
            output.Write(Result.Enabled.HasValue ? Result.Enabled.Value ? (byte)2 : (byte)1 : (byte)0);
            output.Write(Result.Eligible.HasValue ? Result.Eligible.Value ? (byte)2 : (byte)1 : (byte)0);
        }

        internal static CheckpointWorkReceipt Read(BinaryReader input, CheckpointScanPlan plan, int index)
        {
            if (input.ReadInt32() != index)
                throw new InvalidDataException("The checkpoint work receipt has an unexpected position.");
            var attemptId = new Guid(input.ReadBytes(16));
            var subjectGuid = new Guid(input.ReadBytes(16));
            long ticks = input.ReadInt64();
            string coverage = input.ReadString();
            bool verified = input.ReadBoolean();
            bool terminal = input.ReadBoolean();
            var captureId = new Guid(input.ReadBytes(16));
            var evaluationId = new Guid(input.ReadBytes(16));
            string outcome = input.ReadString();
            string reason = input.ReadString();
            var observedGuid = new Guid(input.ReadBytes(16));
            byte enabled = input.ReadByte();
            byte eligible = input.ReadByte();
            if (attemptId == Guid.Empty || subjectGuid != plan.Subject(index).SubjectGuid ||
                (observedGuid != Guid.Empty && observedGuid != subjectGuid) ||
                ticks < 0 || ticks > DateTimeOffset.MaxValue.UtcTicks || enabled > 2 || eligible > 2 ||
                (coverage != "Limited" && coverage != "Complete") ||
                (outcome != "Unknown" && outcome != "Finding" && outcome != "ScopedNonfinding" && outcome != "NotApplicable") ||
                (coverage == "Complete" && (!verified || !terminal || outcome == "Unknown")) ||
                ((outcome == "Finding" || outcome == "ScopedNonfinding") &&
                    (!verified || ticks == 0 || observedGuid == Guid.Empty || enabled == 0 ||
                        captureId == Guid.Empty || evaluationId == Guid.Empty)) ||
                string.IsNullOrEmpty(reason) || reason.Length > 128)
                throw new InvalidDataException("The checkpoint work receipt could not be qualified.");
            var result = new AccountResult(outcome, reason,
                observedGuid == Guid.Empty ? (Guid?)null : observedGuid, enabled == 0 ? (bool?)null : enabled == 2,
                eligible: eligible == 0 ? (bool?)null : eligible == 2);
            return new CheckpointWorkReceipt(index, attemptId, subjectGuid,
                ticks == 0 ? (DateTimeOffset?)null : new DateTimeOffset(ticks, TimeSpan.Zero),
                coverage, verified, terminal, captureId, evaluationId, result);
        }
    }
}
