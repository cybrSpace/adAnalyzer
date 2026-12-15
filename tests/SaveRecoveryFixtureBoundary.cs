using System;
using System.IO;
using System.Text;
using System.Threading;

namespace ADAnalyzer.Assessment
{
    // This helper is compiled only in the fixture package copy.
    public static class SaveRecoveryFixtureBoundary
    {
        public static PreparedAccountEvidence ReadSeed(byte[] bytes, string approvalDigest)
        {
            var fields = SavedFields.Parse(bytes);
            fields.RequireNumber("schemaVersion", "1");
            string id = fields.ReadText("artifactId");
            string version = fields.ReadText("artifactVersion");
            Guid evaluation = fields.ReadGuid("recordedEvaluationId");
            Guid subject = fields.ReadGuid("subjectGuid");
            return new PreparedAccountEvidence(id, version, approvalDigest, bytes, evaluation, subject);
        }

        internal static void Pause(string transition, CheckpointDirectory directory, CheckpointReceipt admission,
            string stageName, string fileIdentity)
        {
            if (transition != Environment.GetEnvironmentVariable("ADANALYZER_SAVE_FIXTURE_GATE"))
                return;

            string fixture = Environment.GetEnvironmentVariable("ADANALYZER_SAVE_FIXTURE_COORDINATION");
            if (string.IsNullOrEmpty(fixture) || !System.IO.Directory.Exists(fixture))
                throw new InvalidOperationException("The fixture requires its disposable coordination directory.");
            directory.RequireOwner();
            string witness = Path.Combine(fixture, "transition.ready");
            string stage = witness + ".stage";
            File.WriteAllText(stage, string.Join("|", transition, admission.RequestId.ToString("D"),
                admission.RunId.ToString("D"), stageName, fileIdentity), new UTF8Encoding(false, true));
            File.Move(stage, witness);

            string gate = Path.Combine(fixture, "transition.release");
            var watch = System.Diagnostics.Stopwatch.StartNew();
            while (!File.Exists(gate))
            {
                if (watch.Elapsed > TimeSpan.FromSeconds(130))
                    throw new TimeoutException("The fixture parent neither released nor terminated its held writer.");
                Thread.Sleep(25);
            }
        }

        public static string CreateCompetingFile(string root, string leaf, byte[] bytes)
        {
            using (var directory = new CheckpointProfile(root).Open())
            using (var output = directory.OpenChild(leaf, FileMode.CreateNew, FileAccess.Write))
            {
                output.Write(bytes, 0, bytes.Length);
                output.Flush(true);
                return directory.GetProtectedChildIdentity(output, leaf);
            }
        }

        public static string ReadFileIdentity(string root, string leaf)
        {
            using (var directory = new CheckpointProfile(root).Open())
            using (var input = directory.OpenChild(leaf, FileMode.Open, FileAccess.Read))
                return directory.GetProtectedChildIdentity(input, leaf);
        }
    }
}
