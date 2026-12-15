using System;
using System.Collections;
using System.IO;
using System.Linq;

namespace ADAnalyzer.Assessment
{
    // Scratch harness for the existing file primitive. Never include this type in package sources.
    public static class ProtectedSavePrimitiveProbe
    {
        private const string NamingContext = "DC=save,DC=fixture,DC=invalid";
        private const string Server = "dc.save.fixture.invalid";
        private const string Reader = "reader@save.fixture.invalid";
        private static readonly Guid Subject = new Guid("b6c4d7e2-5e0a-4810-9d08-de6488ab322f");
        private static readonly DateTimeOffset Observed = new DateTimeOffset(2026, 12, 14, 1, 0, 0, TimeSpan.Zero);

        public static PreparedAccountEvidence PrepareSynthetic(out PreparedAccountOrigin protectedOrigin)
        {
            var profile = new Profile(new Hashtable
            {
                { "ProfileId", "save-fixture" },
                { "CheckId", "save-fixture-flag" },
                { "DirectoryAuthority", "save.fixture.invalid" },
                { "NamingContext", NamingContext },
                { "SourceId", "save-fixture-source" },
                { "Server", Server },
                { "ReaderViewId", "save-fixture-view" },
                { "ReaderIdentity", Reader },
                { "ScopeId", "save-fixture-scope" },
                { "SearchBase", "OU=Approved," + NamingContext }
            });
            int identityReads = 0;
            int subjectReads = 0;
            int clocks = 0;
            var analyzer = new Analyzer(profile, supplied => supplied as string,
                (request, credential) =>
                {
                    if (!Equals(credential, Reader) || request.Server != Server ||
                        request.Operation != "ReadBoundDirectoryIdentity" || ++identityReads != 1)
                        throw new InvalidOperationException("The original attempted an unexpected synthetic identity read.");
                    return new DirectoryIdentity(Server, NamingContext, true);
                },
                (request, credential) =>
                {
                    if (!Equals(credential, Reader) || request.Server != Server ||
                        request.Operation != "ReadScopedUserPage" || ++subjectReads != 1)
                        throw new InvalidOperationException("The original attempted an unexpected synthetic subject read.");
                    var observation = new DecisiveAccountObservation(request,
                        new Guid("34abc2dd-ef66-4dee-8ce7-e94d6381ef11"), "save-fixture-view",
                        new ObservationWindow(Observed, Observed), Subject);
                    var user = new UserRecord(Subject, "CN=Original,OU=Approved," + NamingContext,
                        new[] { "top", "person", "organizationalPerson", "user" }, "person", 66048);
                    return new UserPage(new[] { user }, true, true, true, Observed, null, observation);
                },
                () => ++clocks == 1 ? Observed.AddTicks(-1) : Observed.AddTicks(1));
            var plan = analyzer.Assessment.PlanForOriginal(Subject);
            if (identityReads != 0 || subjectReads != 0)
                throw new InvalidOperationException("Planning unexpectedly acquired fixture evidence.");
            var result = analyzer.Assessment.Scan(plan, Reader);
            if (identityReads != 1 || subjectReads != 1 || result.Results.Count != 1 ||
                result.Results[0].Outcome != "Finding" || result.Results[0].Reason != "PasswordNeverExpiresSet")
                throw new InvalidOperationException("The original was not issued from the expected independent fixture facts.");
            var artifact = Documents.Prepare(result, Subject, "save-probe-artifact", "fixture-v1");
            protectedOrigin = Documents.PrepareOrigin(result, artifact);
            return artifact;
        }

        public static bool TryCreate(CheckpointProfile profile, string stageName, string destination,
            byte[] frozenBytes, Action afterStage)
        {
            using (var directory = profile.Open())
            using (var stage = directory.OpenChild(stageName, FileMode.CreateNew, FileAccess.ReadWrite))
            {
                stage.Write(frozenBytes, 0, frozenBytes.Length);
                stage.Flush(true);
                stage.Position = 0;
                var observed = new byte[frozenBytes.Length];
                int position = 0;
                while (position < observed.Length)
                {
                    int count = stage.Read(observed, position, observed.Length - position);
                    if (count == 0)
                        throw new EndOfStreamException("Unexpected incomplete staged bytes.");
                    position += count;
                }
                if (!observed.SequenceEqual(frozenBytes) || stage.ReadByte() != -1)
                    throw new IOException("The prepared stage did not preserve its selected bytes.");

                afterStage();
                if (directory.CommitChild(stage, destination))
                    return true;
                directory.DiscardChild(stage);
                return false;
            }
        }
    }
}
