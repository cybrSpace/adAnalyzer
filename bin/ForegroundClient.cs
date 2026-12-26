using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ADAnalyzer.Assessment
{
    internal enum CoordinatorPhase : byte
    {
        Unknown, Denied, Busy, Conflict, Unavailable, Preparing, Collecting,
        Evaluating, Settling, Cancelling, Unresolved, Completed, Cancelled, Failed
    }

    public sealed partial class CoordinatorProgress
    {
        internal const int FrameLength = 7;
        internal CoordinatorPhase State { get; private set; }
        public string Phase { get { return State.ToString(); } }
        public int? DirectoryReadAttempts { get; private set; }
        public bool CancellationRequested { get; private set; }
        public bool ResultAvailable { get; private set; }
        // Only detailed observations of the live operation carry an independent cleanup state.
        private enum Cleanup : byte { Unknown, NotStarted, Running, Pending, Complete }
        private const int ReadOutstandingBit = 32;
        // A managed page or roster read is not a directory call.
        private const int CatalogReadBit = 64;
        private bool catalogRead;
        private Cleanup cleanup;
        public bool? ReadOutstanding { get; private set; }
        public string CleanupState { get { return cleanup == Cleanup.Unknown ? null : cleanup.ToString(); } }
        public bool Settled
        {
            get
            {
                return State == CoordinatorPhase.Completed || State == CoordinatorPhase.Cancelled ||
                    State == CoordinatorPhase.Failed;
            }
        }

        internal CoordinatorProgress(CoordinatorPhase phase, int? attempts = 0,
            bool cancelled = false, bool resultAvailable = false)
        {
            State = phase;
            DirectoryReadAttempts = attempts;
            CancellationRequested = cancelled;
            ResultAvailable = resultAvailable;
        }

        internal byte[] ToFrame(bool includeCleanup = false)
        {
            var frame = new byte[FrameLength];
            frame[0] = 1;
            frame[1] = (byte)State;
            frame[2] = (byte)((CancellationRequested ? 1 : 0) | (ResultAvailable ? 2 : 0));
            // Old clients and persisted receipts use the original seven bytes without the extension.
            if (includeCleanup)
            {
                frame[2] |= (byte)((int)cleanup << 2);
                if (ReadOutstanding == true)
                    frame[2] |= ReadOutstandingBit;
                if (catalogRead)
                    frame[2] |= CatalogReadBit;
            }
            Buffer.BlockCopy(BitConverter.GetBytes(DirectoryReadAttempts ?? -1), 0, frame, 3, 4);
            return frame;
        }

        internal static CoordinatorProgress FromFrame(byte[] frame, bool includeCleanup = false)
        {
            if (frame.Length != FrameLength || frame[0] != 1 || frame[1] > (byte)CoordinatorPhase.Failed)
                throw new InvalidDataException("The coordinator progress frame is invalid.");
            var phase = (CoordinatorPhase)frame[1];
            int attempts = BitConverter.ToInt32(frame, 3);
            if (attempts < 0 && (attempts != -1 || phase != CoordinatorPhase.Unresolved))
                throw new InvalidDataException("The coordinator progress attempt count is invalid.");
            bool outstanding = (frame[2] & ReadOutstandingBit) != 0;
            bool catalog = (frame[2] & CatalogReadBit) != 0;
            var state = (Cleanup)((frame[2] & ~(ReadOutstandingBit | CatalogReadBit)) >> 2);
            if (catalog && (!includeCleanup || attempts != 0 || state != Cleanup.NotStarted ||
                (!outstanding && phase != CoordinatorPhase.Collecting) || (frame[2] & 2) != 0))
                throw new InvalidDataException("The catalog read state is invalid.");
            if (outstanding && (state != Cleanup.NotStarted || (!catalog && attempts < 1) || (frame[2] & 2) != 0 ||
                (phase != CoordinatorPhase.Collecting && phase != CoordinatorPhase.Cancelling &&
                 phase != CoordinatorPhase.Unresolved)))
                throw new InvalidDataException("The coordinator read state is invalid.");
            bool cancelled = (frame[2] & 1) != 0;
            bool available = (frame[2] & 2) != 0;
            if (state != Cleanup.Unknown)
            {
                if (!includeCleanup || attempts < 0 || state > Cleanup.Complete || (cancelled && available))
                    throw new InvalidDataException("The coordinator progress frame is invalid.");

                // A journal fault can hide any live phase, without changing the worker snapshot.
                if (phase != CoordinatorPhase.Unresolved)
                {
                    bool cancelling = phase == CoordinatorPhase.Cancelling;
                    bool cleaning = phase == CoordinatorPhase.Settling;
                    if (phase < CoordinatorPhase.Preparing || phase > CoordinatorPhase.Cancelling ||
                        (phase == CoordinatorPhase.Preparing && attempts != 0) ||
                        (phase == CoordinatorPhase.Collecting && attempts == 0 && !catalog) ||
                        cancelling != cancelled || state > Cleanup.Running ||
                        (cleaning && state != Cleanup.Running) ||
                        (!cleaning && !cancelling && state != Cleanup.NotStarted))
                        throw new InvalidDataException("The coordinator cleanup state is invalid.");
                }
            }
            return new CoordinatorProgress(phase, attempts < 0 ? (int?)null : attempts, cancelled, available)
            {
                cleanup = state,
                catalogRead = catalog,
                ReadOutstanding = state == Cleanup.Unknown ? (bool?)null : outstanding
            };
        }
    }

    public static class ForegroundPilot
    {
        internal const string PilotKind = "ADAnalyzer.SyntheticForeground.1";
        internal const string SharedKind = "ADAnalyzer.SharedForeground.2";
        internal const byte Version = 4;
        internal const int OptionsLength = 38;
        internal const byte DetailOption = 1, SharedOption = 2, SaveOption = 4, BackgroundOption = 8;
        internal const byte KnownOptions = DetailOption | SharedOption | SaveOption | BackgroundOption;
        internal const byte Wait = 6, Offer = 7, Progress = 8, Line = 9, Started = 10, Unresolved = 11, Ready = 12;
        internal const byte ReportVersion = 6, ReportPart = 13, ReportRow = 14, ReportDone = 15, ReportDenied = 16;
        internal const byte Detach = 17;
        internal const byte ObjectReportVersion = 7, WholeReportVersion = 8, ReportValidating = 18;
        internal const int ValidationFrames = 600;
        private static readonly UTF8Encoding SelectorEncoding = new UTF8Encoding(false, true);
        internal const int ReportLimit = 4096 - 3;
        internal const string Unavailable = "Saved report unavailable.";

        internal static string Trailer(Guid request)
        {
            return "ReportTransfer=Complete Request=" + request.ToString("D");
        }

        private static readonly string[] SaveOutcomes = { "Published", "Conflict", "Failed", "Unresolved", "Withheld" };

        internal static string SaveReceipt(string outcome, Guid request)
        {
            if (!SaveOutcomes.Contains(outcome, StringComparer.Ordinal))
                outcome = "Unresolved";
            return "Save=" + outcome + " Request=" + request.ToString("D");
        }

        private static byte[] Encode(int kind, string text)
        {
            if (text.Length > ReportLimit || text.Any(c => c < ' ' || c > '~'))
                throw new IOException("Invalid foreground output.");
            var frame = new byte[3 + text.Length];
            frame[0] = (byte)kind;
            frame[1] = (byte)text.Length;
            frame[2] = (byte)(text.Length >> 8);
            Encoding.ASCII.GetBytes(text, 0, text.Length, frame, 3);
            return frame;
        }

        internal static Task Send(PipeStream pipe, int kind, string text, CancellationToken stopping)
        {
            return CoordinatorPipe.WriteFrame(pipe, Encode(kind, text), stopping);
        }

        internal static async Task SendReport(PipeStream pipe, int kind, string text, Action disclose,
            CancellationToken stopping)
        {
            var frame = Encode(kind, text);
            try
            {
                disclose();
                await CoordinatorPipe.WriteFrame(pipe, frame, stopping).ConfigureAwait(false);
            }
            finally { Array.Clear(frame, 0, frame.Length); }
        }

        public static int Run(string registration, string profile, string seconds, bool detail, string failOn)
        {
            return RunClient(registration, profile, seconds, detail, failOn, false, false);
        }

        public static int RunShared(string registration, string profile, string seconds, bool detail, string failOn)
        {
            return RunShared(registration, profile, seconds, detail, failOn, false);
        }

        public static int RunShared(string registration, string profile, string seconds, bool detail, string failOn,
            bool save)
        {
            return RunClient(registration, profile, seconds, detail, failOn, true, save);
        }

        public static int StartSharedBackgroundWithSave(string registration, string profile, string seconds)
        {
            return RunClient(registration, profile, seconds, false, null, true, true, true);
        }

        private static string[] ReadRegistration(string registration, string profile, bool shared, out byte[] digest)
        {
            byte[] binding;
            using (var file = File.OpenRead(registration))
            {
                if (file.Length <= 0 || file.Length > 4096)
                    throw new InvalidDataException("Invalid registration.");
                binding = new byte[file.Length];
                using (var reader = new BinaryReader(file))
                {
                    if (reader.Read(binding, 0, binding.Length) != binding.Length)
                        throw new InvalidDataException("Incomplete registration.");
                }
            }
            var fields = new UTF8Encoding(false, true).GetString(binding).Split('\n');
            if (fields.Length != (shared ? 9 : 8) || fields[0] != (shared ? SharedKind : PilotKind) || fields[5] != profile)
                throw new InvalidDataException(shared ? "The shared profile is not registered." :
                    "The synthetic profile is not registered.");
            if (shared && new SecurityIdentifier(fields[8]).Value != fields[8])
                throw new InvalidDataException("Invalid shared reader binding.");
            using (var hash = SHA256.Create())
                digest = hash.ComputeHash(binding);
            return fields;
        }

        // The standalone client does not load CatalogInput. Keep its exact Name bounds on the wire.
        private static string ObjectSelector(string value, int limit)
        {
            if (String.IsNullOrEmpty(value) || value.Length > limit || value.Trim() != value || value.Any(Char.IsControl))
                throw new InvalidDataException("Invalid report selector.");
            return value;
        }

        private static byte[] EncodeObjectSelector(string value, int limit)
        {
            int length = SelectorEncoding.GetByteCount(ObjectSelector(value, limit));
            var frame = new byte[2 + length];
            frame[0] = (byte)length;
            frame[1] = (byte)(length >> 8);
            SelectorEncoding.GetBytes(value, 0, value.Length, frame, 2);
            return frame;
        }

        internal static async Task<string> ReadObjectSelector(PipeStream pipe, int limit, CancellationToken token)
        {
            byte[] size = await CoordinatorPipe.ReadFrame(pipe, 2, token).ConfigureAwait(false);
            int length = size[0] + 256 * size[1];
            if (length < 1 || length > 3 * limit)
                throw new InvalidDataException("Invalid report selector length.");
            byte[] bytes = await CoordinatorPipe.ReadFrame(pipe, length, token).ConfigureAwait(false);
            try { return ObjectSelector(SelectorEncoding.GetString(bytes), limit); }
            finally { Array.Clear(bytes, 0, bytes.Length); }
        }

        public static int ReadSharedReport(string registration, string profile, Guid request)
        {
            return ReadReportClient(registration, profile, request, false, null, null);
        }

        public static int ReadSharedObject(string registration, string profile, Guid request, string family, string subject)
        {
            return ReadReportClient(registration, profile, request, true, family, subject);
        }

        private static int ReadReportClient(string registration, string profile, Guid request, bool selected,
            string family, string subject)
        {
            bool received = false, inRow = false;
            byte[] familyFrame = null, subjectFrame = null;
            try
            {
                if (request == Guid.Empty || String.IsNullOrEmpty(profile))
                    throw new ArgumentException("Select a profile and report request ID.");
                if (selected)
                {
                    familyFrame = EncodeObjectSelector(family, 128);
                    subjectFrame = EncodeObjectSelector(subject, 256);
                }
                byte[] digest;
                var fields = ReadRegistration(registration, profile, true, out digest);
                var route = Guid.ParseExact(fields[2], "D");
                if (route == Guid.Empty || Guid.ParseExact(fields[3], "D") == Guid.Empty)
                    throw new InvalidDataException("Invalid shared registration.");
                var frame = new byte[CoordinatorPipe.RequestLength + digest.Length];
                frame[0] = selected ? ObjectReportVersion : WholeReportVersion;
                frame[1] = (byte)CoordinatorPipe.Command.Report;
                route.ToByteArray().CopyTo(frame, 2);
                request.ToByteArray().CopyTo(frame, 18);
                digest.CopyTo(frame, CoordinatorPipe.RequestLength);
                string prefix = "Catalog Version=1 Route=" + route.ToString("D") + " Request=" + request.ToString("D") + " ";
                using (var client = CoordinatorPipe.Connect(new SecurityIdentifier(fields[1])))
                {
                    Write(client, frame);
                    if (selected)
                    {
                        Write(client, familyFrame);
                        Write(client, subjectFrame);
                    }
                    var ack = new byte[] { 1 };
                    int validations = 0;
                    while (true)
                    {
                        byte[] header = Read(client, 3);
                        int size = header[1] + 256 * header[2];
                        if (header[0] < ReportPart || (header[0] > ReportDenied && header[0] != ReportValidating) ||
                            size < 1 || size > ReportLimit)
                            break;
                        var body = Read(client, size);
                        string text;
                        try
                        {
                            if (body.Any(b => b < ' ' || b > '~'))
                                break;
                            text = Encoding.ASCII.GetString(body);
                        }
                        finally { Array.Clear(body, 0, body.Length); }
                        if (header[0] == ReportValidating)
                        {
                            if (received || text != "Validating" || ++validations > ValidationFrames)
                                break;
                            Write(client, ack);
                            continue;
                        }
                        if (header[0] == ReportDenied)
                            break;
                        if (header[0] == ReportDone)
                        {
                            if (!received || inRow || text != Trailer(request))
                                break;
                            Console.WriteLine(text);
                            Console.Out.Flush();
                            return 0;
                        }
                        if (!received && !text.StartsWith(prefix, StringComparison.Ordinal))
                            break;
                        received = true;
                        inRow = header[0] == ReportPart;
                        if (inRow)
                            Console.Write(text);
                        else
                            Console.WriteLine(text);
                        Console.Out.Flush();
                        Write(client, ack);
                    }
                }
            }
            catch (Exception)
            {
                // A failed or interrupted read can never start a scan or select a different report.
            }
            finally
            {
                if (familyFrame != null) Array.Clear(familyFrame, 0, familyFrame.Length);
                if (subjectFrame != null) Array.Clear(subjectFrame, 0, subjectFrame.Length);
            }
            Console.Error.WriteLine(received ? "Saved report interrupted." : Unavailable);
            return 1;
        }

        private static int RunClient(string registration, string profile, string seconds, bool detail, string failOn,
            bool shared, bool save, bool background = false)
        {
            if (failOn == String.Empty)
                failOn = null;
            int limit;
            if (!Int32.TryParse(seconds, NumberStyles.None, CultureInfo.InvariantCulture, out limit) ||
                String.IsNullOrEmpty(profile) || !PilotReport.ValidThreshold(failOn))
                throw new ArgumentException("Select a profile, nonnegative wait and supported severity.");

            byte[] digest;
            var fields = ReadRegistration(registration, profile, shared, out digest);
            var frame = new byte[CoordinatorPipe.RequestLength + OptionsLength];
            frame[0] = Version;
            frame[1] = (byte)CoordinatorPipe.Command.Issue;
            Guid.ParseExact(fields[2], "D").ToByteArray().CopyTo(frame, 2);
            Guid.ParseExact(fields[3], "D").ToByteArray().CopyTo(frame, 18);
            digest.CopyTo(frame, CoordinatorPipe.RequestLength);
            BitConverter.GetBytes(limit).CopyTo(frame, CoordinatorPipe.RequestLength + 32);
            frame[frame.Length - 2] = detail ? DetailOption : (byte)0;
            if (shared)
                frame[frame.Length - 2] |= SharedOption;
            if (save)
                frame[frame.Length - 2] |= SaveOption;
            if (background)
                frame[frame.Length - 2] |= BackgroundOption;
            frame[frame.Length - 1] = PilotReport.ThresholdCode(failOn);

            var owner = new SecurityIdentifier(fields[1]);
            var cancelled = new ManualResetEventSlim();
            int interrupts = 0;
            ConsoleCancelEventHandler interrupt = (sender, args) =>
            {
                args.Cancel = true;
                Interlocked.Increment(ref interrupts);
                cancelled.Set();
            };
            bool listening = false;
            try
            {
                Console.CancelKeyPress += interrupt;
                listening = true;
            }
            catch (IOException)
            {
                // A redirected child may have no console. Its pipe still tracks process loss.
                if (!Console.IsInputRedirected)
                    throw;
            }
            Guid offered = Guid.Empty;
            Guid acknowledged = Guid.Empty;
            bool detaching = false;
            bool confirmed = false;
            string saveOutcome = null;
            try
            {
                using (var client = CoordinatorPipe.Connect(owner))
                {
                    Write(client, frame);
                    bool withdrawing = false;
                    int? displayStart = null;
                    string previous = null;
                    while (true)
                    {
                        byte[] header = Read(client, 3);
                        int size = header[1] + 256 * header[2];
                        if (size < 1 || size > 4093 || (header[0] > (shared ? Ready : Line) &&
                            !(background && header[0] == Detach)))
                            throw new InvalidDataException("Malformed foreground frame.");
                        string line = Encoding.ASCII.GetString(Read(client, size));
                        if (line.Any(c => c < ' ' || c > '~'))
                            throw new InvalidDataException("Unexpected foreground text.");
                        if (shared && header[0] == Unresolved)
                            throw new IOException("Start not confirmed.");
                        if (header[0] <= 5)
                        {
                            if (detaching)
                                throw new IOException("Background start not confirmed.");
                            if (shared && ((!confirmed && header[0] != 1 && header[0] != 4) ||
                                (confirmed && header[0] == 4)))
                                throw new InvalidDataException("Unexpected foreground completion.");
                            if (save && confirmed && header[0] != 1 &&
                                (saveOutcome == null || (header[0] != 5 && saveOutcome != "Published")))
                                throw new InvalidDataException("Missing or inconsistent save outcome.");
                            if (header[0] == 1)
                                Console.Error.WriteLine(line);
                            else
                                Console.WriteLine(line);
                            return header[0];
                        }
                        if (header[0] == Wait && offered == Guid.Empty)
                        {
                            if (previous != line)
                            {
                                Console.WriteLine(line);
                                Console.Out.Flush();
                            }
                            previous = line;
                            if (cancelled.Wait(125))
                                return Withdraw();
                            Write(client, new byte[] { 1 });
                        }
                        else if (header[0] == Offer && offered == Guid.Empty)
                        {
                            Guid id = Guid.ParseExact(line, "D");
                            if (id == Guid.Empty)
                                throw new InvalidDataException("Empty request ID.");
                            if (cancelled.IsSet)
                                return Withdraw();
                            // Retain the ID before responding to the offer.
                            Console.WriteLine((shared ? "RecoveryId=" : "Request=") + line);
                            Console.Out.Flush();
                            if (cancelled.IsSet)
                                return Withdraw();
                            offered = id;
                            Write(client, id.ToByteArray());
                        }
                        else if (shared && offered != Guid.Empty && ((header[0] == Ready && acknowledged == Guid.Empty) ||
                            (background && header[0] == Detach && acknowledged != Guid.Empty && !detaching)))
                        {
                            Guid challenge;
                            if (line.Length != 73 || !line.StartsWith(offered.ToString("D") + " ", StringComparison.Ordinal) ||
                                !Guid.TryParseExact(line.Substring(37), "D", out challenge) ||
                                challenge == Guid.Empty || challenge == offered || challenge == acknowledged)
                                throw new InvalidDataException("Unexpected foreground confirmation.");
                            if (cancelled.IsSet)
                                return Withdraw();
                            Write(client, challenge.ToByteArray());
                            if (header[0] == Detach)
                                detaching = true;
                            else
                                acknowledged = challenge;
                        }
                        else if (shared && header[0] == Started && !confirmed && acknowledged != Guid.Empty &&
                            (!background || detaching))
                        {
                            if (line != offered.ToString("D"))
                                throw new InvalidDataException("The start did not match the original offer.");
                            confirmed = true;
                            Console.WriteLine("ScanId=" + line);
                            Console.Out.Flush();
                            if (background)
                                return 0;
                            if (cancelled.IsSet)
                            {
                                Write(client, new byte[] { 0 });
                                withdrawing = true;
                            }
                        }
                        else if (offered != Guid.Empty && (!shared || confirmed) &&
                            (header[0] == Progress || header[0] == Line))
                        {
                            if (header[0] == Line && line.StartsWith("Save=", StringComparison.Ordinal))
                            {
                                if (!save || saveOutcome != null)
                                    throw new InvalidDataException("Unexpected save receipt.");
                                saveOutcome = SaveOutcomes.FirstOrDefault(value => SaveReceipt(value, offered) == line);
                                if (saveOutcome == null)
                                    throw new InvalidDataException("Invalid save receipt for the confirmed scan.");
                            }
                            if (header[0] == Progress && cancelled.IsSet && !withdrawing)
                            {
                                Write(client, new byte[] { 0 });
                                withdrawing = true;
                            }
                            if (header[0] == Line && detail)
                            {
                                // Earlier cancellation must still display its unassessed scope.
                                int observed = Volatile.Read(ref interrupts);
                                if (!displayStart.HasValue)
                                    displayStart = observed;
                                else if (displayStart.Value != observed)
                                    return DisplayInterrupted();

                                try { Console.WriteLine(line); }
                                catch (IOException) { return DisplayInterrupted(); }
                                catch (ObjectDisposedException) { return DisplayInterrupted(); }
                                // A signal delivered during output must not wait for another pipe read.
                                if (displayStart.Value != Volatile.Read(ref interrupts))
                                    return DisplayInterrupted();
                            }
                            else if (header[0] == Line || line != previous)
                                Console.WriteLine(header[0] == Line ? line : "Status=" + line);
                            previous = line;
                        }
                        else
                            throw new InvalidDataException("Unexpected foreground response.");
                    }
                }
            }
            catch (Exception)
            {
                if (offered == Guid.Empty)
                    throw;
                // Lost confirmation may mean the scan started. Query only that exact request.
                string phase = "Unavailable";
                try { phase = CoordinatorPipe.Send(owner, CoordinatorPipe.Command.StatusWithCleanup, Guid.Empty, offered).Phase; }
                catch (Exception) { }
                if (background)
                {
                    Console.Error.WriteLine("Background start unresolved. Original recovery status: " +
                        phase + ". Do not resubmit.");
                    return 1;
                }
                if (save && saveOutcome == null)
                    Console.Error.WriteLine("Save unconfirmed. Reconcile the original request ID.");
                Console.Error.WriteLine((shared && !confirmed ? "Start unresolved. Original recovery status: " :
                    "Foreground interrupted. Original request status: ") + phase + ". Do not resubmit.");
                return 1;
            }
            finally
            {
                if (listening)
                    Console.CancelKeyPress -= interrupt;
            }
        }

        private static int DisplayInterrupted()
        {
            Console.Error.WriteLine("Report display interrupted. Check the original request ID. Do not resubmit.");
            return 1;
        }

        private static int Withdraw()
        {
            Console.WriteLine("Cancelled before confirmation.");
            return 5;
        }

        private static void Write(PipeStream pipe, byte[] bytes)
        {
            CoordinatorPipe.WriteFrame(pipe, bytes, CancellationToken.None).GetAwaiter().GetResult();
        }

        private static byte[] Read(PipeStream pipe, int length)
        {
            return CoordinatorPipe.ReadFrame(pipe, length, CancellationToken.None).GetAwaiter().GetResult();
        }
    }

    internal static partial class PilotReport
    {
        private static readonly string[] Ranks = { "Review", "Low", "Medium", "High", "Critical" };

        private static int Rank(string label)
        {
            for (int i = 0; i < Ranks.Length; i++)
                if (String.Equals(Ranks[i], label, StringComparison.OrdinalIgnoreCase))
                    return i;
            return -1;
        }

        internal static byte ThresholdCode(string label)
        {
            return (byte)(Rank(label) + 1);
        }

        internal static string Threshold(byte code)
        {
            return code > 0 && code <= Ranks.Length ? Ranks[code - 1] : null;
        }

        internal static bool ValidThreshold(string failOn)
        {
            return failOn == null || Rank(failOn) >= 0;
        }
    }
}
