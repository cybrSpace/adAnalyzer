using System;
using System.Collections;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;

namespace ADAnalyzer.Assessment
{
    internal static class CheckpointRetention
    {
        private const int MaximumCandidates = 64;
        private const int MaximumRetirementAttempts = 4;
        private const int MaximumTicketSize = 512;
        private static readonly TimeSpan ClockTolerance = TimeSpan.FromSeconds(1);

        internal static void EnsureTicket(CheckpointDirectory directory, CheckpointRetentionTicket ticket)
        {
            byte[] expected = ticket.Encode(CheckpointStore.HashCustody(directory));
            try
            {
                CheckpointStore.EnsureProtected(directory, CheckpointRetentionTicket.Name(ticket.RequestId), expected,
                    MaximumTicketSize);
            }
            finally
            {
                Array.Clear(expected, 0, expected.Length);
            }
        }

        internal static void RequireTicket(CheckpointDirectory directory, CheckpointRetentionTicket ticket)
        {
            byte[] expected = ticket.Encode(CheckpointStore.HashCustody(directory));
            try
            {
                byte[] actual = CheckpointStore.ReadProtected(directory, CheckpointRetentionTicket.Name(ticket.RequestId),
                    MaximumTicketSize);
                if (actual == null)
                    throw new InvalidOperationException("The checkpoint finish has no confirmed retention record.");
                try
                {
                    if (!StructuralComparisons.StructuralEqualityComparer.Equals(expected, actual))
                        throw new InvalidDataException("The checkpoint finish does not match the protected retention record.");
                }
                finally
                {
                    Array.Clear(actual, 0, actual.Length);
                }
            }
            finally
            {
                Array.Clear(expected, 0, expected.Length);
            }
        }

        internal static bool HasResidualJournal(CheckpointDirectory directory, Guid requestId)
        {
            if (Exists(directory, CheckpointRetentionTicket.Name(requestId)))
                return true;
            for (int revision = 1; revision <= 5; revision++)
            {
                if (Exists(directory, CheckpointRetentionTicket.JournalName(requestId, revision)))
                    return true;
            }
            return false;
        }

        internal static void RequireCompleteOrUnretired(CheckpointDirectory directory, Guid requestId,
            CheckpointProgressRecord progress)
        {
            // The last progress file can be gone while an interrupted retirement still holds the admission.
            if (!progress.FinishedAt.HasValue && Exists(directory, CheckpointRetentionTicket.Name(requestId)))
                throw new InvalidOperationException("The checkpoint is already finished and has outstanding retirement cleanup.");
        }

        internal static void RequireReadable(CheckpointDirectory directory, CheckpointReceipt admission,
            CheckpointProgressStore store, CheckpointProgressRecord progress, byte[] intent, DateTimeOffset observedUtc)
        {
            if (!progress.FinishedAt.HasValue || !CheckpointRetentionTicket.IsDue(progress.FinishedAt.Value, observedUtc))
                return;

            CheckpointRetentionTicket ticket;
            try
            {
                ticket = store.ConfirmRetention(admission, intent, progress);
                RequireTicket(directory, ticket);
            }
            catch (Exception error)
            {
                if (!(error is IOException || error is InvalidDataException || error is UnauthorizedAccessException ||
                    error is CryptographicException || error is InvalidOperationException))
                    throw;

                // Keep existing recovery readback when the completed journal and retention authority cannot be paired.
                return;
            }

            // Only the selected run's authenticated claim extends its recovery access.
            using (var active = CheckpointStore.OpenExisting(directory, CheckpointSession.ActiveFile))
            {
                Guid activeRequest;
                if (active != null && TryGetActiveRequest(directory, active, out activeRequest) &&
                    admission.RequestId == activeRequest)
                    return;
            }
            ticket.RequireUnexpired(observedUtc);
        }

        internal static void Sweep(CheckpointDirectory directory, Guid selectedRequest, Func<DateTimeOffset> readClock,
            Func<bool> cancelled)
        {
            if (cancelled())
                return;
            using (var active = CheckpointStore.OpenExisting(directory, CheckpointSession.ActiveFile))
            {
                Guid activeRequest = Guid.Empty;
                if (active != null && !TryGetActiveRequest(directory, active, out activeRequest))
                    return;

                // A verified active handle remains open without write or delete sharing through the sweep.
                SweepTickets(directory, selectedRequest, activeRequest, new SweepClock(readClock), cancelled,
                    () => active != null ? !active.SafeFileHandle.IsClosed : !Exists(directory, CheckpointSession.ActiveFile));
            }
        }

        private static void SweepTickets(CheckpointDirectory directory, Guid selectedRequest, Guid activeRequest,
            SweepClock clock, Func<bool> cancelled, Func<bool> claimUnchanged)
        {
            directory.RequireOwner();
            var cursor = CheckpointRetentionCursorStore.TryRead(directory);
            if (cursor == null)
                return;
            var candidates = cursor.Cursor.Select(Directory.EnumerateFiles(directory.Root, "*.retention",
                SearchOption.TopDirectoryOnly), selectedRequest, activeRequest, MaximumCandidates,
                () => !cancelled() && clock.IsCurrent());

            Guid lastExamined = Guid.Empty;
            int attempted = 0;
            foreach (Guid requestId in candidates)
            {
                if (attempted >= MaximumRetirementAttempts || cancelled() || !clock.IsCurrent() || !claimUnchanged())
                    break;
                bool ticketDue = false;
                try
                {
                    TryRetire(directory, requestId, clock, cancelled, claimUnchanged, out ticketDue);
                }
                catch (IOException)
                {
                    // Keep the ticket for a later opportunity. A damaged or busy retired run does not own new work.
                }
                catch (UnauthorizedAccessException)
                {
                    // A child outside the store's proven custody is never removed.
                }
                catch (InvalidDataException)
                {
                    // A structurally invalid ticket or changed digest leaves the journal in place.
                }
                catch (CryptographicException)
                {
                    // A different protection identity or invalid authenticated payload cannot authorize removal.
                }
                finally
                {
                    if (ticketDue)
                        attempted++;
                }
                lastExamined = requestId;
            }
            cursor.TryAdvance(lastExamined, () => !cancelled() && clock.IsCurrent() && claimUnchanged());
            directory.RequireOwner();
        }

        private static void TryRetire(CheckpointDirectory directory, Guid requestId, SweepClock clock,
            Func<bool> cancelled, Func<bool> claimUnchanged, out bool ticketDue)
        {
            bool eligible = false;
            string name = CheckpointRetentionTicket.Name(requestId);
            try
            {
                directory.DiscardAuthenticatedChild(name, input =>
                {
                    byte[] clear = CheckpointStore.ReadProtected(input, MaximumTicketSize);
                    CheckpointRetentionTicket ticket;
                    try
                    {
                        ticket = CheckpointRetentionTicket.Decode(clear, CheckpointStore.HashCustody(directory), requestId);
                    }
                    finally
                    {
                        Array.Clear(clear, 0, clear.Length);
                    }

                    if (cancelled() || !clock.IsEligible(ticket) || !claimUnchanged())
                        throw new OperationCanceledException("The checkpoint retention ticket is not yet eligible.");
                    eligible = true;
                    ticket.RemoveJournal(
                        file => CheckpointStore.OpenExisting(directory, file),
                        (file, authenticate) => directory.DiscardAuthenticatedChild(file, owned => authenticate(owned)),
                        () => !cancelled() && clock.IsEligible(ticket) && claimUnchanged());
                    for (int index = 0; index < 6; index++)
                    {
                        if (Exists(directory, CheckpointRetentionTicket.JournalName(requestId, index)))
                            throw new IOException("Checkpoint retirement did not confirm removal of its journal.");
                    }
                    if (cancelled() || !clock.IsEligible(ticket) || !claimUnchanged())
                        throw new OperationCanceledException("The checkpoint retirement observation changed.");
                });
            }
            catch (OperationCanceledException)
            {
                // Too young, an unsafe clock observation, or an interrupted pass leaves the receipt in place.
            }
            finally
            {
                ticketDue = eligible;
            }
        }

        private static bool TryGetActiveRequest(CheckpointDirectory directory, FileStream active, out Guid requestId)
        {
            requestId = Guid.Empty;
            byte[] clear = null;
            byte[] intent = null;
            try
            {
                clear = CheckpointStore.ReadProtected(active, 1024);
                Guid request;
                Guid run;
                if (!CheckpointActiveClaim.TryDecode(clear, directory.OwnerSid, directory.StoreId, out request, out run, out intent))
                    return false;
                var admission = CheckpointStore.Read(directory, CheckpointRetentionTicket.JournalName(request, 0),
                    request, intent, bindMachine: true);
                if (admission == null || admission.RunId != run)
                    return false;
                requestId = request;
                return true;
            }
            catch (IOException)
            {
                return false;
            }
            catch (InvalidDataException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }
            catch (CryptographicException)
            {
                return false;
            }
            catch (InvalidOperationException)
            {
                // An admission with a different intent does not qualify the active claim.
                return false;
            }
            finally
            {
                if (intent != null)
                    Array.Clear(intent, 0, intent.Length);
                if (clear != null)
                    Array.Clear(clear, 0, clear.Length);
            }
        }

        private static bool Exists(CheckpointDirectory directory, string name)
        {
            using (var stream = CheckpointStore.OpenExisting(directory, name))
                return stream != null;
        }

        private sealed class SweepClock
        {
            private readonly Func<DateTimeOffset> readClock;
            private readonly Stopwatch elapsed;
            private readonly DateTimeOffset started;
            private readonly TimeSpan startBefore;
            private readonly TimeSpan startAfter;
            private DateTimeOffset last;
            private bool refused;

            internal SweepClock(Func<DateTimeOffset> readClock)
            {
                this.readClock = readClock;
                refused = !Stopwatch.IsHighResolution;
                elapsed = Stopwatch.StartNew();
                startBefore = elapsed.Elapsed;
                started = last = readClock();
                startAfter = elapsed.Elapsed;
            }

            internal bool IsCurrent()
            {
                var before = elapsed.Elapsed;
                var now = readClock();
                var after = elapsed.Elapsed;
                var wallElapsed = now - started;
                refused = refused || started.Offset != TimeSpan.Zero || now.Offset != TimeSpan.Zero || now < last ||
                    wallElapsed < before - startAfter - ClockTolerance ||
                    wallElapsed > after - startBefore + ClockTolerance;
                last = now;
                return !refused;
            }

            internal bool IsEligible(CheckpointRetentionTicket ticket)
            {
                return IsCurrent() && ticket.IsEligible(started, last);
            }
        }
    }
}
