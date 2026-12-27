using Microsoft.Win32.SafeHandles;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

namespace ADAnalyzer.Assessment
{
    internal static class CoordinatorPipe
    {
        internal const int RequestLength = 34;
        internal enum Command : byte { Start = 1, Status, Cancel, StatusWithCleanup, Issue, Confirm, Summary, Edit, Report }

        internal static CoordinatorProgress Send(SecurityIdentifier owner, Command command, Guid route, Guid request)
        {
            if (request == Guid.Empty || (command == Command.Start && route == Guid.Empty))
                throw new ArgumentException("Select the approved route and nonempty logical coordinator request.");
            using (var pipe = CoordinatorPipe.Connect(owner))
            {
                var frame = new byte[RequestLength];
                frame[0] = 1;
                frame[1] = (byte)command;
                Buffer.BlockCopy(route.ToByteArray(), 0, frame, 2, 16);
                Buffer.BlockCopy(request.ToByteArray(), 0, frame, 18, 16);
                CoordinatorPipe.WriteFrame(pipe, frame, CancellationToken.None).GetAwaiter().GetResult();
                var result = CoordinatorPipe.ReadFrame(pipe, CoordinatorProgress.FrameLength,
                    CancellationToken.None).GetAwaiter().GetResult();
                return CoordinatorProgress.FromFrame(result, command == Command.StatusWithCleanup);
            }
        }

        internal const string Name = "ADAnalyzer.ScanCoordinator.v1";

        private const int FrameLimit = 4096;
        internal const int TimeoutMilliseconds = 5000;
        private const uint Duplex = 0x00000003;
        private const uint FirstInstance = 0x00080000;
        private const uint Overlapped = 0x40000000;
        private const uint RejectRemote = 0x00000008;
        private const int KernelObject = 6;
        private const uint OwnerSecurity = 0x00000001;
        private const int CancelOperationNotFound = 1168;
        // GenericWrite includes FILE_CREATE_PIPE_INSTANCE. Request and grant individual rights instead.
        private const PipeAccessRights ClientRights = PipeAccessRights.ReadData | PipeAccessRights.WriteData |
            PipeAccessRights.ReadAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;

        // One history reader, one slow peer and concurrent Status and Cancel connections.
        internal const int Instances = 4;

        internal static NamedPipeServerStream CreateServer(SecurityIdentifier owner, IEnumerable<string> operatorSids,
            bool first, int instances = Instances)
        {
            RequireWindows();
            if (owner == null)
                throw new ArgumentNullException("owner");
            if (operatorSids == null)
                throw new ArgumentNullException("operatorSids");
            RequireProcessIdentity();
            using (var current = WindowsIdentity.GetCurrent())
            {
                if (!owner.Equals(current.User))
                    throw new UnauthorizedAccessException("The listener requires the approved coordinator identity.");
            }

            var dacl = new RawAcl(2, 1);
            dacl.InsertAce(0, Allow(owner, (int)PipeAccessRights.FullControl));
            var operators = new HashSet<SecurityIdentifier>();
            foreach (var value in operatorSids)
            {
                if (string.IsNullOrEmpty(value))
                    throw new ArgumentException("A canonical operator account SID is required.", "operatorSids");
                var sid = new SecurityIdentifier(value);
                if (!sid.IsAccountSid() || sid.Value != value || !operators.Add(sid))
                    throw new ArgumentException("Select distinct canonical operator account SIDs.", "operatorSids");
                if (!sid.Equals(owner))
                    dacl.InsertAce(dacl.Count, Allow(sid, (int)ClientRights));
            }
            if (operators.Count == 0)
                throw new ArgumentException("At least one approved operator SID is required.", "operatorSids");

            var descriptor = new RawSecurityDescriptor(
                ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected, owner, null, null, dacl);
            var binary = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(binary, 0);
            var pinned = GCHandle.Alloc(binary, GCHandleType.Pinned);
            try
            {
                var attributes = new SecurityAttributes
                {
                    Length = Marshal.SizeOf(typeof(SecurityAttributes)),
                    Descriptor = pinned.AddrOfPinnedObject()
                };
                var handle = CreateNamedPipeW(@"\\.\pipe\" + Name, Duplex | Overlapped |
                    (first ? FirstInstance : 0u), RejectRemote, (uint)instances, FrameLimit, FrameLimit, TimeoutMilliseconds, ref attributes);
                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    handle.Dispose();
                    throw new IOException("The local coordinator listener could not be created.", new Win32Exception(error));
                }

                try
                {
                    RequireOwner(handle, owner);
                    return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
                }
                catch
                {
                    handle.Dispose();
                    throw;
                }
            }
            finally
            {
                pinned.Free();
            }
        }

        internal static NamedPipeClientStream Connect(SecurityIdentifier expectedOwner)
        {
            RequireWindows();
            if (expectedOwner == null)
                throw new ArgumentNullException("expectedOwner");

            var client = new NamedPipeClientStream(".", Name, ClientRights, PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification, HandleInheritability.None);
            try
            {
                try
                {
                    client.Connect(TimeoutMilliseconds);
                }
                catch (UnauthorizedAccessException error)
                {
                    throw new UnauthorizedAccessException("Windows refused access to the coordinator connection.", error);
                }
                RequireOwner(client.SafePipeHandle, expectedOwner);
                return client;
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        // Call after reading the request. Windows exposes the token of the last message read by this endpoint.
        internal static SecurityIdentifier GetClientSid(NamedPipeServerStream pipe)
        {
            RequireWindows();
            if (pipe == null)
                throw new ArgumentNullException("pipe");
            RequireProcessIdentity();
            if (!ImpersonateNamedPipeClient(pipe.SafePipeHandle))
            {
                int error = Marshal.GetLastWin32Error();
                throw new UnauthorizedAccessException("The coordinator could not identify the local caller.",
                    new Win32Exception(error));
            }

            try
            {
                using (var identity = WindowsIdentity.GetCurrent(true))
                {
                    if (identity == null || identity.ImpersonationLevel != TokenImpersonationLevel.Identification ||
                        identity.User == null || identity.User.IsWellKnown(WellKnownSidType.AnonymousSid))
                        throw new UnauthorizedAccessException("The coordinator requires the caller's Windows account SID.");
                    return identity.User;
                }
            }
            finally
            {
                if (!RevertToSelf())
                {
                    // Processing must never continue under an unexpected client token.
                    int error = Marshal.GetLastWin32Error();
                    Environment.FailFast("The coordinator could not restore its process identity.", new Win32Exception(error));
                }
            }
        }

        internal static async Task<byte[]> ReadFrame(PipeStream pipe, int length, CancellationToken stopping)
        {
            RequireFrame(pipe, length);
            var bytes = new byte[length];
            var handle = pipe.SafePipeHandle;
            int position = 0;
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping))
            {
                deadline.CancelAfter(TimeoutMilliseconds);
                while (position < bytes.Length)
                {
                    int count = await Read(pipe, handle, bytes, position, deadline.Token).ConfigureAwait(false);
                    if (count == 0)
                        throw new EndOfStreamException("The coordinator received an incomplete frame.");
                    position += count;
                }
            }
            return bytes;
        }

        // Only the explicitly attached foreground exchange treats EOF as withdrawal.
        internal static Task<int> WatchForeground(PipeStream pipe, byte[] signal, CancellationToken stopping)
        {
            return Read(pipe, pipe.SafePipeHandle, signal, 0, stopping);
        }

        internal static async Task WaitForPeerClose(PipeStream pipe, CancellationToken stopping)
        {
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping))
            {
                deadline.CancelAfter(TimeoutMilliseconds);
                if (await Read(pipe, pipe.SafePipeHandle, new byte[1], 0, deadline.Token).ConfigureAwait(false) != 0)
                    throw new IOException("The coordinator received unexpected data after the request.");
            }
        }

        private static async Task<int> Read(PipeStream pipe, SafePipeHandle handle, byte[] bytes, int position,
            CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            var operation = Task<int>.Factory.FromAsync(
                (callback, state) => pipe.BeginRead(bytes, position, bytes.Length - position, callback, state),
                pipe.EndRead, null);
            await AwaitIo(operation, handle, cancellation).ConfigureAwait(false);
            return operation.GetAwaiter().GetResult();
        }

        internal static async Task WriteFrame(PipeStream pipe, byte[] bytes, CancellationToken stopping)
        {
            if (bytes == null)
                throw new ArgumentNullException("bytes");
            RequireFrame(pipe, bytes.Length);
            var handle = pipe.SafePipeHandle;
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping))
            {
                deadline.CancelAfter(TimeoutMilliseconds);
                deadline.Token.ThrowIfCancellationRequested();
                var operation = Task.Factory.FromAsync(
                    (callback, state) => pipe.BeginWrite(bytes, 0, bytes.Length, callback, state),
                    pipe.EndWrite, null);
                await AwaitIo(operation, handle, deadline.Token).ConfigureAwait(false);
            }
        }

        private static async Task AwaitIo(Task operation, SafePipeHandle handle, CancellationToken cancellation)
        {
            // Register after BeginRead/BeginWrite submits the overlapped request. Register invokes immediately
            // if cancellation won the race, including on Desktop where in-flight PipeStream cancellation differs.
            using (cancellation.Register(() => CancelPendingIo(handle)))
            {
                try
                {
                    await operation.ConfigureAwait(false);
                }
                catch (IOException)
                {
                    cancellation.ThrowIfCancellationRequested();
                    throw;
                }
                catch (ObjectDisposedException)
                {
                    cancellation.ThrowIfCancellationRequested();
                    throw;
                }
                cancellation.ThrowIfCancellationRequested();
            }
        }

        private static void CancelPendingIo(SafePipeHandle handle)
        {
            try
            {
                if (!CancelIoEx(handle, IntPtr.Zero) && Marshal.GetLastWin32Error() != CancelOperationNotFound)
                    handle.Dispose();
            }
            catch (ObjectDisposedException)
            {
                // The owning connection already closed.
            }
        }

        private static void RequireOwner(SafePipeHandle handle, SecurityIdentifier expected)
        {
            IntPtr owner;
            IntPtr descriptor = IntPtr.Zero;
            uint result = GetSecurityInfo(handle, KernelObject, OwnerSecurity,
                out owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, ref descriptor);
            try
            {
                if (result != 0)
                    throw new UnauthorizedAccessException("The coordinator listener identity could not be verified.",
                        new Win32Exception((int)result));
                if (owner == IntPtr.Zero || !expected.Equals(new SecurityIdentifier(owner)))
                    throw new UnauthorizedAccessException("The coordinator listener has a different Windows owner.");
            }
            finally
            {
                if (descriptor != IntPtr.Zero)
                    LocalFree(descriptor);
            }
        }

        private static CommonAce Allow(SecurityIdentifier sid, int rights)
        {
            return new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, rights, sid, false, null);
        }

        private static void RequireProcessIdentity()
        {
            using (var impersonating = WindowsIdentity.GetCurrent(true))
            {
                if (impersonating != null)
                    throw new UnauthorizedAccessException("The coordinator requires its Windows process identity.");
            }
        }

        private static void RequireWindows()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                throw new PlatformNotSupportedException("The scan coordinator transport requires Windows.");
        }

        private static void RequireFrame(PipeStream pipe, int length)
        {
            RequireWindows();
            if (pipe == null)
                throw new ArgumentNullException("pipe");
            if (length <= 0 || length > FrameLimit)
                throw new ArgumentOutOfRangeException("length");
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int Length;
            public IntPtr Descriptor;
            public int InheritHandle;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafePipeHandle CreateNamedPipeW(string name, uint openMode, uint pipeMode,
            uint instances, uint outBuffer, uint inBuffer, uint timeout, ref SecurityAttributes attributes);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern uint GetSecurityInfo(SafePipeHandle handle, int objectType, uint securityInfo,
            out IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, ref IntPtr descriptor);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr memory);

        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ImpersonateNamedPipeClient(SafePipeHandle pipe);

        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool RevertToSelf();

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CancelIoEx(SafePipeHandle handle, IntPtr overlapped);
    }
}
