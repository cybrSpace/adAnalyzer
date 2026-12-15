using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace ADAnalyzer.Packaging.Fixtures
{
    public static class RestrictedReaderProbe
    {
        private const uint DisableMaxPrivilege = 1;
        private const uint ShareAll = 7;
        private const uint OpenExisting = 3;
        private const uint BackupSemantics = 0x02000000;
        private const uint AddFileAndSubdirectory = 0x6;
        private const uint FileWriteData = 0x2;
        private const uint Delete = 0x00010000;
        private const uint WriteDacl = 0x00040000;
        private const int AccessDenied = 5;

        public static void Verify(string directory, string marker, string expectedSha256)
        {
            using (var current = WindowsIdentity.GetCurrent())
            {
                if (!new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new InvalidOperationException("The ACL fixture requires a real elevated Windows process.");

                var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var sid = new byte[adminSid.BinaryLength];
                adminSid.GetBinaryForm(sid, 0);
                var pinnedSid = GCHandle.Alloc(sid, GCHandleType.Pinned);
                try
                {
                    var disabled = new SidAndAttributes { Sid = pinnedSid.AddrOfPinnedObject() };
                    SafeAccessTokenHandle restricted;
                    if (!CreateRestrictedToken(current.AccessToken, DisableMaxPrivilege, 1, ref disabled,
                        0, IntPtr.Zero, 0, IntPtr.Zero, out restricted))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    using (restricted)
                    {
                        WindowsIdentity.RunImpersonated(restricted, () =>
                        {
                            using (var reader = WindowsIdentity.GetCurrent())
                            {
                                var principal = new WindowsPrincipal(reader);
                                if (principal.IsInRole(WindowsBuiltInRole.Administrator) ||
                                    !principal.IsInRole(WindowsBuiltInRole.User))
                                    throw new InvalidOperationException("The restricted token did not preserve only the intended reader role.");
                            }

                            using (var file = File.OpenRead(marker))
                            using (var hash = SHA256.Create())
                            {
                                string digest = BitConverter.ToString(hash.ComputeHash(file)).Replace("-", string.Empty);
                                if (digest != expectedSha256)
                                    throw new InvalidOperationException("The ordinary package reader did not read the exact signed fixture bytes.");
                            }

                            RequireDenied(directory, AddFileAndSubdirectory, BackupSemantics);
                            RequireDenied(directory, WriteDacl, BackupSemantics);
                            RequireDenied(marker, FileWriteData, 0);
                            RequireDenied(marker, Delete, 0);
                        });
                    }
                }
                finally
                {
                    pinnedSid.Free();
                }
            }
        }

        private static void RequireDenied(string path, uint access, uint flags)
        {
            using (var handle = CreateFileW(path, access, ShareAll, IntPtr.Zero, OpenExisting, flags, IntPtr.Zero))
            {
                if (!handle.IsInvalid)
                    throw new InvalidOperationException("A restricted package reader received unauthorized mutation access.");
                int error = Marshal.GetLastWin32Error();
                if (error != AccessDenied)
                    throw new Win32Exception(error, "The restricted access attempt did not reach the ACL denial.");
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SidAndAttributes
        {
            internal IntPtr Sid;
            internal uint Attributes;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateRestrictedToken(SafeAccessTokenHandle existing, uint flags,
            uint disableCount, ref SidAndAttributes disabled, uint deleteCount, IntPtr deleted,
            uint restrictCount, IntPtr restrict, out SafeAccessTokenHandle token);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);
    }
}
