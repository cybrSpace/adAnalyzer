using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ADAnalyzer
{
    public static class MacFileIdentity
    {
        private const ushort AttrBitmapCount = 5;
        private const uint AttrCommonDeviceId = 0x00000002;
        private const uint AttrCommonFileId = 0x02000000;
        private const uint NoFollow = 1;
        private const int ResultSize = 16;
        private const int NoEntry = 2;
        private const int NotDirectory = 20;

        [StructLayout(LayoutKind.Sequential)]
        private struct AttributeList
        {
            public ushort BitmapCount;
            public ushort Reserved;
            public uint Common;
            public uint Volume;
            public uint Directory;
            public uint File;
            public uint Fork;
        }

        [DllImport("/usr/lib/libSystem.B.dylib", EntryPoint = "getattrlist", SetLastError = true)]
        private static extern int GetAttributes(
            [MarshalAs(UnmanagedType.LPUTF8Str)] string path,
            ref AttributeList attributes,
            [Out] byte[] result,
            UIntPtr resultSize,
            UIntPtr options);

        public static bool IsSameEntry(string source, string destination)
        {
            // Publication replaces the final entry itself.
            return IsSameObject(source, destination, NoFollow);
        }

        public static bool IsSameDirectory(string source, string destination)
        {
            // The staging and destination paths traverse links in their parent directories.
            return IsSameObject(source, destination, 0);
        }

        private static bool IsSameObject(string source, string destination, uint options)
        {
            int sourceDevice;
            ulong sourceId;
            int destinationDevice;
            ulong destinationId;
            return TryRead(source, options, out sourceDevice, out sourceId)
                && TryRead(destination, options, out destinationDevice, out destinationId)
                && sourceDevice == destinationDevice
                && sourceId == destinationId;
        }

        private static bool TryRead(string path, uint options, out int device, out ulong fileId)
        {
            var attributes = new AttributeList
            {
                BitmapCount = AttrBitmapCount,
                Common = AttrCommonDeviceId | AttrCommonFileId
            };
            var result = new byte[ResultSize];
            if (GetAttributes(path, ref attributes, result, new UIntPtr(ResultSize), new UIntPtr(options)) != 0)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == NoEntry || error == NotDirectory)
                {
                    device = 0;
                    fileId = 0;
                    return false;
                }

                throw new IOException(
                    "Could not verify the saved report destination identity.",
                    new Win32Exception(error));
            }

            // Darwin returns a length word followed by the requested fixed-size fields.
            if (BitConverter.ToUInt32(result, 0) != ResultSize)
            {
                throw new IOException("Could not verify the saved report destination identity.");
            }

            device = BitConverter.ToInt32(result, 4);
            fileId = BitConverter.ToUInt64(result, 8);
            return true;
        }
    }

    public static class WindowsDirectoryIdentity
    {
        private const uint BackupSemantics = 0x02000000;
        private const int FileIdInfo = 18;
        private const int FileNotFound = 2;
        private const int PathNotFound = 3;
        private const int InvalidDirectory = 267;
        private const string MetadataError = "Could not verify the saved report destination identity.";

        [StructLayout(LayoutKind.Sequential)]
        private struct Identity
        {
            public ulong VolumeSerial;
            public ulong FileIdLow;
            public ulong FileIdHigh;
        }

        [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode,
            ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle OpenDirectory(
            string path,
            uint access,
            FileShare share,
            IntPtr securityAttributes,
            FileMode mode,
            uint flags,
            IntPtr templateFile);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(
            SafeFileHandle handle, int informationClass, out Identity identity, uint bufferSize);

        public static bool IsSameDirectory(string source, string destination)
        {
            Identity sourceIdentity;
            Identity destinationIdentity;
            return TryRead(source, out sourceIdentity) && TryRead(destination, out destinationIdentity)
                && sourceIdentity.VolumeSerial == destinationIdentity.VolumeSerial
                && sourceIdentity.FileIdLow == destinationIdentity.FileIdLow
                && sourceIdentity.FileIdHigh == destinationIdentity.FileIdHigh;
        }

        private static bool TryRead(string path, out Identity identity)
        {
            // Open a metadata-only handle and follow the parent junction as the writer would.
            using (var directory = OpenDirectory(path, 0, FileShare.ReadWrite | FileShare.Delete,
                IntPtr.Zero, FileMode.Open, BackupSemantics, IntPtr.Zero))
            {
                if (directory.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == FileNotFound || error == PathNotFound || error == InvalidDirectory)
                    {
                        identity = default(Identity);
                        return false;
                    }
                    throw new IOException(MetadataError, new Win32Exception(error));
                }
                if (!GetFileInformationByHandleEx(directory, FileIdInfo, out identity,
                    (uint)Marshal.SizeOf(typeof(Identity))))
                {
                    throw new IOException(MetadataError, new Win32Exception(Marshal.GetLastWin32Error()));
                }
                if (identity.FileIdLow == 0 && identity.FileIdHigh == 0)
                {
                    throw new IOException(MetadataError);
                }
                return true;
            }
        }
    }
}
