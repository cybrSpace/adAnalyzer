using System;
using System.IO;
using System.Text.RegularExpressions;

#if ADANALYZER_EARLY_FILE_ADMISSION
namespace ADAnalyzer.Startup
{
    public
#else
namespace ADAnalyzer.Assessment
{
    internal
#endif
    static class LocalFileAdmission
    {
        public const string ReservedDevicePattern = @"\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9\u00b9\u00b2\u00b3])(?:\.|\z)";
        private static readonly char[] InvalidNameCharacters = Path.GetInvalidFileNameChars();

        public static bool HasInvalidName(string part)
        {
            return part.EndsWith(".", StringComparison.Ordinal) || part.EndsWith(" ", StringComparison.Ordinal) ||
                part.IndexOfAny(InvalidNameCharacters) >= 0;
        }

        public static bool IsProtectedDeviceName(string part)
        {
            return Regex.IsMatch(part.ToUpperInvariant(), ReservedDevicePattern);
        }

        public static bool IsReparsePoint(FileAttributes attributes)
        {
            return (attributes & FileAttributes.ReparsePoint) != 0;
        }

        public static bool IsOrdinaryFile(FileAttributes attributes)
        {
            return (attributes & (FileAttributes.Directory | FileAttributes.Device)) == 0;
        }
    }
}
