using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace IMortal.NativeSessionStorage;

internal static class PrivateNativeStoragePath
{
    internal static string ValidateDirectory(string directory)
    {
        if (!Path.IsPathFullyQualified(directory) || !Directory.Exists(directory)) throw new CryptographicException("Private native directory required.");
        var path = Path.GetFullPath(directory);
        NoLinks(path);
        ValidateOne(path, true);
        return path;
    }
    internal static void ValidateFile(string path)
    {
        NoLinks(path); ValidateOne(path, false);
        foreach (var suffix in new[] { "-journal", "-wal", "-shm" })
            if (OptionalFilePresent(path + suffix)) { NoLinks(path + suffix); ValidateOne(path + suffix, false); }
    }
    internal static void RequireNoEnrollmentSidecars(string path)
    {
        ValidateDirectory(Path.GetDirectoryName(path)!);
        foreach (var suffix in new[] { "-journal", "-wal", "-shm" })
            if (OptionalFilePresent(path + suffix))
                throw new CryptographicException("Existing enrollment sidecar; do not replace or retry.");
    }
    private static bool OptionalFilePresent(string path)
    {
        // Exists hides access/I/O failures. Query the leaf without following it;
        // only ENOENT / ERROR_FILE_NOT_FOUND may mean an optional file is absent.
        int error;
        if (OperatingSystem.IsLinux())
        {
            if (statx(-100, path, 0x100, 0x7ff, out _) == 0) return true;
            error = Marshal.GetLastPInvokeError();
        }
        else if (OperatingSystem.IsWindows())
        {
            using var handle = OpenWindowsMetadata(path, 0, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            error = Marshal.GetLastPInvokeError();
            if (!handle.IsInvalid) return true;
        }
        else throw new PlatformNotSupportedException("Optional native file validation requires Windows or Linux.");
        if (error != 2) throw new CryptographicException("Optional native file metadata unavailable.");
        // A disappearing/untrusted parent must not silently become absence.
        // This recheck is not atomic VFS identity admission.
        ValidateDirectory(Path.GetDirectoryName(path)!);
        return false;
    }
    internal static void ValidateOpenedFile(string path, SafeFileHandle handle)
    {
        ValidateFile(path);
        if (OperatingSystem.IsLinux()) ValidateLinuxOpenedFile(path, handle);
        else if (OperatingSystem.IsWindows()) ValidateWindowsOpenedFile(path, handle);
        else throw new PlatformNotSupportedException("Opened-file validation requires Windows or Linux.");
    }
    [SupportedOSPlatform("linux")]
    private static void ValidateLinuxOpenedFile(string path, SafeFileHandle handle)
    {
        var retained = false;
        try
        {
            handle.DangerousAddRef(ref retained);
            // AT_EMPTY_PATH queries the already-open descriptor, not the name.
            if (handle.IsInvalid || statx(handle.DangerousGetHandle().ToInt32(), "", 0x1000, 0x7ff, out var opened) != 0 ||
                (opened.Mask & 0x10f) != 0x10f || opened.Uid != geteuid() || opened.Links != 1 ||
                (opened.Mode & 0xf000) != 0x8000 || (opened.Mode & 0x3f) != 0 ||
                statx(-100, path, 0x100, 0x7ff, out var current) != 0 || (current.Mask & 0x100) == 0 ||
                opened.Inode != current.Inode || opened.DeviceMajor != current.DeviceMajor || opened.DeviceMinor != current.DeviceMinor)
                throw new CryptographicException("Opened private native file identity mismatch.");
        }
        finally { if (retained) handle.DangerousRelease(); }
    }
    private static void NoLinks(string path)
    {
        for (var current = path; current is not null; current = Path.GetDirectoryName(current))
        {
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) throw new CryptographicException("Linked native storage denied.");
            if (current == Path.GetPathRoot(current)) break;
        }
    }
    private static void ValidateOne(string path, bool directory)
    {
        if (OperatingSystem.IsLinux()) ValidateLinux(path, directory);
        else if (OperatingSystem.IsWindows()) ValidateWindows(path, directory);
        else throw new PlatformNotSupportedException("This desktop store supports Windows and Linux only.");
    }
    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct Statx { [FieldOffset(0)] public uint Mask; [FieldOffset(16)] public uint Links; [FieldOffset(20)] public uint Uid; [FieldOffset(28)] public ushort Mode; [FieldOffset(32)] public ulong Inode; [FieldOffset(136)] public uint DeviceMajor; [FieldOffset(140)] public uint DeviceMinor; }
    [DllImport("libc", SetLastError = true)] private static extern int statx(int fd, string path, int flags, uint mask, out Statx status);
    [DllImport("libc")] private static extern uint geteuid();
    [SupportedOSPlatform("linux")]
    private static void ValidateLinux(string path, bool directory)
    {
        if (statx(-100, path, 0x100, 0x7ff, out var status) != 0 || (status.Mask & 0xf) != 0xf || status.Uid != geteuid() || (!directory && status.Links != 1) ||
            (status.Mode & 0xf000) != (directory ? 0x4000 : 0x8000) || (status.Mode & 0x3f) != 0)
            throw new CryptographicException("Private current-user-owned native storage required.");
        // Ancestors must not permit directory substitution by another unprivileged
        // user. Root-owned sticky directories (e.g. /tmp) are permitted.
        for (var parent = Path.GetDirectoryName(path); parent is not null; parent = Path.GetDirectoryName(parent))
        {
            if (statx(-100, parent, 0x100, 0x7ff, out var ancestor) != 0 || (ancestor.Mask & 0xb) != 0xb ||
                (ancestor.Uid != 0 && ancestor.Uid != geteuid()) ||
                ((ancestor.Mode & 0x12) != 0 && !(ancestor.Uid == 0 && (ancestor.Mode & 0x200) != 0)))
                throw new CryptographicException("Untrusted native storage ancestor.");
            if (parent == "/") break;
        }
    }
    // BY_HANDLE_FILE_INFORMATION: only public filesystem metadata is queried.
    [StructLayout(LayoutKind.Explicit, Size = 52)]
    private struct WindowsFileInformation
    {
        [FieldOffset(0)] public uint Attributes;
        [FieldOffset(40)] public uint Links;
    }
    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle OpenWindowsMetadata(string path, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);
    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandle", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowsMetadata(SafeFileHandle handle, out WindowsFileInformation information);
    [StructLayout(LayoutKind.Explicit, Size = 24)]
    private struct WindowsFileIdentity
    {
        [FieldOffset(0)] public ulong Volume;
        [FieldOffset(8)] public ulong IdLow;
        [FieldOffset(16)] public ulong IdHigh;
    }
    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowsIdentity(SafeFileHandle handle, int informationClass, out WindowsFileIdentity identity, uint size);
    [SupportedOSPlatform("windows")]
    private static void ValidateWindowsOpenedFile(string path, SafeFileHandle handle)
    {
        using var current = OpenWindowsMetadata(path, 0, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        // FileIdInfo (18) preserves all 128 identity bits, including on ReFS.
        // Unsupported identity queries fail closed; never fall back to a truncated ID.
        if (current.IsInvalid || !GetWindowsMetadata(current, out var named) || !GetWindowsMetadata(handle, out var opened) ||
            (named.Attributes & 0x410) != 0 || (opened.Attributes & 0x410) != 0 || named.Links != 1 || opened.Links != 1 ||
            !GetWindowsIdentity(current, 18, out var namedId, 24) || !GetWindowsIdentity(handle, 18, out var openedId, 24) ||
            namedId.Volume != openedId.Volume || namedId.IdLow != openedId.IdLow || namedId.IdHigh != openedId.IdHigh)
            throw new CryptographicException("Opened native file identity mismatch.");
    }
    [SupportedOSPlatform("windows")]
    private static WindowsFileInformation ReadWindowsFileMetadata(string path, bool directory)
    {
        // Access=0 avoids reading contents or conflicting with an exclusive
        // lease. OPEN_EXISTING + OPEN_REPARSE_POINT never creates/follows the leaf.
        using var handle = OpenWindowsMetadata(path, 0, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        if (handle.IsInvalid || !GetWindowsMetadata(handle, out var info) ||
            (info.Attributes & 0x400) != 0 || ((info.Attributes & 0x10) != 0) != directory ||
            (!directory && info.Links != 1))
            throw new CryptographicException("Unlinked regular private native storage required.");
        return info;
    }
    [SupportedOSPlatform("windows")]
    private static void ValidateWindows(string path, bool directory)
    {
        _ = ReadWindowsFileMetadata(path, directory);
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new CryptographicException();
        FileSystemSecurity acl = directory ? new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl();
        if (!user.Equals(acl.GetOwner(typeof(SecurityIdentifier))) || (directory && !acl.AreAccessRulesProtected))
            throw new CryptographicException("Private native storage ACL required.");
        var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)); var userAllowed = false;
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue;
            if (rule.IdentityReference.Equals(user)) userAllowed = true;
            else if (rule.IdentityReference.Value != "S-1-5-18") throw new CryptographicException("Other-account storage access denied.");
        }
        if (!userAllowed) throw new CryptographicException("Native storage owner access required.");
    }
}
