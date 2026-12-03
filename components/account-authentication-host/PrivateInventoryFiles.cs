// Trusted server storage only; never exposed as a model/browser file capability.
using IMortal.NativeSessionStorage;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

internal static class PrivateInventoryFiles
{
    internal static void CreateDirectory(string root)
    {
        if (!Path.IsPathFullyQualified(root)) throw new CryptographicException("Private inventory path required.");
        if (!Path.Exists(root))
        {
            if (OperatingSystem.IsWindows()) CreateWindowsDirectory(root);
            else if (OperatingSystem.IsLinux()) Directory.CreateDirectory(root, UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            else throw new PlatformNotSupportedException("This server store requires its Windows or Linux host.");
        }
        CheckDirectory(root); // Existing ACLs/modes are validated, never repaired.
    }
    [SupportedOSPlatform("windows")]
    private static void CreateWindowsDirectory(string root)
    {
        using var identity=WindowsIdentity.GetCurrent();
        var owner=identity.User??throw new CryptographicException("Private inventory owner required.");
        var acl=new DirectorySecurity();acl.SetOwner(owner);acl.SetAccessRuleProtection(true,false);
        foreach (var sid in new[]{owner,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null)})
            acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        new DirectoryInfo(root).Create(acl);
    }
    internal static void CheckDirectory(string root)=>PrivateNativeStoragePath.ValidateDirectory(root);
    internal static void CheckFile(string path)=>PrivateNativeStoragePath.ValidateFile(path);
    private static void Child(string root,string path)
    {
        var comparison=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        if(!Path.IsPathFullyQualified(path)||!string.Equals(Path.GetFullPath(path),path,comparison)||
           !string.Equals(Path.GetDirectoryName(path),root,comparison))throw new CryptographicException("Direct private inventory child required.");
    }
    private static FileStream Open(string path,FileMode mode,FileAccess access,FileShare share)
    {
        if (mode==FileMode.Open) CheckFile(path);
        var options=new FileStreamOptions{Mode=mode,Access=access,Share=share};
        if (OperatingSystem.IsLinux() && mode==FileMode.CreateNew) options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
        var file=new FileStream(path,options);
        try {PrivateNativeStoragePath.ValidateOpenedFile(path,file.SafeFileHandle);return file;}
        catch {file.Dispose();throw;}
    }
    internal static FileStream Lease(string root)
    {
        CheckDirectory(root);var path=Path.Combine(root,"store.lock");
        return Open(path,Path.Exists(path)?FileMode.Open:FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
    }
    internal static byte[] Read(string root,string path,int maximum)
    {
        CheckDirectory(root);Child(root,path);
        using var file=Open(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if (maximum<1 || file.Length>maximum) throw new CryptographicException("Inventory size exceeded.");
        using var bytes=new MemoryStream();var buffer=new byte[8192];
        while(true){var read=file.Read(buffer);if(read==0)break;if(bytes.Length+read>maximum)throw new CryptographicException("Inventory size exceeded.");bytes.Write(buffer,0,read);}
        return bytes.ToArray(); // Encrypted envelope only; callers wipe plaintext.
    }
    internal static void Write(string root,string path,byte[] encrypted)
    {
        CheckDirectory(root);Child(root,path);if(Path.Exists(path))CheckFile(path);
        var temporary=path+"."+Guid.NewGuid().ToString("N")+".tmp";
        try
        {
            using(var file=Open(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None)){file.Write(encrypted);file.Flush(true);}
            CheckDirectory(root);CheckFile(temporary);if(Path.Exists(path))CheckFile(path);
            File.Move(temporary,path,true);CheckFile(path);
        }
        finally{if(Path.Exists(temporary)){CheckFile(temporary);File.Delete(temporary);}}
    }
}
