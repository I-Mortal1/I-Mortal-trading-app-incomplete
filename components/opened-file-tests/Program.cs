using IMortal.NativeSessionStorage;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
var count=0;
void Pass(bool value){if(!value)throw new Exception("Opened-file check failed.");count++;}
void Reject(Action action){try{action();}catch(Exception error)when(error is CryptographicException or IOException or ObjectDisposedException){count++;return;}throw new Exception("Unsafe opened file accepted.");}
if(!OperatingSystem.IsLinux()&&!OperatingSystem.IsWindows())throw new PlatformNotSupportedException("Native filesystem acceptance requires a supported runner.");
var root=Path.Combine(Path.GetTempPath(),"imortal-opened-file-"+Guid.NewGuid());
if(OperatingSystem.IsWindows()){
 using var identity=WindowsIdentity.GetCurrent();var user=identity.User!;var acl=new DirectorySecurity();acl.SetOwner(user);acl.SetAccessRuleProtection(true,false);
 foreach(var sid in new[]{user,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null)})acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
 new DirectoryInfo(root).Create(acl);
}else Directory.CreateDirectory(root,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
void Write(string path){File.WriteAllText(path,"public test data");if(!OperatingSystem.IsWindows())File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite);}
try{
 string path=Path.Combine(root,"record"),other=Path.Combine(root,"other");Write(path);Write(other);
 using(var opened=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){
  PrivateNativeStoragePath.ValidateOpenedFile(path,opened.SafeFileHandle);Pass(true);
  Reject(()=>PrivateNativeStoragePath.ValidateOpenedFile(other,opened.SafeFileHandle));
  var old=path+".old";File.Move(path,old);Write(path);
  Reject(()=>PrivateNativeStoragePath.ValidateOpenedFile(path,opened.SafeFileHandle));
  File.Delete(path);File.Move(old,path);PrivateNativeStoragePath.ValidateOpenedFile(path,opened.SafeFileHandle);Pass(true);
  var alias=path+".alias";
  Pass(OperatingSystem.IsWindows()?Native.WindowsLink(alias,path,IntPtr.Zero):Native.LinuxLink(path,alias)==0);
  Reject(()=>PrivateNativeStoragePath.ValidateOpenedFile(path,opened.SafeFileHandle));File.Delete(alias);
  foreach(var suffix in new[]{"-journal","-wal","-shm"}){
   File.CreateSymbolicLink(path+suffix,Path.Combine(root,"absent"));Reject(()=>PrivateNativeStoragePath.ValidateOpenedFile(path,opened.SafeFileHandle));File.Delete(path+suffix);
  }
  Reject(()=>PrivateNativeStoragePath.ValidateOpenedFile(root,opened.SafeFileHandle));
  if(OperatingSystem.IsLinux()){
   File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.OtherRead);
   Reject(()=>PrivateNativeStoragePath.ValidateOpenedFile(path,opened.SafeFileHandle));File.SetUnixFileMode(path,UnixFileMode.UserRead|UnixFileMode.UserWrite);
  }
 }
 using(var disposed=new FileStream(path,FileMode.Open,FileAccess.Read)){var handle=disposed.SafeFileHandle;disposed.Dispose();Reject(()=>PrivateNativeStoragePath.ValidateOpenedFile(path,handle));}
 Console.WriteLine($"Passed {count} opened-file safety checks. Public test data only; no credentials or signing.");
}finally{Directory.Delete(root,true);}
static class Native{
 [DllImport("libc",EntryPoint="link",SetLastError=true)]internal static extern int LinuxLink(string source,string destination);
 [DllImport("kernel32.dll",EntryPoint="CreateHardLinkW",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
 [return:MarshalAs(UnmanagedType.Bool)]internal static extern bool WindowsLink(string destination,string source,IntPtr security);
}
