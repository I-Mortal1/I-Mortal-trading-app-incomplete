// Operator-only synthetic files. Not an app/model tool or production approval.
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
int checks=0;
void Accept(Action action){action();checks++;}
void Deny(Action action){try{action();}catch(CryptographicException){checks++;return;}throw new Exception("Unsafe inventory accepted.");}
void Check(bool value){if(!value)throw new Exception("Inventory invariant failed.");checks++;}
void Share(string path){if(OperatingSystem.IsWindows())Windows.Share(path);else File.SetUnixFileMode(path,File.GetUnixFileMode(path)|UnixFileMode.GroupRead);}
string Permissions(string path)=>OperatingSystem.IsWindows()?Windows.Sddl(path):File.GetUnixFileMode(path).ToString();
var root=Path.Combine(Path.GetTempPath(),"imortal-inventory-"+Guid.NewGuid().ToString("N"));
PrivateInventoryFiles.CreateDirectory(root);
try{
 var key=RandomNumberGenerator.GetBytes(32);
 foreach(var kind in new[]{"transactions","inference"}){
  var folder=Path.Combine(root,kind);
  IDisposable Store()=>kind=="transactions"?new AccountTransactions(folder+Path.DirectorySeparatorChar,key):new InferenceHoldings(folder+Path.DirectorySeparatorChar,key);
  void Read(IDisposable store){if(store is AccountTransactions t)t.Read("a",new());else ((InferenceHoldings)store).Summary("a");}
  void Save(IDisposable store){if(store is AccountTransactions t){var now=DateTimeOffset.UtcNow;t.Record("a",new("id","send","pending","eth","ETH","1","out","receipt",now,now));}else ((InferenceHoldings)store).Register("a",new(Guid.NewGuid().ToString("D"),"synthetic analysis","BTC/USD","agent","synthetic text",1,true));}
  using(var store=Store()){
   Accept(()=>Read(store));Accept(()=>Save(store));
   var file=Directory.GetFiles(folder,"*.enc").Single();var saved=File.ReadAllBytes(file);
   Share(file);var permissions=Permissions(file);
   Deny(()=>Read(store));Deny(()=>Save(store));
   Check(Permissions(file)==permissions&&File.ReadAllBytes(file).SequenceEqual(saved));
  }
  var shared=Path.Combine(root,kind+"-shared");PrivateInventoryFiles.CreateDirectory(shared);Share(shared);var original=Permissions(shared);
  Deny(()=>{using var ignored=kind=="transactions"?(IDisposable)new AccountTransactions(shared,key):new InferenceHoldings(shared,key);});
  Check(Permissions(shared)==original&&!File.Exists(Path.Combine(shared,"store.lock")));
 }
 var files=Path.Combine(root,"files");PrivateInventoryFiles.CreateDirectory(files);var source=Path.Combine(files,"source.enc");PrivateInventoryFiles.Write(files,source,[1,2,3]);
 Accept(()=>Check(PrivateInventoryFiles.Read(files,source,3).SequenceEqual(new byte[]{1,2,3})));
 Deny(()=>PrivateInventoryFiles.Read(files,source,2));
 var hard=Path.Combine(files,"hard.enc");if(Native.Link(source,hard)!=0)throw new Exception("Hardlink fixture failed.");
 Deny(()=>PrivateInventoryFiles.Read(files,source,3));Deny(()=>PrivateInventoryFiles.Write(files,source,[4]));File.Delete(hard);
 var symlink=Path.Combine(files,"linked.enc");File.CreateSymbolicLink(symlink,source);
 Deny(()=>PrivateInventoryFiles.Read(files,symlink,3));Deny(()=>PrivateInventoryFiles.Write(files,symlink,[4]));File.Delete(symlink);
 foreach(var suffix in new[]{"-journal","-wal","-shm"}){var side=source+suffix;File.WriteAllBytes(side,[]);if(!OperatingSystem.IsWindows())File.SetUnixFileMode(side,UnixFileMode.UserRead|UnixFileMode.UserWrite);Share(side);var original=Permissions(side);Deny(()=>PrivateInventoryFiles.Read(files,source,3));Check(Permissions(side)==original);File.Delete(side);}
 Deny(()=>PrivateInventoryFiles.Write(files,Path.Combine(root,"outside.enc"),[9]));Check(!File.Exists(Path.Combine(root,"outside.enc")));
 var badLock=Path.Combine(root,"bad-lock");PrivateInventoryFiles.CreateDirectory(badLock);var lockFile=Path.Combine(badLock,"store.lock");File.WriteAllBytes(lockFile,[]);if(!OperatingSystem.IsWindows())File.SetUnixFileMode(lockFile,UnixFileMode.UserRead|UnixFileMode.UserWrite);Share(lockFile);
 var unchanged=Permissions(lockFile);Deny(()=>{using var lease=PrivateInventoryFiles.Lease(badLock);});Check(Permissions(lockFile)==unchanged);
 CryptographicOperations.ZeroMemory(key);
 Console.WriteLine(JsonSerializer.Serialize(new{scope="private-inventory-software-only",platform=OperatingSystem.IsWindows()?"windows":"linux",checks_passed=checks,production_ready=false,live_signing_enabled=false}));
}finally{Directory.Delete(root,true);}
static class Native{
 [DllImport("libc",EntryPoint="link",SetLastError=true)]static extern int UnixLink(string source,string target);
 [DllImport("kernel32.dll",EntryPoint="CreateHardLinkW",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool WindowsLink(string target,string source,IntPtr security);
 internal static int Link(string source,string target)=>OperatingSystem.IsWindows()?(WindowsLink(target,source,IntPtr.Zero)?0:-1):UnixLink(source,target);
}
static class Windows{
 [SupportedOSPlatform("windows")]internal static void Share(string path){var info=File.GetAttributes(path).HasFlag(FileAttributes.Directory)?(FileSystemInfo)new DirectoryInfo(path):new FileInfo(path);FileSystemSecurity acl=info is DirectoryInfo d?d.GetAccessControl():((FileInfo)info).GetAccessControl();acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid,null),FileSystemRights.Read,AccessControlType.Allow));if(info is DirectoryInfo directory)directory.SetAccessControl((DirectorySecurity)acl);else ((FileInfo)info).SetAccessControl((FileSecurity)acl);}
 [SupportedOSPlatform("windows")]internal static string Sddl(string path)=>File.GetAttributes(path).HasFlag(FileAttributes.Directory)?new DirectoryInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access):new FileInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);
}
