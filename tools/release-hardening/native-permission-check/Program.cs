// Operator-only synthetic guard checks. Never create keys, sessions or accounts.
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using System.Security.Cryptography;

if (!OperatingSystem.IsLinux() || args.Length!=1) throw new Exception("Linux candidate path required.");
var candidate=Path.GetFullPath(args[0]);
AssemblyLoadContext.Default.Resolving+=(_,name)=>
{
    var path=Path.Combine(candidate,name.Name+".dll");
    return File.Exists(path)?AssemblyLoadContext.Default.LoadFromAssemblyPath(path):null;
};
var assembly=AssemblyLoadContext.Default.LoadFromAssemblyPath(Path.Combine(candidate,"IMortal.NativeSessionStorage.dll"));
// Find the statx-backed guard by preserved interop, rather than obfuscated names.
var guards=assembly.GetTypes().Where(t=>t.GetMethods(BindingFlags.Static|BindingFlags.NonPublic)
    .Any(m=>m.GetCustomAttribute<DllImportAttribute>()?.EntryPoint=="statx" ||
            (m.Name=="statx" && m.GetCustomAttribute<DllImportAttribute>() is not null))).ToArray();
if(guards.Length!=1)throw new Exception("Unambiguous transformed storage guard required.");
var methods=guards[0].GetMethods(BindingFlags.Static|BindingFlags.NonPublic|BindingFlags.Public);
bool OneString(MethodInfo m)=>m.GetParameters().Length==1 && m.GetParameters()[0].ParameterType==typeof(string);
var directoryCheck=methods.Single(m=>OneString(m)&&m.ReturnType==typeof(string));
var fileChecks=methods.Where(m=>OneString(m)&&m.ReturnType==typeof(void)).ToArray();
if(fileChecks.Length!=2)throw new Exception("Expected transformed file/path checks required.");
void CheckDirectory(string path)=>directoryCheck.Invoke(null,[path]);
void CheckFile(string path){foreach(var method in fileChecks)method.Invoke(null,[path]);}
int checks=0;
void Accept(Action action){action();checks++;}
void Deny(Action action)
{
    try{action();}
    catch(TargetInvocationException error) when(error.InnerException is CryptographicException){checks++;return;}
    throw new Exception("Unsafe storage accepted.");
}
const UnixFileMode PrivateDir=UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute;
const UnixFileMode PrivateFile=UnixFileMode.UserRead|UnixFileMode.UserWrite;
var root=Path.Combine("/tmp","imortal-permission-check-"+Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root,PrivateDir);
try
{
    Accept(()=>CheckDirectory(root));
    var file=Path.Combine(root,"session-state.sqlite3");
    File.WriteAllBytes(file,[]);File.SetUnixFileMode(file,PrivateFile);
    Accept(()=>CheckFile(file));
    foreach(var unsafeBit in new[]{UnixFileMode.GroupRead,UnixFileMode.GroupWrite,UnixFileMode.OtherRead,UnixFileMode.OtherWrite})
    {
        File.SetUnixFileMode(file,PrivateFile|unsafeBit);Deny(()=>CheckFile(file));
        File.SetUnixFileMode(file,PrivateFile);Accept(()=>CheckFile(file));
    }
    foreach(var suffix in new[]{"-journal","-wal","-shm"})
    {
        var sidecar=file+suffix;File.WriteAllBytes(sidecar,[]);File.SetUnixFileMode(sidecar,PrivateFile);
        Accept(()=>CheckFile(file));
        File.SetUnixFileMode(sidecar,PrivateFile|UnixFileMode.GroupRead);Deny(()=>CheckFile(file));
        File.Delete(sidecar);
    }
    var hardlink=Path.Combine(root,"hardlink");
    if(Native.link(file,hardlink)!=0)throw new Exception("Synthetic hardlink creation failed.");
    try{Deny(()=>CheckFile(file));}finally{File.Delete(hardlink);}
    var symlink=Path.Combine(root,"symlink");File.CreateSymbolicLink(symlink,file);
    try{Deny(()=>CheckFile(symlink));}finally{File.Delete(symlink);}
    var child=Path.Combine(root,"child");Directory.CreateDirectory(child,PrivateDir);
    File.SetUnixFileMode(root,PrivateDir|UnixFileMode.GroupWrite);
    Deny(()=>CheckDirectory(child));
    File.SetUnixFileMode(root,PrivateDir);Accept(()=>CheckDirectory(child));
    Console.WriteLine($"Passed {checks} transformed Linux permission checks. Synthetic empty files only; no keys, sessions or activation.");
}
finally{File.SetUnixFileMode(root,PrivateDir);Directory.Delete(root,true);}
static class Native
{
    [DllImport("libc",SetLastError=true)]internal static extern int link(string existing,string added);
}
