"""I_Mortal private Windows operator job runner; never an app/model port.

Only a trusted operator supplies commands. Atomic anonymous job attachment,
three explicit stdio handles and a SystemRoot-only environment are required.
No shell lookup or direct-child-only fallback. This is not a security sandbox.
"""
import ctypes as c
from ctypes import wintypes as w
import hashlib,json,os,subprocess,sys,time
import math,msvcrt
from pathlib import Path
if os.name!='nt':raise ValueError('I_Mortal_WINDOWS_JOB_UNSUPPORTED')
k=c.WinDLL('kernel32',use_last_error=True)
SIZE=c.c_size_t;HANDLE=w.HANDLE;U64=c.c_ulonglong
class BASIC(c.Structure):
 _fields_=[('user',c.c_longlong),('kernel',c.c_longlong),('flags',w.DWORD),('minimum',SIZE),('maximum',SIZE),('active',w.DWORD),('affinity',SIZE),('priority',w.DWORD),('scheduling',w.DWORD)]
class IO(c.Structure):_fields_=[(n,U64) for n in ('read_ops','write_ops','other_ops','read_bytes','write_bytes','other_bytes')]
class LIMITS(c.Structure):_fields_=[('basic',BASIC),('io',IO),('process_memory',SIZE),('job_memory',SIZE),('peak_process',SIZE),('peak_job',SIZE)]
class ACCOUNT(c.Structure):
 _fields_=[('user',c.c_longlong),('kernel',c.c_longlong),('period_user',c.c_longlong),('period_kernel',c.c_longlong),('faults',w.DWORD),('total',w.DWORD),('active',w.DWORD),('terminated',w.DWORD)]
class STARTUP(c.Structure):
 _fields_=[('cb',w.DWORD),('reserved',w.LPWSTR),('desktop',w.LPWSTR),('title',w.LPWSTR),('x',w.DWORD),('y',w.DWORD),('xsize',w.DWORD),('ysize',w.DWORD),('xchars',w.DWORD),('ychars',w.DWORD),('fill',w.DWORD),('flags',w.DWORD),('show',w.WORD),('reserved_size',w.WORD),('reserved_data',c.POINTER(c.c_ubyte)),('stdin',HANDLE),('stdout',HANDLE),('stderr',HANDLE)]
class STARTUP_EX(c.Structure):_fields_=[('startup',STARTUP),('attributes',c.c_void_p)]
class PROCESS(c.Structure):_fields_=[('process',HANDLE),('thread',HANDLE),('pid',w.DWORD),('tid',w.DWORD)]
class PIDS(c.Structure):_fields_=[('assigned',w.DWORD),('listed',w.DWORD),('pids',SIZE*16)]
def api(name,args,result):
 fn=getattr(k,name);fn.argtypes=args;fn.restype=result;return fn
create_job=api('CreateJobObjectW',[c.c_void_p,w.LPCWSTR],HANDLE)
set_job=api('SetInformationJobObject',[HANDLE,c.c_int,c.c_void_p,w.DWORD],w.BOOL)
query_job=api('QueryInformationJobObject',[HANDLE,c.c_int,c.c_void_p,w.DWORD,c.POINTER(w.DWORD)],w.BOOL)
terminate=api('TerminateJobObject',[HANDLE,w.UINT],w.BOOL)
close=api('CloseHandle',[HANDLE],w.BOOL)
initialize=api('InitializeProcThreadAttributeList',[c.c_void_p,w.DWORD,w.DWORD,c.POINTER(SIZE)],w.BOOL)
update=api('UpdateProcThreadAttribute',[c.c_void_p,w.DWORD,SIZE,c.c_void_p,SIZE,c.c_void_p,c.c_void_p],w.BOOL)
delete=api('DeleteProcThreadAttributeList',[c.c_void_p],None)
create=api('CreateProcessW',[w.LPCWSTR,w.LPWSTR,c.c_void_p,c.c_void_p,w.BOOL,w.DWORD,c.c_void_p,w.LPCWSTR,c.POINTER(STARTUP),c.POINTER(PROCESS)],w.BOOL)
wait=api('WaitForSingleObject',[HANDLE,w.DWORD],w.DWORD)
exit_code=api('GetExitCodeProcess',[HANDLE,c.POINTER(w.DWORD)],w.BOOL)
in_job=api('IsProcessInJob',[HANDLE,HANDLE,c.POINTER(w.BOOL)],w.BOOL)
open_process=api('OpenProcess',[w.DWORD,w.BOOL,w.DWORD],HANDLE)
windows_dir=api('GetWindowsDirectoryW',[w.LPWSTR,w.UINT],w.UINT)
def require(value):
 if not value:raise ValueError('NATIVE_JOB_DIAGNOSTIC_DENIED')
def accounting(job):
 info=ACCOUNT();require(query_job(job,1,c.byref(info),c.sizeof(info),None));return info
def until(predicate,seconds=5):
 deadline=time.monotonic()+seconds
 while time.monotonic()<deadline:
  if predicate():return
  time.sleep(0.01)
 raise ValueError('NATIVE_JOB_DIAGNOSTIC_DEADLINE')
def new_job():
 job=create_job(None,None);require(job)
 try:
  limits=LIMITS();limits.basic.flags=0x2000
  require(set_job(job,9,c.byref(limits),c.sizeof(limits)))
  observed=LIMITS();require(query_job(job,9,c.byref(observed),c.sizeof(observed),None))
  require(observed.basic.flags==0x2000)
  return job
 except Exception:close(job);raise

class SECURITY(c.Structure):_fields_=[('size',w.DWORD),('descriptor',c.c_void_p),('inherit',w.BOOL)]
pipe=api('CreatePipe',[c.POINTER(HANDLE),c.POINTER(HANDLE),c.POINTER(SECURITY),w.DWORD],w.BOOL)
handle_flags=api('SetHandleInformation',[HANDLE,w.DWORD,w.DWORD],w.BOOL)
create_file=api('CreateFileW',[w.LPCWSTR,w.DWORD,w.DWORD,c.POINTER(SECURITY),w.DWORD,w.DWORD,HANDLE],HANDLE)

class JobProcess:
 """Fixed operator subprocess interface; exact stdio handle inheritance only.

 Atomic Job Object attachment, no breakaway flags, minimal SystemRoot-only
 environment. This is process-tree lifecycle control, not a security sandbox.
 """
 def __init__(self,command):
  self.stdout=None;self.pid=None;self.returncode=None;self.job_retired=False
  self._process=None;self._job=None
  info=PROCESS();read=HANDLE();write=HANDLE();null_in=None;null_err=None;attributes=None;descriptor=None
  try:
   if (type(command) is not list or not command or len(command)>64
       or any(type(v) is not str or not v or len(v)>4096 or '\x00' in v for v in command)
       or not Path(command[0]).is_absolute()):raise ValueError()
   self._job=new_job()
   security=SECURITY(c.sizeof(SECURITY),None,True)
   require(pipe(c.byref(read),c.byref(write),c.byref(security),0));require(handle_flags(read,1,0))
   null_in=create_file('NUL',0x80000000,3,c.byref(security),3,0x80,None)
   null_err=create_file('NUL',0x40000000,3,c.byref(security),3,0x80,None)
   require(null_in and null_in!=c.c_void_p(-1).value and null_err and null_err!=c.c_void_p(-1).value)
   size=SIZE();initialize(None,2,0,c.byref(size));require(0<size.value<=65536)
   storage=c.create_string_buffer(size.value);require(initialize(storage,2,0,c.byref(size)));attributes=storage
   jobs=(HANDLE*1)(self._job);handles=(HANDLE*3)(null_in,write.value,null_err)
   require(update(storage,0,0x0002000d,jobs,c.sizeof(jobs),None,None))
   require(update(storage,0,0x00020002,handles,c.sizeof(handles),None,None))
   startup=STARTUP_EX();startup.startup.cb=c.sizeof(startup);startup.attributes=c.cast(storage,c.c_void_p)
   startup.startup.flags=0x100;startup.startup.stdin=null_in;startup.startup.stdout=write;startup.startup.stderr=null_err
   directory=c.create_unicode_buffer(32768);length=windows_dir(directory,len(directory));require(0<length<len(directory))
   environment=c.create_unicode_buffer('SystemRoot='+directory.value+'\x00\x00')
   text=c.create_unicode_buffer(subprocess.list2cmdline(command))
   require(create(command[0],text,None,None,True,0x00080000|0x00000400|0x08000000,environment,None,c.byref(startup.startup),c.byref(info)))
   self._process=info.process;self.pid=info.pid
   verified=w.BOOL();require(in_job(self._process,self._job,c.byref(verified)) and verified.value)
   descriptor=msvcrt.open_osfhandle(read.value,os.O_RDONLY|os.O_BINARY);read=HANDLE()
   self.stdout=os.fdopen(descriptor,'rb',buffering=0)
   descriptor=None
  except Exception:
   if self._job:terminate(self._job,77)
   if info.process:
    wait(info.process,5000);close(info.process);self._process=None
   if self.stdout:self.stdout.close()
   if descriptor is not None:os.close(descriptor)
   if self._job:close(self._job);self._job=None
   raise ValueError('I_Mortal_WINDOWS_JOB_START_DENIED') from None
  finally:
   if info.thread:close(info.thread)
   if attributes is not None:delete(attributes)
   for handle in (read.value,write.value,null_in,null_err):
    if handle and handle!=c.c_void_p(-1).value:close(handle)
 def poll(self):
  if self.returncode is not None:return self.returncode
  if not self._process:raise ValueError('I_Mortal_WINDOWS_JOB_STATE_DENIED')
  outcome=wait(self._process,0)
  if outcome==258:return None
  require(outcome==0);status=w.DWORD();require(exit_code(self._process,c.byref(status)))
  self.returncode=status.value;return self.returncode
 def wait(self,timeout=None):
  if self.returncode is not None:return self.returncode
  if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<=timeout<=60:raise ValueError('I_Mortal_WINDOWS_JOB_WAIT_DENIED')
  outcome=wait(self._process,min(0xfffffffe,math.ceil(timeout*1000)))
  if outcome==258:raise subprocess.TimeoutExpired('I_Mortal-public-job',timeout)
  require(outcome==0);return self.poll()
 def close_job(self):
  if self._job:
   require(terminate(self._job,77));until(lambda:accounting(self._job).active==0)
   close(self._job);self._job=None;self.job_retired=True
 def close_process(self):
  if self._process:
   self.wait(timeout=3);close(self._process);self._process=None
