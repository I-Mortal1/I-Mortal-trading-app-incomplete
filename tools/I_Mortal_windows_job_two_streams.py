"""I_Mortal UNSELECTED two-stream Windows diagnostic factory candidate.

Source preparation only: NEVER import or instantiate without separately reviewed
operator diagnostic scope. Atomic job attachment and three inherited child handles
reuse the existing source; this candidate preserves stderr in a separate pipe.
Not a sandbox, instruction-origin verifier, signer or application/model capability.
Factory error-path cleanup and native API behavior remain unaccepted. Keep this
out of distributed app/client packages and do not replace the historical runner.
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


import threading
from I_Mortal_windows_pipe_owner import WindowsPipeOwner
resume_thread=api('ResumeThread',[HANDLE],w.DWORD)


class FactoryStartDenied(ValueError):
    """Fixed error; recovery is private operator state, never serialized."""
    def __init__(self, recovery):
        super().__init__('I_Mortal_WINDOWS_FACTORY_DENIED')
        self.recovery = recovery


class JobPipeProcess:
    """Unselected operator factory. The child remains suspended until transfer.

    No independent instruction-origin/admission implementation is supplied here.
    A reviewed outer watchdog must own this object across all failure paths.
    """
    def __init__(self, command):
        self._thread = threading.current_thread()
        self._handles, self._descriptors, self._streams = {}, {}, {}
        self._attributes = None
        self._attribute_storage = None
        self._close_uncertain = False
        self._ambiguous_handle = None
        self._tree_empty = False
        self._ready = self._transferred = self._retired = False
        self._cleaning = False
        try:
            if (type(command) is not list or not 1 <= len(command) <= 64
                    or any(type(v) is not str or not v or len(v) > 4096
                           or '\x00' in v for v in command)
                    or not Path(command[0]).is_absolute()):
                raise ValueError()
            job = create_job(None, None)
            if job:
                self._handles['job'] = job
            require(job)
            limits = LIMITS()
            limits.basic.flags = 0x2000
            require(set_job(job, 9, c.byref(limits), c.sizeof(limits)))
            observed = LIMITS()
            require(query_job(job, 9, c.byref(observed), c.sizeof(observed), None))
            require(observed.basic.flags == 0x2000)
            security = SECURITY(c.sizeof(SECURITY), None, True)
            self._new_pipe('out', security)
            self._new_pipe('err', security)
            null = create_file('NUL', 0x80000000, 3, c.byref(security), 3, 0x80, None)
            require(null and null != c.c_void_p(-1).value)
            self._handles['null'] = null
            size = SIZE()
            initialize(None, 2, 0, c.byref(size))
            require(0 < size.value <= 65536)
            self._attribute_storage = c.create_string_buffer(size.value)
            require(initialize(self._attribute_storage, 2, 0, c.byref(size)))
            self._attributes = self._attribute_storage
            jobs = (HANDLE * 1)(job)
            child_handles = (HANDLE * 3)(null, self._handles['out_write'],
                                         self._handles['err_write'])
            require(update(self._attributes, 0, 0x0002000d, jobs,
                           c.sizeof(jobs), None, None))
            require(update(self._attributes, 0, 0x00020002, child_handles,
                           c.sizeof(child_handles), None, None))
            startup = STARTUP_EX()
            startup.startup.cb = c.sizeof(startup)
            startup.attributes = c.cast(self._attributes, c.c_void_p)
            startup.startup.flags = 0x100
            startup.startup.stdin = null
            startup.startup.stdout = self._handles['out_write']
            startup.startup.stderr = self._handles['err_write']
            directory = c.create_unicode_buffer(32768)
            length = windows_dir(directory, len(directory))
            require(0 < length < len(directory))
            environment = c.create_unicode_buffer('SystemRoot=' + directory.value + '\x00\x00')
            text = c.create_unicode_buffer(subprocess.list2cmdline(command))
            info = PROCESS()
            try:
                # CREATE_SUSPENDED plus atomic job-list attachment. No child
                # instruction executes before stream/owner setup and transfer.
                created = create(command[0], text, None, None, True,
                                 0x00080000 | 0x00000400 | 0x08000000 | 0x4,
                                 environment, None, c.byref(startup.startup),
                                 c.byref(info))
            finally:
                if info.process:
                    self._handles['process'] = info.process
                if info.thread:
                    self._handles['thread'] = info.thread
            require(created)
            member = w.BOOL()
            require(in_job(self._handles['process'], job, c.byref(member)) and member.value)
            for prefix in ('out', 'err'):
                handle = self._handles[prefix + '_read']
                fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
                del self._handles[prefix + '_read']
                self._descriptors[prefix] = fd
                stream = os.fdopen(fd, 'rb', buffering=0)
                del self._descriptors[prefix]
                self._streams[prefix] = stream
            self._discard_attributes()
            for name in ('out_write', 'err_write', 'null'):
                self._close_handle(name)
            self._ready = True
        except BaseException:
            # Retain every known resource in the error's recovery owner. This
            # does not hide uncertain cleanup behind a success or retry report.
            self.retire_startup(time.monotonic() + 2)
            raise FactoryStartDenied(self) from None

    def _new_pipe(self, prefix, security):
        read, write = HANDLE(), HANDLE()
        try:
            result = pipe(c.byref(read), c.byref(write), c.byref(security), 0)
        finally:
            if read.value:
                self._handles[prefix + '_read'] = read.value
            if write.value:
                self._handles[prefix + '_write'] = write.value
        require(result)
        require(handle_flags(read, 1, 0))

    def _close_handle(self, name):
        handle = self._handles[name]
        self._close_uncertain = True
        self._ambiguous_handle = name
        require(close(handle))
        del self._handles[name]
        self._ambiguous_handle = None
        self._close_uncertain = False

    def _discard_attributes(self):
        if self._attributes is not None:
            self._close_uncertain = True
            delete(self._attributes)
            self._attributes = self._attribute_storage = None
            self._close_uncertain = False

    def retire_startup(self, deadline):
        if (threading.current_thread() is not self._thread or self._cleaning
                or self._transferred
                or type(deadline) not in (int, float) or not math.isfinite(deadline)
                or not 0 < deadline - time.monotonic() <= 2):
            return False
        if self._retired:
            return True
        self._ready = False
        self._cleaning = True
        try:
            job = self._handles.get('job')
            if self._ambiguous_handle == 'job':
                return False
            if job and not self._tree_empty:
                require(terminate(job, 77))
                while time.monotonic() < deadline:
                    if accounting(job).active == 0:
                        self._tree_empty = True
                        break
                    time.sleep(min(0.005, max(0, deadline - time.monotonic())))
                else:
                    return False
            process = self._handles.get('process')
            if self._ambiguous_handle == 'process':
                return False
            if process:
                while time.monotonic() < deadline:
                    outcome = wait(process, 0)
                    if outcome == 0:
                        break
                    if outcome != 258:
                        return False
                    time.sleep(min(0.005, max(0, deadline - time.monotonic())))
                else:
                    return False
            # An uncertain pipe/thread close must not prevent terminating the
            # still-owned job. Once it is empty, stop rather than retry a close.
            if self._close_uncertain:
                return False
            for name in tuple(self._streams):
                self._close_uncertain = True
                self._streams[name].close()
                del self._streams[name]
                self._close_uncertain = False
            for name in tuple(self._descriptors):
                self._close_uncertain = True
                os.close(self._descriptors[name])
                del self._descriptors[name]
                self._close_uncertain = False
            self._discard_attributes()
            for name in tuple(self._handles):
                if name != 'job':
                    self._close_handle(name)
            if 'job' in self._handles:
                self._close_handle('job')
            self._retired = True
            return time.monotonic() < deadline
        except BaseException:
            return False
        finally:
            self._cleaning = False

    def transfer_pipe_owner(self):
        if (threading.current_thread() is not self._thread or not self._ready
                or self._transferred or self._retired or self._close_uncertain):
            raise FactoryStartDenied(self)
        try:
            owner = WindowsPipeOwner(self._handles['job'], self._handles['process'],
                                     self._streams['out'], self._streams['err'])
            require(resume_thread(self._handles['thread']) == 1)
            self._close_handle('thread')
            self._handles.clear()
            self._streams.clear()
            self._transferred = True
            self._ready = False
            return owner
        except BaseException:
            self.retire_startup(time.monotonic() + 2)
            raise FactoryStartDenied(self) from None

