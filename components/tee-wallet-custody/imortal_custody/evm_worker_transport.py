"""Bounded Linux transport for an enrolled public-only EVM proof worker.

Read-only runtime and independent current measured-release authority required.
No fallback to a writable development tree, shell, inherited credentials or RPC.
The current-release authority must cover Node libraries and all JS dependencies.
"""
import hashlib,os,selectors,signal,stat,subprocess,time
from copy import deepcopy
from pathlib import Path
from .common import CustodyDenied,canonical,digest,hex_digest,strict_json
from .registration_public import public_registration_evidence
from .evm_deployment import ProtectedV3DeploymentVerifier


class PinnedV3DeploymentWorker:
    def __init__(self, *, runtime_root, runtime_digest, node_path, node_sha256,
                 script_sha256, release_path, release_sha256, configuration,
                 runtime_authority, timeout_seconds=30):
        try:
            root=Path(runtime_root);node=Path(node_path);release=Path(release_path)
            if os.name!='posix' or not Path('/proc/self/fd').is_dir():raise ValueError()
            for p in (root,node,release):
                if not p.is_absolute() or p.resolve()!=p:raise ValueError()
            if not root.is_dir() or not release.is_relative_to(root):raise ValueError()
            if type(timeout_seconds) is not int or not 1<=timeout_seconds<=60:raise ValueError()
            public_registration_evidence(configuration)
            identity={'protocol':'imortal-v3-proof-runtime-v1','runtime_digest':hex_digest(runtime_digest),
                'node_sha256':hex_digest(node_sha256),'script_sha256':hex_digest(script_sha256),
                'release_sha256':hex_digest(release_sha256),'configuration_digest':digest(configuration)}
            method=runtime_authority.verify_current
            if not callable(method):raise ValueError()
            self.root,self.node,self.release=str(root),str(node),str(release)
            self.script=str(root/'custody/deployment-worker-cli-v3.mjs')
            self._identity=identity;self._configuration=deepcopy(configuration)
            self.authority=runtime_authority;self._authority=runtime_authority;self._method=method
            self.timeout=timeout_seconds
            self._pins=(self.root,self.node,self.script,self.release,self.timeout,digest(identity),digest(configuration))
        except Exception:raise CustodyDenied('PINNED_V3_WORKER_COMPOSITION_REQUIRED') from None

    @staticmethod
    def _readonly(path):
        return bool(os.statvfs(path).f_flag & os.ST_RDONLY)

    def _current(self,authorize):
        if not callable(authorize) or authorize() is not True:raise ValueError()
        if (self.authority is not self._authority or self.authority.verify_current!=self._method
            or (self.root,self.node,self.script,self.release,self.timeout,digest(self._identity),digest(self._configuration))!=self._pins):raise ValueError()
        # The independent authority must verify a current measured, complete tree
        # and host libraries; this local mount check is only defense in depth.
        for p in (self.root,self.node,self.script,self.release):
            if Path(p).resolve()!=Path(p) or not self._readonly(p):raise ValueError()
        if self.authority.verify_current(runtime_root=self.root,identity=deepcopy(self._identity),authorize=authorize) is not True:raise ValueError()
        if authorize() is not True:raise ValueError()
        return True

    def is_current(self, *, authorize):
        try:return self._current(authorize)
        except Exception:raise CustodyDenied('PINNED_V3_WORKER_NOT_CURRENT') from None

    @staticmethod
    def _open(path,expected,limit,elf=False):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=limit:raise ValueError()
            if elf and (not info.st_mode&0o111 or os.pread(fd,4,0)!=b'\x7fELF'):raise ValueError()
            with os.fdopen(os.dup(fd),'rb') as source:
                if hashlib.file_digest(source,'sha256').hexdigest()!=expected:raise ValueError()
            # dup shares offset: release FD is consumed by readFileSync in Node.
            os.lseek(fd,0,os.SEEK_SET)
            return fd
        except Exception:os.close(fd);raise

    def verify_deployment(self, *, request, authorize):
        process=None;fds=[]
        try:
            # Bound public data before serialization or process creation.
            if type(request) is not dict or set(request)!={'protocol','configuration','binding','expectedProfile','evidence','proofBundle','approved_header'}:raise ValueError()
            for k in ('configuration','binding','expectedProfile','evidence','approved_header'):public_registration_evidence(request[k])
            ProtectedV3DeploymentVerifier._bundle(request['proofBundle'])
            if request['configuration']!=self._configuration or request['protocol']!='imortal-v3-deployment-worker-input-v1':raise ValueError()
            request=deepcopy(request)
            wire=canonical(request)
            if len(wire)>600000:raise ValueError()
            request_hash=digest(request)
            self._current(authorize)
            node=self._open(self.node,self._identity['node_sha256'],256*1024*1024,True);fds.append(node)
            release=self._open(self.release,self._identity['release_sha256'],2000000);fds.append(release)
            script=self._open(self.script,self._identity['script_sha256'],65536);fds.append(script)
            self._current(authorize)
            process=subprocess.Popen(['/proc/self/fd/'+str(node),self.script,'--release-fd',str(release)],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                cwd=self.root,env={'LANG':'C'},pass_fds=(node,release),close_fds=True,start_new_session=True)
            output,error=bytearray(),bytearray();pending=memoryview(wire)
            deadline=time.monotonic()+self.timeout;next_runtime=time.monotonic()+1
            with selectors.DefaultSelector() as selector:
                for stream,events in ((process.stdin,selectors.EVENT_WRITE),(process.stdout,selectors.EVENT_READ),(process.stderr,selectors.EVENT_READ)):
                    os.set_blocking(stream.fileno(),False);selector.register(stream,events)
                while selector.get_map():
                    if authorize() is not True:raise ValueError()
                    now=time.monotonic()
                    if now>=deadline:raise ValueError()
                    if now>=next_runtime:self._current(authorize);next_runtime=time.monotonic()+1
                    for key,_ in selector.select(min(deadline-now,0.1)):
                        stream=key.fileobj
                        try:
                            if stream is process.stdin:
                                n=os.write(stream.fileno(),pending[:65536]);pending=pending[n:]
                                if not pending:selector.unregister(stream);stream.close()
                            else:
                                chunk=os.read(stream.fileno(),4096)
                                if not chunk:selector.unregister(stream);stream.close()
                                else:
                                    target=output if stream is process.stdout else error;target.extend(chunk)
                                    if len(output)>16384 or len(error)>4096:raise ValueError()
                        except BlockingIOError:continue
            while process.poll() is None:
                if authorize() is not True or time.monotonic()>=deadline:raise ValueError()
                if time.monotonic()>=next_runtime:self._current(authorize);next_runtime=time.monotonic()+1
                time.sleep(0.05)
            if process.returncode!=0 or error:raise ValueError()
            self._current(authorize)
            result=strict_json(bytes(output));public_registration_evidence(result)
            if (type(result) is not dict or set(result)!={'protocol','request_digest','verified','binding_digest','wallet_address','block_hash','block_number','can_transact'}
                or result['protocol']!='imortal-v3-deployment-worker-output-v1' or result['request_digest']!=request_hash
                or type(result['block_number']) is not int
                or result['verified'] is not True or result['can_transact'] is not False
                or result['binding_digest']!=digest(request['binding'])
                or any(result[k]!=request['evidence'][k] for k in ('wallet_address','block_hash','block_number'))):raise ValueError()
            self._current(authorize);return result
        except Exception:raise CustodyDenied('PINNED_V3_WORKER_DENIED') from None
        finally:
            if process is not None:
                # Kill the entire session, including children retaining pipe FDs.
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                if process.poll() is None:process.wait()
                for stream in (process.stdin,process.stdout,process.stderr):
                    if stream is not None and not stream.closed:stream.close()
            for fd in fds:os.close(fd)
