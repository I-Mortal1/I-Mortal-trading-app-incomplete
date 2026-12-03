"""I_Mortal operator-only sealed public candidate preparation; never a launcher.

No app/model port, caller-selected path/digest, subprocess, credential or signing
operation. The loader/LSM/native execution boundary is separately unaccepted.
"""
from contextlib import contextmanager
from pathlib import Path
import hashlib
import importlib.util
import os
import stat
import sys

ROOT=Path(__file__).resolve().parents[2]
LIMIT=1024*1024
# Linux UAPI linux/memfd.h: explicit executable allocation, never a retry with
# implicit executable policy. Some Python versions omit the symbolic constant.
MFD_EXEC=0x0010

def _dependency():
    path=ROOT/'components/analysis-worker-containment/namespace_policy.py'
    spec=importlib.util.spec_from_file_location('I_Mortal_sealed_public_candidate',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def _platform():
    if sys.platform!='linux' or not hasattr(os,'memfd_create'):
        raise ValueError('NATIVE_SEALED_EXECUTABLE_SUPPORT_REQUIRED')
    import fcntl
    names=('F_ADD_SEALS','F_GET_SEALS','F_SEAL_SEAL','F_SEAL_WRITE','F_SEAL_GROW','F_SEAL_SHRINK')
    if not all(hasattr(fcntl,n) for n in names):raise ValueError('NATIVE_SEAL_SUPPORT_REQUIRED')
    return fcntl

def _identity(metadata):
    return (metadata.st_dev,metadata.st_ino,metadata.st_mode,metadata.st_uid,
            metadata.st_gid,metadata.st_nlink,metadata.st_size,metadata.st_mtime_ns,metadata.st_ctime_ns)

def _verify(fd,size,digest,fcntl):
    required=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK
    before=os.fstat(fd)
    if (fcntl.fcntl(fd,fcntl.F_GET_SEALS)&required)!=required or os.get_inheritable(fd):
        raise ValueError('EXACT_NONINHERITABLE_SEALS_REQUIRED')
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=0 or before.st_uid!=os.geteuid()
        or stat.S_IMODE(before.st_mode)!=0o500 or before.st_size!=size or not 64<=size<=LIMIT):
        raise ValueError('EXACT_ANONYMOUS_EXECUTABLE_REQUIRED')
    hashed=hashlib.sha256();offset=0
    while offset<size:
        chunk=os.pread(fd,min(65536,size-offset),offset)
        if not chunk:raise ValueError('SEALED_CANDIDATE_SHORT_READ')
        hashed.update(chunk);offset+=len(chunk)
    if hashed.hexdigest()!=digest or _identity(before)!=_identity(os.fstat(fd)):
        raise ValueError('SEALED_CANDIDATE_DESTINATION_MISMATCH')

@contextmanager
def prepared_candidate():
    """Yield a locally owned sealed descriptor, never execution authority.

    Only fixed reviewed public bytes are admitted. No path fallback is returned.
    The descriptor stays close-on-exec; an accepted native execveat adapter must
    separately own the launch handoff. Consumers must not change or retain it.
    """
    fcntl=_platform();dependency=_dependency();content=dependency._reviewed_bytes()
    # Independently check the fixed snapshot again before allocating a handle.
    if not 64<=len(content)<=LIMIT or hashlib.sha256(content).hexdigest()!=dependency.REVIEWED_SANDBOX_SHA256:
        raise ValueError('PUBLIC_CANDIDATE_PIN_MISMATCH')
    fd=os.memfd_create('I_Mortal-public-sandbox',MFD_EXEC|os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
    try:
        offset=0
        while offset<len(content):
            written=os.pwrite(fd,memoryview(content)[offset:],offset)
            if written<=0:raise ValueError('SEALED_CANDIDATE_COPY_FAILED')
            offset+=written
        os.fchmod(fd,0o500)
        seals=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,seals)
        _verify(fd,len(content),dependency.REVIEWED_SANDBOX_SHA256,fcntl)
        yield fd
    finally:
        os.close(fd)
