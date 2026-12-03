"""I_Mortal fixed diagnostic bootstrap, not measured production admission.

Trusted operator only. This argv producer never starts a process. The operator
must also apply the fixed resource policy, verify the loaded filter and retire
the complete service group. Never expose this module to model/customer tools.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import stat


def worker_command(root, fixture, guard_sha256, *, sandbox_sha256=None):
    if type(guard_sha256) is not str or not re.fullmatch('[a-f0-9]{64}',guard_sha256):
        raise ValueError('EXACT_PUBLIC_GUARD_DIGEST_REQUIRED')
    spec=importlib.util.spec_from_file_location('I_Mortal_combined_namespace',Path(__file__).with_name('namespace_policy.py'))
    namespace=importlib.util.module_from_spec(spec);spec.loader.exec_module(namespace)
    args=namespace.command(root,fixture,sandbox_sha256)
    guard=Path(fixture)/'I_Mortal-analysis-guard.so'
    if guard.resolve(strict=True)!=guard:raise ValueError('CANONICAL_GUARD_REQUIRED')
    before=guard.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_mode&0o222 or not 0<before.st_size<=1024*1024:
        raise ValueError('BOUNDED_READONLY_GUARD_REQUIRED')
    fd=os.open(guard,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_CLOEXEC',0)|getattr(os,'O_BINARY',0))
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_uid,s.st_gid)
    try:
        opened=os.fstat(fd)
        with os.fdopen(os.dup(fd),'rb')as stream:raw=stream.read(1024*1024+1)
        after=os.fstat(fd);linked=guard.lstat()
        if (identity(before)!=identity(opened) or identity(opened)!=identity(after)
                or opened.st_ctime_ns!=after.st_ctime_ns
                or identity(after)!=identity(linked)
                or (os.name=='posix' and after.st_ctime_ns!=linked.st_ctime_ns)
                or guard.resolve()!=guard or len(raw)!=opened.st_size
                or hashlib.sha256(raw).hexdigest()!=guard_sha256):
            raise ValueError('GUARD_SNAPSHOT_CHANGED_OR_MISMATCHED')
    finally:os.close(fd)
    return args[:-1]+['--setenv','LD_PRELOAD','/test/I_Mortal-analysis-guard.so','--']
