"""I_Mortal fixed public diagnostic dependency; never an app/model tool.

Copies reviewed public bytes only. No process launch, credentials or production
approval. Native immutable point-of-use execution remains required separately.
"""
from pathlib import Path
import hashlib
import importlib.util
import os
import stat

ROOT=Path(__file__).resolve().parents[2]
PREFIXES=('imortal-host-v2-','imortal-packaged-v2-','imortal-sealed-role-exec-',
          'imortal-provider-image-','imortal-provider-native-host-',
          'imortal-guarded-pin-proof-','imortal-role-v2-candidate-')

def policy():
    path=ROOT/'components/analysis-worker-containment/namespace_policy.py'
    spec=importlib.util.spec_from_file_location('I_Mortal_operator_public_sandbox_policy',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def preflight():
    p=policy();p.reviewed_sandbox_digest()
    source='components/analysis-worker-containment/namespace_policy.py'
    helper=Path(__file__).relative_to(ROOT).as_posix()
    binary='artifacts/I_Mortal-sandbox-native-build-execution-20261108/verified-native-output/bwrap.stripped.diagnostic.elf'
    return {source:hashlib.sha256((ROOT/source).read_bytes()).hexdigest(),
            helper:hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),binary:p.REVIEWED_SANDBOX_SHA256}

def stage(base):
    """Exclusive copy into a fixed private operator layout; never replace."""
    base=Path(base)
    if not base.is_absolute() or base.resolve(strict=True)!=base or not base.is_dir() or not base.name.startswith(PREFIXES):
        raise ValueError('EXACT_PRIVATE_OPERATOR_DIRECTORY_REQUIRED')
    metadata=base.stat()
    if os.name=='posix' and (metadata.st_uid!=os.geteuid() or stat.S_IMODE(metadata.st_mode)&0o077):
        raise ValueError('PRIVATE_OPERATOR_OWNER_REQUIRED')
    p=policy();content=p._reviewed_bytes();destination=base/'I_Mortal-bwrap'
    if not destination.exists():
        flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0)|getattr(os,'O_CLOEXEC',0)
        fd=os.open(destination,flags,0o600)
        try:
            remaining=memoryview(content)
            while remaining:
                count=os.write(fd,remaining)
                if count<=0:raise ValueError('PUBLIC_OPERATOR_COPY_FAILED')
                remaining=remaining[count:]
        finally:os.close(fd)
        destination.chmod(0o500)
    return p.sandbox_candidate(base,p.REVIEWED_SANDBOX_SHA256)
