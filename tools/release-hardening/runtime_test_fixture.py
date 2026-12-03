"""Minimal disposable test-source view; never mount the full operator project."""
import hashlib,os,re,stat
from pathlib import Path

FOLDERS=('components/tee-wallet-custody/tests','components/protected-account-recovery')
EXTRA=('components/tee-wallet-custody/tests/inspection_fixture.py','tools/release-hardening/runtime_network_checks.py')
def regular(path):
    if path.resolve()!=path:raise ValueError('FIXTURE_LINK_REJECTED')
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<=before.st_size<=1024*1024:raise ValueError('BOUNDED_REGULAR_FIXTURE_REQUIRED')
        with os.fdopen(os.dup(fd),'rb') as stream:raw=stream.read(1024*1024+1)
        after=os.fstat(fd)
        fields=lambda value:(value.st_dev,value.st_ino,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
        if fields(before)!=fields(after) or len(raw)!=before.st_size or path.resolve()!=path:raise ValueError('FIXTURE_SOURCE_CHANGED')
        return raw
    finally:os.close(fd)
def stage(root,destination):
    root=Path(root);destination=Path(destination)
    if not root.is_absolute() or root.resolve()!=root or not destination.is_absolute() or destination.resolve()!=destination or destination.exists() or destination.is_relative_to(root) or root.is_relative_to(destination):raise ValueError('FRESH_SEPARATE_FIXTURE_REQUIRED')
    names=set(EXTRA)
    for folder in FOLDERS:
        directory=root/folder
        if directory.resolve()!=directory or not directory.is_dir():raise ValueError('CANONICAL_FIXTURE_DIRECTORY_REQUIRED')
        for path in directory.glob('test_*.py'):
            if not re.fullmatch(r'test_[a-z0-9_]+\.py',path.name):raise ValueError('FIXTURE_NAME_REJECTED')
            names.add(path.relative_to(root).as_posix())
    if len(names)>512:raise ValueError('FIXTURE_COUNT_LIMIT')
    destination.mkdir(mode=0o700)
    records={};total=0
    for name in sorted(names):
        raw=regular(root/name);total+=len(raw)
        if total>16*1024*1024:raise ValueError('FIXTURE_BYTE_LIMIT')
        target=destination/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw);target.chmod(0o444)
        records[name]=hashlib.sha256(raw).hexdigest()
    for name,pin in records.items():
        if hashlib.sha256(regular(root/name)).hexdigest()!=pin or hashlib.sha256(regular(destination/name)).hexdigest()!=pin:raise ValueError('FIXTURE_SNAPSHOT_CHANGED')
    return records
