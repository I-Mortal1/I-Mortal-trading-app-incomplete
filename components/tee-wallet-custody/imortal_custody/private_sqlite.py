"""Private state-file setup, no whole-database encryption or hardware claims."""
import os
import sqlite3
import stat
from pathlib import Path
from .common import CustodyDenied

def _check_private_ancestor(mode, owner, current_uid):
    """Pure metadata predicate; not an opened-handle or platform acceptance."""
    if (any(type(v) is not int or v<0 for v in (mode,owner,current_uid))
            or not stat.S_ISDIR(mode) or owner not in (0,current_uid)
            or mode&0o022 and not (owner==0 and mode&stat.S_ISVTX)):
        raise CustodyDenied('PRIVATE_STORE_REQUIRED')


def _configure_private_sqlite(db):
    """Trusted connection setup only; never expose the connection to a harness."""
    if type(db) is not sqlite3.Connection:
        raise CustodyDenied('PRIVATE_SQLITE_POLICY_REQUIRED')
    for name,enabled in (('SQLITE_DBCONFIG_DEFENSIVE',True),
                         ('SQLITE_DBCONFIG_TRUSTED_SCHEMA',False),
                         ('SQLITE_DBCONFIG_WRITABLE_SCHEMA',False),
                         ('SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION',False),
                         ('SQLITE_DBCONFIG_DQS_DDL',False),
                         ('SQLITE_DBCONFIG_DQS_DML',False),
                         ('SQLITE_DBCONFIG_ENABLE_TRIGGER',False),
                         ('SQLITE_DBCONFIG_ENABLE_VIEW',False),
                         ('SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER',False)):
        option=getattr(sqlite3,name)
        db.setconfig(option,enabled)
        if db.getconfig(option) is not enabled:
            raise CustodyDenied('PRIVATE_SQLITE_POLICY_REQUIRED')
    # Dedicated store connections never attach another database or execute
    # triggers. Disable SQLite helper threads; native service/account partition
    # concurrency and load acceptance remain separate requirements.
    for name,limit in (('SQLITE_LIMIT_ATTACHED',0),
                       ('SQLITE_LIMIT_TRIGGER_DEPTH',0),
                       ('SQLITE_LIMIT_WORKER_THREADS',0)):
        option=getattr(sqlite3,name)
        db.setlimit(option,limit)
        if db.getlimit(option)!=limit:
            raise CustodyDenied('PRIVATE_SQLITE_POLICY_REQUIRED')
    # Match the native clients' query-temporary-storage policy. This does not
    # encrypt the database or remove explicit rollback/WAL persistence.
    if db.execute("SELECT sqlite_compileoption_used('TEMP_STORE=0')").fetchall()!=[(0,)]:
        raise CustodyDenied('PRIVATE_SQLITE_POLICY_REQUIRED')
    db.execute('PRAGMA temp_store=MEMORY')
    if db.execute('PRAGMA temp_store').fetchall()!=[(2,)]:
        raise CustodyDenied('PRIVATE_SQLITE_POLICY_REQUIRED')


def _open_existing_private_sqlite(path):
    """Trusted existing-file open only; enrollment creates files explicitly."""
    try:
        return sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=5,check_same_thread=False)
    except sqlite3.Error:
        raise CustodyDenied('PRIVATE_STORE_REQUIRED') from None


def _check_private_sidecars(path):
    """Reject unsafe existing SQLite companions before opening the database.

    Trusted POSIX broker only; this does not retain VFS identity or defeat races.
    Only explicit missing-file errors mean absence; all other metadata failures deny.
    """
    for suffix in ('-wal','-shm','-journal'):
        try:
            metadata=Path(str(path)+suffix).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise CustodyDenied('PRIVATE_STORE_REQUIRED') from None
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid!=os.getuid()
                or metadata.st_nlink!=1 or stat.S_IMODE(metadata.st_mode)&0o077):
            raise CustodyDenied('PRIVATE_STORE_REQUIRED')


def connect_private(path,*,create=False,exclusive=False):
    if (type(create) is not bool or type(exclusive) is not bool
            or type(path) not in (str,type(Path()))):
        raise CustodyDenied('PRIVATE_STORE_REQUIRED')
    if exclusive and not create:raise CustodyDenied('EXCLUSIVE_CREATION_REQUIRED')
    p=Path(path)
    if os.name!='posix' or not p.is_absolute() or p.parent.resolve()!=p.parent:
        raise CustodyDenied('PRIVATE_STORE_REQUIRED')
    parent=p.parent.stat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.getuid() or stat.S_IMODE(parent.st_mode)&0o077:
        raise CustodyDenied('PRIVATE_STORE_REQUIRED')
    # A private leaf directory is insufficient if another unprivileged account
    # can replace it through a writable ancestor. Root-owned sticky /tmp is
    # permitted; all other writable/unowned ancestors fail closed. Metadata
    # checks are not a retained dirfd/opened-SQLite identity or race proof.
    for ancestor in p.parent.parents:
        metadata=ancestor.lstat()
        _check_private_ancestor(metadata.st_mode,metadata.st_uid,os.getuid())
    # Orphan sidecars can exist even when the database does not. Reject them
    # before enrollment creates any file; never delete/repair on denial.
    _check_private_sidecars(p)
    if exclusive:
        if not create:raise CustodyDenied('EXCLUSIVE_CREATION_REQUIRED')
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW,0o600);os.close(fd)
    if p.exists() or p.is_symlink():
        f=p.lstat()
        if not stat.S_ISREG(f.st_mode) or f.st_uid!=os.getuid() or f.st_nlink!=1 or stat.S_IMODE(f.st_mode)&0o077:
            raise CustodyDenied('PRIVATE_STORE_REQUIRED')
    elif create:
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW,0o600);os.close(fd)
    else:raise CustodyDenied('STORE_ENROLLMENT_REQUIRED')
    _check_private_sidecars(p)
    db=_open_existing_private_sqlite(p)
    try:
        _configure_private_sqlite(db)
        if db.execute('PRAGMA journal_mode=WAL').fetchone()!=('wal',):raise ValueError()
        db.execute('PRAGMA synchronous=FULL');db.execute('PRAGMA busy_timeout=5000')
        if db.execute('PRAGMA synchronous').fetchone()!=(2,):raise ValueError()
        if db.execute('PRAGMA busy_timeout').fetchone()!=(5000,):raise ValueError()
        return db
    except BaseException as failure:
        try:db.close()
        except BaseException:
            raise CustodyDenied('PRIVATE_SQLITE_CLOSE_UNCERTAIN') from None
        if isinstance(failure,Exception):
            raise CustodyDenied('PRIVATE_SQLITE_POLICY_REQUIRED') from None
        raise
