"""I_Mortal staged analysis namespace policy; not an approved production launcher.

Trusted operator composition only. Never expose this argv producer to a model.
Only a verified image extracted into a private diagnostic directory is accepted.
Client/device integration, independent admission and cgroup acceptance are pending.
"""
import os
import stat
import hashlib
import re
import struct
from pathlib import Path


REVIEWED_SANDBOX_SHA256 = '8b2360e9631a4aa256667bf402da4c0bcac03f624c9108a3a3bbf908967d160b'


def _candidate_bytes(path, digest, *, readonly):
    """Snapshot a fixed public dependency, not independent launch admission.

    Trusted operator only: digest must come from reviewed dependency provenance,
    never a model/provider/request. A later argv-path exec still needs immutable
    point-of-use/native admission; this function never executes any code.
    """
    if type(digest) is not str or not re.fullmatch('[a-f0-9]{64}', digest):
        raise ValueError('EXACT_PUBLIC_SANDBOX_DIGEST_REQUIRED')
    if path.resolve(strict=True) != path:
        raise ValueError('CANONICAL_PUBLIC_SANDBOX_REQUIRED')
    before = path.lstat()
    def valid(metadata):
        return (stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
            and not metadata.st_mode & (0o7222 if readonly else 0o7000) and 64 <= metadata.st_size <= 1024*1024
            and not getattr(metadata,'st_file_attributes',0) & 0x400
            and (os.name != 'posix' or metadata.st_uid in (0,os.geteuid())))
    if not valid(before):
        raise ValueError('BOUNDED_READONLY_PUBLIC_SANDBOX_REQUIRED')
    flags = os.O_RDONLY | getattr(os,'O_NOFOLLOW',0) | getattr(os,'O_NONBLOCK',0) | getattr(os,'O_CLOEXEC',0) | getattr(os,'O_BINARY',0)
    descriptor = os.open(path,flags)
    identity = lambda item:(item.st_dev,item.st_ino,item.st_mode,item.st_nlink,
        item.st_size,item.st_mtime_ns,item.st_uid,item.st_gid)
    try:
        opened = os.fstat(descriptor)
        if not valid(opened) or identity(before) != identity(opened):
            raise ValueError('PUBLIC_SANDBOX_CHANGED')
        content = bytearray()
        while chunk := os.read(descriptor,min(65536,1024*1024+1-len(content))):
            content.extend(chunk)
            if len(content)>1024*1024:
                raise ValueError('PUBLIC_SANDBOX_SIZE_BOUND')
        after = os.fstat(descriptor)
        if (identity(opened) != identity(after) or opened.st_ctime_ns != after.st_ctime_ns
            or identity(after) != identity(path.lstat()) or path.resolve(strict=True) != path
            or len(content) != opened.st_size or hashlib.sha256(content).hexdigest() != digest):
            raise ValueError('PUBLIC_SANDBOX_CHANGED_OR_MISMATCHED')
        # Only the reviewed Linux x86_64 PIE dependency shape is staged here.
        # Complete ELF/loader/LSM/image checks are separate mandatory acceptance.
        if content[:7] != b'\x7fELF\x02\x01\x01' or struct.unpack_from('<HHI',content,16) != (3,62,1):
            raise ValueError('PUBLIC_SANDBOX_ELF_PROFILE_REQUIRED')
    finally:
        os.close(descriptor)
    return bytes(content)


def sandbox_candidate(fixture, digest):
    path = fixture/'I_Mortal-bwrap'
    _candidate_bytes(path,digest,readonly=True)
    return str(path)


def _reviewed_bytes():
    # Fixed public diagnostic dependency, not a production approval or user path.
    root = Path(__file__).resolve().parents[2]
    source = root/'artifacts/I_Mortal-sandbox-native-build-execution-20261108/verified-native-output/bwrap.stripped.diagnostic.elf'
    return _candidate_bytes(source,REVIEWED_SANDBOX_SHA256,readonly=False)


def reviewed_sandbox_digest():
    """Operator preflight only. No compilation, execution or credential lookup."""
    _reviewed_bytes()
    return REVIEWED_SANDBOX_SHA256


def _layout(root, fixture):
    root, fixture = Path(root), Path(fixture)
    for path in (root, fixture):
        if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir():
            raise ValueError('CANONICAL_DIAGNOSTIC_DIRECTORY_REQUIRED')
    container = root.parent.parent.parent
    if (root.name != 'node' or root.parent.name != 'roots' or root.parent.parent.name != 'image'
            or not container.name.startswith('I_Mortal-analysis-') or fixture != container/'fixture'):
        raise ValueError('PRIVATE_IMAGE_DIAGNOSTIC_LAYOUT_REQUIRED')
    metadata = container.stat()
    if os.name == 'posix' and (metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) & 0o077):
        raise ValueError('PRIVATE_DIAGNOSTIC_OWNER_REQUIRED')
    for name in ('usr','lib','lib64','etc','opt'):
        path = root/name
        if path.resolve(strict=True) != path or not path.is_dir():
            raise ValueError('EXACT_IMAGE_ROLE_DIRECTORY_REQUIRED')
    return root,fixture


def stage_reviewed_sandbox(root, fixture):
    """Copy only the fixed public dependency into an exact private fixture.

    This is a trusted operator file-copy tool, NEVER an app/model callback.
    Existing wrong/writable candidates deny; they are not replaced or deleted.
    """
    root,fixture = _layout(root,fixture)
    content = _reviewed_bytes()
    destination = fixture/'I_Mortal-bwrap'
    if destination.exists():
        sandbox_candidate(fixture,REVIEWED_SANDBOX_SHA256)
        return REVIEWED_SANDBOX_SHA256
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os,'O_NOFOLLOW',0) | getattr(os,'O_CLOEXEC',0) | getattr(os,'O_BINARY',0)
    descriptor = os.open(destination,flags,0o600)
    try:
        remaining = memoryview(content)
        while remaining:
            amount = os.write(descriptor,remaining)
            if amount<=0:
                raise ValueError('PUBLIC_SANDBOX_COPY_FAILED')
            remaining = remaining[amount:]
    finally:
        os.close(descriptor)
    destination.chmod(0o500)
    sandbox_candidate(fixture,REVIEWED_SANDBOX_SHA256)
    return REVIEWED_SANDBOX_SHA256


def require_diagnostic_openssl(root):
    """Snapshot fixed public configuration before argv release, not live admission."""
    path = root/'etc/imortal/openssl.cnf'
    if path.resolve(strict=True) != path:
        raise ValueError('IMAGE_OPENSSL_CONFIGURATION_REQUIRED')
    fd = os.open(path, os.O_RDONLY | getattr(os,'O_NOFOLLOW',0)
        | getattr(os,'O_NONBLOCK',0) | getattr(os,'O_CLOEXEC',0) | getattr(os,'O_BINARY',0))
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_mode & 0o222 or before.st_size != 262:
            raise ValueError('IMAGE_OPENSSL_CONFIGURATION_REQUIRED')
        data = os.read(fd,263)
        after = os.fstat(fd)
        identity = lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns)
        current = path.lstat()
        # Windows fstat/lstat can report different legacy ctime semantics.
        # Preserve descriptor ctime stability everywhere and path ctime on POSIX.
        if (identity(before) != identity(after) or before.st_ctime_ns != after.st_ctime_ns
                or identity(after) != identity(current)
                or (os.name=='posix' and after.st_ctime_ns != current.st_ctime_ns)
                or path.resolve(strict=True) != path
                or hashlib.sha256(data).hexdigest() != '931536f3c428778d5522ef52b8e6cdc0b70949061cfc1b283a8aafa4a2bd4a61'):
            raise ValueError('IMAGE_OPENSSL_CONFIGURATION_REQUIRED')
    finally:
        os.close(fd)


def command(root, fixture, sandbox_sha256=None):
    root,fixture = _layout(root,fixture)
    require_diagnostic_openssl(root)
    binary = sandbox_candidate(fixture,sandbox_sha256)
    args = [binary, '--unshare-all', '--unshare-net', '--unshare-user', '--die-with-parent',
            '--new-session', '--clearenv', '--cap-drop', 'ALL', '--disable-userns',
            '--assert-userns-disabled', '--tmpfs', '/']
    for name in ('usr', 'lib', 'lib64', 'etc', 'opt'):
        path = root/name
        if path.resolve(strict=True) != path or not path.is_dir():
            raise ValueError('EXACT_IMAGE_ROLE_DIRECTORY_REQUIRED')
        args += ['--ro-bind', str(path), '/'+name]
    args += ['--ro-bind', str(fixture), '/test', '--proc', '/proc', '--dev', '/dev',
             '--dir', '/tmp', '--dir', '/state', '--dir', '/tmp/empty-certs',
             '--setenv', 'PATH', '/usr/bin', '--setenv', 'LANG', 'C',
             '--setenv', 'SSL_CERT_FILE', '/etc/imortal/ca-bundle.pem',
             '--setenv', 'SSL_CERT_DIR', '/tmp/empty-certs',
             '--setenv', 'OPENSSL_CONF', '/etc/imortal/openssl.cnf',
             '--chdir', '/test', '--remount-ro', '/dev', '--remount-ro', '/proc',
             '--remount-ro', '/', '--']
    return args


def node_flags():
    # No writable state, child processes, native addons or code-generation grants.
    return ['/usr/bin/node', '--jitless', '--disallow-code-generation-from-strings',
            '--disable-proto=throw', '--no-addons', '--no-global-search-paths',
            '--disable-sigusr1', '--report-exclude-env', '--report-exclude-network',
            '--zero-fill-buffers', '--permission', '--allow-fs-read=/opt/imortal-receiver',
            '--allow-fs-read=/test', '--allow-fs-read=/etc/imortal/openssl.cnf',
            '--allow-fs-read=/etc/imortal/ca-bundle.pem', '--use-openssl-ca',
            '--openssl-shared-config', '--openssl-config=/etc/imortal/openssl.cnf']
