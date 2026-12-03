"""I_Mortal UNSELECTED three-channel verifier cgroup transfer validator, no launch or writes.

The native factory must place the child in its dedicated cgroup at creation,
freeze it before transfer, prevent migration/delegation and retain all handles.
These observations are not independent instruction admission or a TEE receipt.
Never expose this validator or its descriptors to an app/model/customer lane.
"""
import ctypes
import fcntl
import os
import re
import stat
import sys


class _Fsid(ctypes.Structure):
    _fields_ = [('value', ctypes.c_int * 2)]


class _Statfs64(ctypes.Structure):
    _fields_ = [('kind', ctypes.c_long), ('block_size', ctypes.c_long),
                ('blocks', ctypes.c_ulong), ('free', ctypes.c_ulong),
                ('available', ctypes.c_ulong), ('files', ctypes.c_ulong),
                ('free_files', ctypes.c_ulong), ('fsid', _Fsid),
                ('name_length', ctypes.c_long), ('fragment', ctypes.c_long),
                ('flags', ctypes.c_long), ('spare', ctypes.c_long * 4)]


def _metadata(fd):
    return (os.fstat(fd).st_dev, os.fstat(fd).st_ino)


def _read_fixed(directory, name, maximum):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=directory)
    try:
        raw = os.read(fd, maximum + 1)
        if len(raw) > maximum:
            raise ValueError()
        return raw
    finally:
        os.close(fd)


def validate_verifier_cgroup_transfer(directory, pidfd, events, kill, payload, machine_status, stderr):
    """Fixed metadata-only checks; success does not confer runtime admission.

    Supports Linux LP64 only. Other ABIs fail closed rather than guessing the
    native statfs layout. Descriptor and process ownership must already be
    exclusive; before/after observations cannot independently prevent races.
    Factory and outer watchdog retain responsibility on any exception.
    """
    try:
        fds = (directory, pidfd, events, kill, payload, machine_status, stderr)
        if (sys.platform != 'linux' or ctypes.sizeof(ctypes.c_long) != 8
                or ctypes.sizeof(ctypes.c_void_p) != 8
                or any(type(fd) is not int or fd < 3 for fd in fds)
                or len(set(fds)) != 7):
            raise ValueError()
        before = tuple(_metadata(fd) for fd in fds)
        if len(set(before[4:])) != 3:
            raise ValueError()  # Different numbers must not alias one pipe.
        for fd in fds:
            if not fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC:
                raise ValueError()
        directory_info = os.fstat(directory)
        if (not stat.S_ISDIR(directory_info.st_mode)
                or directory_info.st_uid != 0 or directory_info.st_mode & 0o022):
            raise ValueError()
        libc = ctypes.CDLL(None, use_errno=True)
        call = libc.fstatfs
        call.argtypes = [ctypes.c_int, ctypes.POINTER(_Statfs64)]
        call.restype = ctypes.c_int
        fs = _Statfs64()
        if call(directory, ctypes.byref(fs)) != 0 or fs.kind != 0x63677270:
            raise ValueError()  # CGROUP2_SUPER_MAGIC, not a directory lookalike.
        location = os.readlink('/proc/self/fd/' + str(directory))
        if not re.fullmatch(r'/sys/fs/cgroup/I_Mortal-operator-diagnostic-[0-9a-f]{32}', location):
            raise ValueError()
        for name, fd, access in [('cgroup.events', events, os.O_RDONLY),
                                  ('cgroup.kill', kill, os.O_WRONLY)]:
            named = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if (not stat.S_ISREG(named.st_mode)
                    or (named.st_dev, named.st_ino) != _metadata(fd)
                    or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != access):
                raise ValueError()
        for fd in (payload, machine_status, stderr):
            if (not stat.S_ISFIFO(os.fstat(fd).st_mode)
                    or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY):
                raise ValueError()
        if _read_fixed(directory, 'cgroup.type', 32) != b'domain\n':
            raise ValueError()
        raw_events = os.pread(events, 257, 0)
        if len(raw_events) > 256:
            raise ValueError()
        lines = raw_events.splitlines()
        if lines.count(b'populated 1') != 1 or lines.count(b'frozen 1') != 1:
            raise ValueError()
        if any(line.startswith(b'populated ') and line != b'populated 1'
               or line.startswith(b'frozen ') and line != b'frozen 1' for line in lines):
            raise ValueError()
        # Confirm a retained direct-child pidfd; do not signal a numeric PID.
        os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        info_fd = os.open('/proc/self/fdinfo/' + str(pidfd),
                          os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            info = os.read(info_fd, 1025)
            if len(info) > 1024:
                raise ValueError()
        finally:
            os.close(info_fd)
        matches = re.findall(rb'^Pid:\s*([0-9]+)\s*$', info, flags=re.MULTILINE)
        if len(matches) != 1 or int(matches[0]) <= 1:
            raise ValueError()
        pid = matches[0]
        if _read_fixed(directory, 'cgroup.procs', 64).strip() != pid:
            raise ValueError()
        # A dedicated initial transfer must not hide a populated sub-cgroup.
        with os.scandir(directory) as entries:
            for index, entry in enumerate(entries):
                if index >= 128 or entry.is_dir(follow_symlinks=False):
                    raise ValueError()
        if tuple(_metadata(fd) for fd in fds) != before:
            raise ValueError()
    except Exception:
        raise ValueError('I_Mortal_VERIFIER_CGROUP_TRANSFER_DENIED') from None
