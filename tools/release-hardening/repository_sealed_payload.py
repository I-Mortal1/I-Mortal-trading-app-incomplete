"""I_Mortal unselected Linux public-payload storage, not verifier provenance.

Only an independently admitted owner may compose this with its verifier output.
Any caller can copy arbitrary bytes into sealed storage; sealing authenticates
neither signer nor source. No process, path, network or signature operations.
"""
from contextlib import contextmanager
import os
import stat
import sys

MAX_PAYLOAD_BYTES = 512 * 1024
# Linux UAPI memfd.h. Require non-executable sealed storage, with no fallback
# to executable/default memfd semantics on an unsupported kernel.
MFD_NOEXEC_SEAL = 0x0008
F_SEAL_EXEC = 0x0020


def _deny():
    raise ValueError('REPOSITORY_SEALED_PAYLOAD_DENIED')


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_sealed_payload(fd):
    """Bounded snapshot only; descriptor possession is not trusted admission."""
    if sys.platform != 'linux' or type(fd) is not int or fd < 3:
        _deny()
    import fcntl
    required = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
                | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL | F_SEAL_EXEC)
    before = os.fstat(fd)
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 0
            or before.st_uid != os.geteuid()
            or stat.S_IMODE(before.st_mode) != 0o400
            or not 1 <= before.st_size <= MAX_PAYLOAD_BYTES
            or os.get_inheritable(fd)
            or fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required != required):
        _deny()
    chunks = []
    offset = 0
    while offset < before.st_size:
        value = os.pread(fd, min(4096, before.st_size - offset), offset)
        if type(value) is not bytes or not 1 <= len(value) <= min(4096, before.st_size - offset):
            _deny()
        chunks.append(value)
        offset += len(value)
    if (_identity(before) != _identity(os.fstat(fd))
            or os.get_inheritable(fd)
            or fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required != required):
        _deny()
    return b''.join(chunks)


@contextmanager
def owned_sealed_payload(payload):
    """Own one non-inheritable data descriptor until the trusted owner exits.

    Caller must not close, replace, inherit or retain the yielded descriptor.
    Native identity/alias ownership and external hard watchdog remain separate
    requirements. No parser or authorization callback executes in this helper.
    """
    if (sys.platform != 'linux' or type(payload) is not bytes
            or not 1 <= len(payload) <= MAX_PAYLOAD_BYTES):
        _deny()
    import fcntl
    fd = os.memfd_create('I_Mortal-public-repository-payload',
                         os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL)
    try:
        if type(fd) is not int or fd < 3:
            _deny()
        offset = 0
        while offset < len(payload):
            value = os.pwrite(fd, payload[offset:offset + 4096], offset)
            if type(value) is not int or not 1 <= value <= min(4096, len(payload) - offset):
                _deny()
            offset += value
        os.fchmod(fd, 0o400)
        required = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
                    | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, required)
        if read_sealed_payload(fd) != payload:
            _deny()
        yield fd
    finally:
        # Cleanup failure propagates; no acknowledgement of completed ownership.
        os.close(fd)
