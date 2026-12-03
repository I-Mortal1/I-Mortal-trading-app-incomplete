"""I_Mortal Linux CPython3.12 supervisor loop candidate; never an agent API.

Anonymous public wake bytes only. No network/socket/process fallback. Exact
CPython/native admission and independent watchdog remain separate requirements.
"""
import asyncio
import errno
import os
import sys
import threading


class _WakeEnd:
    def __init__(self, fd, *, writer):
        self._fd, self._writer = fd, writer
        self._lock = threading.Lock()

    def fileno(self):
        return self._fd

    def close(self):
        with self._lock:
            fd, self._fd = self._fd, -1
            if fd >= 0:
                os.close(fd)

    def recv(self, size):
        if self._writer or size != 4096:
            raise ValueError('SUPERVISOR_WAKE_PIPE_REQUIRED')
        with self._lock:
            if self._fd < 0:
                raise OSError(errno.EBADF, 'SUPERVISOR_WAKE_PIPE_RETIRED')
            return os.read(self._fd, size)

    def send(self, data):
        if not self._writer or type(data) is not bytes or data != b'\0':
            raise ValueError('SUPERVISOR_WAKE_PIPE_REQUIRED')
        with self._lock:
            if self._fd < 0:
                raise OSError(errno.EBADF, 'SUPERVISOR_WAKE_PIPE_RETIRED')
            return os.write(self._fd, data)


class SupervisorPipeEventLoop(asyncio.SelectorEventLoop):
    def __init__(self):
        if (sys.platform != 'linux' or sys.implementation.name != 'cpython'
                or sys.version_info[:2] != (3, 12) or not hasattr(os, 'pipe2')
                or os.getuid() == 0 or os.getuid() != os.geteuid()):
            # Base loop was not initialized; avoid invoking its destructor.
            self._closed = True
            raise ValueError('LINUX_PY312_SUPERVISOR_LOOP_REQUIRED')
        super().__init__()

    def _make_self_pipe(self):
        # Inherited CPython3.12 drain/write/close logic uses these small private
        # adapters. No socketpair creation or mutable global socket monkeypatch.
        read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        reader, writer = _WakeEnd(read_fd, writer=False), _WakeEnd(write_fd, writer=True)
        self._ssock, self._csock = reader, writer
        counted = False
        try:
            if read_fd < 3 or write_fd < 3:
                raise ValueError('SUPERVISOR_WAKE_PIPE_REQUIRED')
            self._internal_fds += 1
            counted = True
            self._add_reader(read_fd, self._read_from_self)
        except BaseException:
            try:
                reader.close()
            finally:
                writer.close()
            self._ssock = self._csock = None
            if counted:
                self._internal_fds -= 1
            raise

    def add_signal_handler(self, *args, **kwargs):
        # Signal/lifecycle control belongs to the independent native supervisor.
        raise ValueError('NATIVE_SUPERVISOR_SIGNAL_AUTHORITY_REQUIRED')

    def _close_self_pipe(self):
        reader, writer = self._ssock, self._csock
        if reader is None:
            return
        self._ssock = self._csock = None
        try:
            self._remove_reader(reader.fileno())
        finally:
            try:
                reader.close()
            finally:
                try:
                    writer.close()
                finally:
                    self._internal_fds -= 1


def make_supervisor_event_loop():
    """Trusted bootstrap factory only; do not install a global model loop policy."""
    return SupervisorPipeEventLoop()
