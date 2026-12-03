"""I_Mortal trusted owned-request endpoint candidate; NOT native admission.

Only an admitted native factory may transfer sole writer ownership here. Local
metadata cannot prove that topology or authority. Never give this object/FD to a
model. Borrowed request descriptors must not be wrapped to pretend ownership.
"""
import hashlib
import os
import stat
import sys
import threading

from market_dispatch import MarketAdmission
from market_request_frame import encode_market_request_frame


def _deny():
    raise ValueError('OWNED_PUBLIC_REQUEST_ENDPOINT_REQUIRED') from None


class _WriterBackpressure(BlockingIOError):
    """Internal fixed-writer retry signal, never a wire authorization."""


def _owned_operation(operation):
    # Trusted same-thread serialization only, not a native lock/authority.
    # Only the fixed writer operation may report ordinary pipe backpressure.
    allows_backpressure = operation.__name__ == '_write_next'
    def invoke(self, *args, **kwargs):
        self._owner_required()
        if self._retired:
            self.close()
            _deny()
        if self._busy:
            self._retired, self._phase = True, 'RETIRED'
            _deny()
        self._busy = True
        try:
            result = operation(self, *args, **kwargs)
            if self._retired:
                _deny()
            return result
        except _WriterBackpressure:
            if not allows_backpressure:
                self._retired, self._phase = True, 'RETIRED'
            raise
        except BaseException:
            # Drift/validation/cancellation is sticky; restoring the sampled
            # resource must not resurrect a previously failed endpoint.
            self._retired = True
            if self._phase != 'UNCERTAIN':
                self._phase = 'RETIRED'
            raise
        finally:
            self._busy = False
            if self._retired:
                self.close()
    return invoke


class OwnedPublicRequestEndpoint:
    __slots__ = ('_fd', '_original_fd', '_owner', '_thread', '_identity',
                 '_binding', '_phase', '_grant', '_frame', '_offset', '_digest',
                 '_busy', '_retired', '_conversation_registry')

    def __init__(self, owned_fd):
        # This argument is an operator/native-factory ownership transfer,
        # never a wire argument or authorization assertion.
        if (sys.platform != 'linux' or type(owned_fd) is not int
                or owned_fd < 3 or os.getuid() == 0 or os.getuid() != os.geteuid()):
            _deny()
        self._fd = self._original_fd = owned_fd
        self._owner, self._thread = os.getpid(), threading.current_thread()
        self._binding, self._phase, self._grant = None, 'NEW', None
        self._frame, self._offset, self._digest = None, 0, None
        self._busy, self._retired = False, False
        self._conversation_registry = None
        try:
            self._identity = self._initialize_identity()
        except BaseException:
            self.close()
            raise

    def __repr__(self):
        return '<I_Mortal owned public request endpoint; redacted>'

    def _owner_required(self):
        if os.getpid() != self._owner or threading.current_thread() is not self._thread:
            # Invalidate immediately; only the owner may close its descriptor.
            self._retired, self._phase = True, 'RETIRED'
            _deny()

    @_owned_operation
    def _initialize_identity(self):
        return self._sample()

    def _sample(self):
        import fcntl
        self._owner_required()
        info = os.fstat(self._fd)
        flags = fcntl.fcntl(self._fd, fcntl.F_GETFL)
        fdflags = fcntl.fcntl(self._fd, fcntl.F_GETFD)
        if (not stat.S_ISFIFO(info.st_mode) or info.st_uid != os.geteuid()
                or flags != os.O_WRONLY | os.O_NONBLOCK
                or fdflags != fcntl.FD_CLOEXEC
                or os.readlink('/proc/self/fd/' + str(self._fd)) != 'pipe:[' + str(info.st_ino) + ']'):
            _deny()
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, flags, fdflags)

    @_owned_operation
    def _attach(self, binding, fd):
        self._owner_required()
        if self._binding is not None or self._phase != 'NEW' or fd != self._original_fd:
            _deny()
        if self._sample() != self._identity:
            _deny()
        self._binding, self._phase = binding, 'OPEN'

    @_owned_operation
    def _snapshot(self, binding):
        return self._snapshot_unlocked(binding)

    def _snapshot_unlocked(self, binding):
        self._owner_required()
        if binding is not self._binding:
            _deny()
        if self._phase == 'OPEN':
            if self._sample() != self._identity:
                _deny()
        elif self._phase == 'EOF':
            if self._fd != -1 or self._frame is not None or self._grant is None:
                _deny()
        else:
            _deny()
        # Tagged historical identity after EOF, never a claimed live descriptor.
        return self._phase, self._identity

    @_owned_operation
    def _begin(self, binding, grant, request_wire):
        self._snapshot_unlocked(binding)
        if self._phase != 'OPEN' or self._grant is not None or type(grant) is not MarketAdmission:
            _deny()
        frame = encode_market_request_frame(request_wire)
        digest = hashlib.sha256(request_wire).hexdigest()
        if type(grant.request_sha256) is not str or grant.request_sha256 != digest:
            _deny()
        self._grant, self._frame, self._digest = grant, frame, digest

    @_owned_operation
    def _begin_conversation(self, binding, registry, exchange, *, now_ms):
        from analysis_conversation_frame import OutstandingAnalysisExchange

        self._snapshot_unlocked(binding)
        if (self._phase != 'OPEN' or self._grant is not None
                or type(registry) is not OutstandingAnalysisExchange):
            _deny()
        frame = registry.take_request_frame(exchange, now_ms=now_ms)
        self._grant, self._frame = exchange, frame
        self._digest = exchange.frame_sha256
        self._conversation_registry = registry

    @_owned_operation
    def _write_next(self, binding, grant, *, now_ms=None):
        self._snapshot_unlocked(binding)
        if self._phase != 'OPEN' or grant is not self._grant or type(self._frame) is not bytes:
            _deny()
        if self._conversation_registry is not None:
            self._conversation_registry.require_claimed(grant, now_ms=now_ms)
        if self._offset >= len(self._frame):
            return True
        # Caller rechecks independent current authority before/after this fixed
        # nonblocking effect. No caller-selected FD or payload is accepted here.
        remaining = self._frame[self._offset:self._offset + 4096]
        try:
            count = os.write(self._fd, remaining)
        except BlockingIOError:
            raise _WriterBackpressure('PUBLIC_REQUEST_PIPE_WOULD_BLOCK') from None
        except BaseException:
            self._retired, self._phase = True, 'RETIRED'
            raise
        if self._retired or self._phase != 'OPEN':
            _deny()
        if type(count) is not int or not 0 < count <= len(remaining):
            _deny()
        self._offset += count
        return self._offset == len(self._frame)

    @_owned_operation
    def _finish(self, binding, grant, *, now_ms=None):
        self._snapshot_unlocked(binding)
        if (self._phase != 'OPEN' or grant is not self._grant
                or type(self._frame) is not bytes or self._offset != len(self._frame)):
            _deny()
        if self._conversation_registry is not None:
            self._conversation_registry.require_claimed(grant, now_ms=now_ms)
        # Forget the number before close. A close error is UNCERTAIN and must
        # never trigger a second close of a potentially recycled descriptor.
        fd, self._fd, self._phase = self._fd, -1, 'UNCERTAIN'
        try:
            os.close(fd)
        except BaseException:
            self._frame = None
            raise
        if self._retired or self._phase != 'UNCERTAIN':
            _deny()  # Reentrant retirement must not be replaced by EOF.
        self._frame, self._phase = None, 'EOF'

    @_owned_operation
    def _completed_for(self, binding, grant):
        return (self._snapshot_unlocked(binding)[0] == 'EOF' and grant is self._grant
                and self._digest == grant.request_sha256)

    @_owned_operation
    def _confirm_conversation_delivery(self, binding, registry, exchange, *, now_ms):
        from analysis_conversation_frame import OutstandingAnalysisExchange

        if (type(registry) is not OutstandingAnalysisExchange
                or registry is not self._conversation_registry
                or self._snapshot_unlocked(binding)[0] != 'EOF'
                or exchange is not self._grant
                or self._digest != exchange.frame_sha256):
            _deny()
        registry.confirm_request_delivery(exchange, now_ms=now_ms)

    def close(self):
        self._retired = True
        if self._phase != 'UNCERTAIN':
            self._phase = 'RETIRED'
        if (os.getpid() != self._owner or threading.current_thread() is not self._thread
                or self._busy):
            return
        self._frame = None
        registry, self._conversation_registry = self._conversation_registry, None
        fd, self._fd = self._fd, -1
        try:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    # A forgotten descriptor number must never be closed twice.
                    self._phase = 'UNCERTAIN'
                except BaseException:
                    self._phase = 'UNCERTAIN'
                    raise
        finally:
            if registry is not None:
                registry.retire()
