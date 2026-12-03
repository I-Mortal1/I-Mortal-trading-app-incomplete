"""I_Mortal trusted supervisor parent-end binding candidate; NOT native admission.

Construct only in the dedicated single-thread supervisor, from its own pipe
creation/spawn topology before bootstrap release. Native preparation must verify
anonymous pipefs and exclusive child/parent endpoints, close unrelated handles,
and bind the same child to independently current account/epoch authority.
Borrowed pipe FDs must remain exclusively owned until retirement; the legacy
response-only mode neither reads/writes nor closes them. The optional exact
owned request endpoint is a separate explicit native-factory transfer, not
adoption of a borrowed FD. It closes only its sole request writer on completion
or retirement. Result/outcome FDs remain borrowed. Native factory acceptance is
still missing; neither mode is production admission. Lifecycle is exclusively owned.
No wire-selected FD, process, authority, account or epoch is admissible.
"""
import inspect
import math
import time
import os
import re
import stat

from market_dispatch import MarketAdmission
from supervisor_child_lifecycle import SupervisorChildLifecycle
from supervisor_request_endpoint import OwnedPublicRequestEndpoint


def _deny():
    raise ValueError('SUPERVISED_PIPE_BINDING_REQUIRED') from None


class SupervisorPipeBinding:
    def __init__(self, *, lifecycle, parent_fds, account_id, epoch_id, authorize_current,
                 request_endpoint=None):
        if (type(lifecycle) is not SupervisorChildLifecycle
                or type(parent_fds) is not tuple or len(parent_fds) != 3
                or any(type(fd) is not int or fd < 3 for fd in parent_fds)
                or len(set(parent_fds)) != 3
                or any(type(v) is not str or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', v) is None
                       for v in (account_id, epoch_id))
                or not inspect.iscoroutinefunction(authorize_current)
                or request_endpoint is not None and type(request_endpoint) is not OwnedPublicRequestEndpoint):
            _deny()
        self._lifecycle, self._fds = lifecycle, parent_fds
        self._account, self._epoch, self._authorize = account_id, epoch_id, authorize_current
        self._closed, self._public_response_claimed = False, False
        self._request_endpoint = request_endpoint
        try:
            if request_endpoint is not None:
                request_endpoint._attach(self, parent_fds[0])
            if not lifecycle.current():
                _deny()
            self._metadata = self._snapshot()
            if not lifecycle.current():
                _deny()
        except Exception:
            self.close()
            _deny()

    def __repr__(self):
        return '<I_Mortal supervised parent pipe binding; redacted>'

    def _snapshot(self):
        import fcntl
        def sample(role, fd):
            if role == 0 and self._request_endpoint is not None:
                return self._request_endpoint._snapshot(self)
            metadata = os.fstat(fd)
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            fdflags = fcntl.fcntl(fd, fcntl.F_GETFD)
            # I_Mortal: FIFO stat metadata alone also accepts named filesystem
            # FIFOs. Require the kernel's anonymous-pipe descriptor target,
            # without opening/reading the target or any descriptor contents.
            # Trusted procfs/native pipefs and exclusive topology admission
            # remain independent requirements; this is defense in depth only.
            target = os.readlink('/proc/self/fd/' + str(fd))
            # Parent writes requests; reads public results and public outcomes.
            expected = os.O_WRONLY if role == 0 else os.O_RDONLY
            if (not stat.S_ISFIFO(metadata.st_mode) or metadata.st_uid != os.geteuid()
                    or target != 'pipe:[' + str(metadata.st_ino) + ']'
                    or flags != (expected | os.O_NONBLOCK) or fdflags != fcntl.FD_CLOEXEC):
                _deny()
            return (metadata.st_dev, metadata.st_ino, metadata.st_mode,
                    metadata.st_uid, metadata.st_gid, flags, fdflags)
        rows = []
        for role, fd in enumerate(self._fds):
            row = sample(role, fd)
            identities = [other[1] if len(other) == 2 and other[0] in ('OPEN','EOF') else other for other in rows]
            identity = row[1] if len(row) == 2 and row[0] in ('OPEN','EOF') else row
            if any(other[:2] == identity[:2] for other in identities):
                _deny()
            rows.append(row)
        # I_Mortal: checking a later role must not hide drift in an earlier one.
        # Re-sample the complete tuple; native exclusive ownership remains
        # mandatory because sequential snapshots are not an atomic FD lock.
        if tuple(sample(role, fd) for role, fd in enumerate(self._fds)) != tuple(rows):
            _deny()
        return tuple(rows)

    def _claim_public_response(self):
        """Trusted single-thread reader ownership only, not peer/auth authority.

        Burn once for this exact binding; never pass this object/method to the
        worker. Independent descriptor ownership/currentness still required.
        """
        if self._closed or self._public_response_claimed:
            return False
        if not self._valid():
            return False
        self._public_response_claimed = True
        return True

    def close(self):
        if not self._closed:
            self._closed = True
            try:
                if self._request_endpoint is not None:
                    self._request_endpoint.close()
            finally:
                # An endpoint-close interrupt must not skip lifecycle retirement.
                self._lifecycle.close()

    def _valid(self):
        try:
            if self._closed or not self._lifecycle.current():
                raise ValueError()
            snapshot = self._snapshot()
            if self._request_endpoint is None:
                matches = snapshot == self._metadata
            else:
                # OPEN may transition once to EOF. The endpoint independently
                # validates its phase; remaining roles must stay physically live.
                matches = (snapshot[1:] == self._metadata[1:]
                    and snapshot[0][1] == self._metadata[0][1]
                    and snapshot[0][0] in ('OPEN','EOF'))
            if not matches or not self._lifecycle.current():
                raise ValueError()
            return True
        except Exception:
            self.close()
            return False

    async def current(self, peer, admission):
        # Foreign callers cannot retire the legitimate owner's binding.
        if (peer is not self or type(admission) is not MarketAdmission
                or any(type(v) is not str for v in (admission.account_id, admission.epoch_id,
                    admission.catalog_id, admission.request_id, admission.request_sha256))
                or any(re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', v) is None
                    for v in (admission.account_id, admission.epoch_id, admission.catalog_id))
                or re.fullmatch(r'[a-f0-9]{32}', admission.request_id) is None
                or re.fullmatch(r'[a-f0-9]{64}', admission.request_sha256) is None
                or type(admission.expires_ms) is not int
                or not 0 < admission.expires_ms <= 9007199254740991
                or admission.snapshot_id is not None and (type(admission.snapshot_id) is not str
                    or re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', admission.snapshot_id) is None)
                or admission.account_id != self._account or admission.epoch_id != self._epoch):
            return False
        try:
            start_wall, start_tick = time.time_ns() // 1_000_000, time.monotonic()
            if (type(start_wall) is not int or start_wall < 0
                    or type(start_tick) not in (int, float)
                    or not math.isfinite(start_tick) or start_tick < 0):
                self.close()
                return False
            # A malformed/expired foreign record must not evict the owner.
            if not start_wall < admission.expires_ms <= start_wall + 5000:
                return False
            end_tick = start_tick + (admission.expires_ms - start_wall) / 1000
            last_wall, last_tick = start_wall, start_tick

            def live():
                nonlocal last_wall, last_tick
                wall, tick = time.time_ns() // 1_000_000, time.monotonic()
                if (type(wall) is not int or wall < last_wall or wall >= admission.expires_ms
                        or type(tick) not in (int, float) or not math.isfinite(tick)
                        or tick < last_tick or tick >= end_tick):
                    return False
                last_wall, last_tick = wall, tick
                return True

            if not self._valid():
                return False
            if not live():
                self.close()
                return False
            # Independent current authority is still mandatory. Local expiry
            # checks do not authenticate a peer/record or cancel stuck native work.
            accepted = await self._authorize(self, admission)
            if accepted is not True or not live() or not self._valid() or not live():
                self.close()
                return False
            return True
        except BaseException:
            self.close()
            raise
