"""I_Mortal unselected three-pipe reader; no launcher or signature authority.

Only a separately admitted protected owner may supply the retained descriptors.
Python callbacks or descriptor integers do not establish that admission. No
command, path, credential, keyring, signer selection or network API is exposed.
"""
import math
import os
import stat
import time

from repository_verifier_output import VerifierOutputCollector, READ_CHUNK_BYTES


class VerifierPipeDenied(RuntimeError):
    pass


def _now():
    value = time.monotonic()
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED')
    return value


def collect_verifier_pipes(owner, fds, *, timeout, payload_limit, status_limit,
                           error_limit, aggregate_limit):
    """Return public byte snapshots only after success, EOF and owned cleanup.

    fds is exactly (payload, machine-status, stderr). Owner methods must be
    nonblocking/bounded: validate_pipes(fds) checks exact retained pipe/process
    ownership; poll() returns None or the confirmed integer exit status;
    retire_and_reap(deadline) retires the owned tree and closes/reaps its handles
    even after child exit. This function never closes caller integers itself.
    retire_and_reap must attempt owned retirement even with an expired deadline
    (0.0 when this reader cannot obtain valid time); expiry must not skip cleanup.
    External watchdog enforcement is required if an OS/owner call stalls.
    Returned bytes have not passed signature, signer, scope or freshness checks.
    """
    collector = None
    result = None
    accepted = False
    cleanup_ok = False
    try:
        if (type(fds) is not tuple or len(fds) != 3
                or any(type(fd) is not int or fd < 3 for fd in fds)
                or len(set(fds)) != 3
                or type(timeout) not in (int, float) or not math.isfinite(timeout)
                or not 0 < timeout <= 30):
            raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED')
        collector = VerifierOutputCollector(
            payload_limit=payload_limit, status_limit=status_limit,
            error_limit=error_limit, aggregate_limit=aggregate_limit)
        started = _now()
        last = started
        deadline = started + timeout

        def current():
            nonlocal last
            value = _now()
            if value < last or value >= deadline:
                raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED')
            last = value
            return value

        if owner.validate_pipes(fds) is not True:
            raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED')
        current()
        for fd in fds:
            if not stat.S_ISFIFO(os.fstat(fd).st_mode):
                raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED')
            os.set_blocking(fd, False)
            if os.get_blocking(fd):
                raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED')
        opened = {0, 1, 2}
        while True:
            current()
            progress = False
            for channel in range(3):
                if channel not in opened:
                    continue
                current()
                if owner.validate_pipes(fds) is not True:
                    raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED')
                current()
                try:
                    chunk = os.read(fds[channel], READ_CHUNK_BYTES)
                except (BlockingIOError, InterruptedError):
                    continue
                current()
                if type(chunk) is not bytes:
                    raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED')
                if chunk:
                    collector.feed(channel, chunk)
                else:
                    collector.eof(channel)
                    opened.remove(channel)
                progress = True
            status = owner.poll()
            current()
            if owner.validate_pipes(fds) is not True:
                raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED')
            current()
            if status is not None and (type(status) is not int or status != 0):
                raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED')
            if type(status) is int and status == 0 and not opened:
                result = collector.finish()
                accepted = True
                break
            if not progress:
                time.sleep(min(0.005, max(0, deadline - current())))
    except (Exception, KeyboardInterrupt):
        accepted = False
    finally:
        cleanup_started = None
        cleanup_deadline = 0.0
        try:
            cleanup_started = _now()
            cleanup_deadline = cleanup_started + 2.0
        except (Exception, KeyboardInterrupt):
            # Clock failure denies release, but must not bypass owned cleanup.
            # The native owner has its own watchdog and retirement obligation.
            cleanup_started = None
        try:
            acknowledgment = owner.retire_and_reap(cleanup_deadline)
            cleanup_finished = _now()
            cleanup_ok = (cleanup_started is not None and acknowledgment is True
                          and cleanup_started <= cleanup_finished < cleanup_deadline)
        except (Exception, KeyboardInterrupt):
            cleanup_ok = False
        if collector is not None:
            VerifierOutputCollector.abort(collector)
        if not accepted or not cleanup_ok:
            result = None
    if result is None:
        raise VerifierPipeDenied('REPOSITORY_VERIFIER_PIPE_DENIED') from None
    return result
