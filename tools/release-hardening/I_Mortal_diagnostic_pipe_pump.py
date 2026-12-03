"""I_Mortal unselected operator pipe reader, never an app/model capability.

Requires a separately reviewed owner for an already-contained diagnostic tree.
No process creation, shell, environment lookup, pathname reads or logging.
Owner implementations and real-pipe acceptance remain pending on every OS.
"""
import math
import os
import stat
import time

from I_Mortal_bounded_diagnostic_output import (
    BoundedDiagnosticOutput, READ_CHUNK_BYTES,
)


class DiagnosticPipeDenied(RuntimeError):
    """Fixed public failure; captured output is never attached."""


def _phase_python_failure(prefix):
    # Report only the deepest fixed stage category. Traceback bytes remain
    # private to this classifier and are never returned or logged.
    for label, stage in (
        (b'baseline', 'BASELINE'),
        (b'transform', 'TRANSFORMATION'),
        (b'transformed', 'TRANSFORMED'),
    ):
        for reason in (
            'CHILD_STDERR', 'PRIVATE_COUNTER', 'CHILD_EXIT_STATUS_NONZERO_STDERR',
            'CHILD_EXIT_STATUS_NONZERO_EMPTY', 'CHILD_EXIT_SOURCE_CHANGED',
            'CHILD_EXIT_OBFUSCATOR_PIN', 'CHILD_EXIT_TRANSFORM_CONTRACT',
            'CHILD_EXIT_UNCHANGED_OUTPUT', 'CHILD_EXIT_TRANSFORM_COUNT',
            'CHILD_EXIT_MODULE_NOT_FOUND', 'CHILD_EXIT_NODE_SYNTAX',
            'CHILD_EXIT_NODE_TYPE_ERROR',
        ):
            marker = b'RuntimeError: ' + label + b'_' + reason.encode('ascii')
            if marker in prefix:
                return 'PYTHON_REPORTED_EXIT_' + stage + '_' + reason
    for label, category in (
        (b'AssertionError: baseline', 'BASELINE_RESULT'),
        (b'AssertionError: transform', 'TRANSFORM_RESULT'),
        (b'AssertionError: transformed', 'TRANSFORMED_RESULT'),
    ):
        if label in prefix:
            return 'PYTHON_REPORTED_EXIT_' + category
    categories = {
        4: 'IDENTITY', 5: 'NAMESPACE_CONTEXT', 6: 'PRIVILEGES',
        7: 'NETWORK_OR_MOUNTS', 9: 'TOOL_HELPER', 11: 'NESTED_TOOL',
        12: 'OUTPUT_WRITE', 13: 'TOOL_RESULT', 15: 'TAP_COUNTS',
        16: 'BASELINE', 17: 'TRANSFORMATION', 18: 'TRANSFORMED_TESTS',
        19: 'REPORT',
    }
    matches = []
    for number, category in categories.items():
        frame = f'  File "/src/namespace-transform.py", line {number}, '.encode('ascii')
        index = prefix.rfind(frame)
        if index >= 0:
            matches.append((index, category))
    if matches:
        category = max(matches)[1]
        callers = (
            (b'  File "/src/namespace-transform.py", line 16, ', 'BASELINE'),
            (b'  File "/src/namespace-transform.py", line 17, ', 'TRANSFORMATION'),
            (b'  File "/src/namespace-transform.py", line 18, ', 'TRANSFORMED'),
        )
        for frame, label in callers:
            if frame in prefix and category in ('NESTED_TOOL', 'OUTPUT_WRITE', 'TOOL_RESULT', 'TAP_COUNTS'):
                return 'PYTHON_REPORTED_EXIT_' + label + '_' + category
        return 'PYTHON_REPORTED_EXIT_' + category
    return 'PYTHON_REPORTED_EXIT'


def collect_owned_diagnostic(owner, stdout_fd, stderr_fd, *, timeout=10.0,
                             limit=32768):
    return _collect_owned_pipes(owner, stdout_fd, stderr_fd, timeout=timeout,
                                limit=limit, max_timeout=30)


def collect_owned_prebuild_check(owner, stdout_fd, stderr_fd, *, deadline):
    """Return bounded checker bytes under an already armed external watchdog."""
    stdout, stderr = _collect_owned_pipes(
        owner, stdout_fd, stderr_fd, timeout=180, limit=65536,
        max_timeout=180, watchdog_deadline=(deadline,),
    )
    try:
        if not stdout or stderr or not time.monotonic() < deadline:
            raise ValueError()
    except (Exception, KeyboardInterrupt):
        raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED') from None
    return stdout


def collect_owned_worker_phase(owner, stdout_fd, stderr_fd, *, phase, deadline):
    """Collect a fixed review phase after the external watchdog is armed."""
    if type(phase) is not str or phase not in ('transform', 'assemble'):
        # Route denial through the same ownership cleanup path.
        timeout = 0
    else:
        timeout = 240 if phase == 'transform' else 720
    return _collect_owned_pipes(owner, stdout_fd, stderr_fd, timeout=timeout,
                                limit=4096, max_timeout=720,
                                watchdog_deadline=(deadline,),
                                worker_diagnostics=True)


def _collect_owned_pipes(owner, stdout_fd, stderr_fd, *, timeout, limit,
                         max_timeout, watchdog_deadline=(),
                         worker_diagnostics=False):
    """Read two already-owned pipes with bounded chunks and one total budget.

    Trusted owner contract (not callable by any app/agent):
      validate_pipes(fds): verify exact retained descriptor/tree ownership;
      poll(): nonblocking exit status, None while running;
      retire_and_reap(deadline): bounded native tree termination, descriptor
          closure and reaping, even if the initial child has already exited.
    Each method must be bounded and may not launch or authorize new work.
    This Python interface cannot establish native ownership itself. A caller
    Boolean or model-provided implementation is not an accepted owner.

    Cleanup always precedes output release. The cleanup deadline is separate
    and at most two seconds; uncertainty returns failure without output. The
    external supervisor must enforce its own hard watchdog in case a native
    owner or OS call violates this contract.
    """
    collector = None
    accepted = False
    cleanup_ok = False
    failure = 'SETUP'
    stderr_prefix = bytearray()
    try:
        if (type(timeout) not in (int, float) or not math.isfinite(timeout)
                or not 0 < timeout <= max_timeout
                or type(stdout_fd) is not int or type(stderr_fd) is not int
                or min(stdout_fd, stderr_fd) < 0 or stdout_fd == stderr_fd):
            raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
        collector = BoundedDiagnosticOutput(limit)
        fds = (stdout_fd, stderr_fd)
        now = time.monotonic()
        deadline = now + timeout
        if watchdog_deadline:
            (absolute_deadline,) = watchdog_deadline
            if (type(absolute_deadline) not in (int, float)
                    or not math.isfinite(absolute_deadline)
                    or not now < absolute_deadline <= deadline):
                raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
            deadline = absolute_deadline
        if owner.validate_pipes(fds) is not True:
            raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
        for fd in fds:
            if not stat.S_ISFIFO(os.fstat(fd).st_mode):
                raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
            os.set_blocking(fd, False)
            if os.get_blocking(fd):
                raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
        opened = {0, 1}
        while True:
            failure = 'DEADLINE'
            if time.monotonic() >= deadline:
                raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
            progress = False
            for stream in (0, 1):
                if stream not in opened:
                    continue
                if time.monotonic() >= deadline:
                    raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
                failure = 'OWNERSHIP'
                if owner.validate_pipes(fds) is not True:
                    raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
                failure = 'READ'
                try:
                    chunk = os.read(fds[stream], READ_CHUNK_BYTES)
                except (BlockingIOError, InterruptedError):
                    continue
                failure = 'OUTPUT'
                if chunk:
                    collector.feed(stream, chunk)
                    if worker_diagnostics and stream == 1 and len(stderr_prefix) < 512:
                        stderr_prefix.extend(chunk[:512 - len(stderr_prefix)])
                else:
                    collector.eof(stream)
                    opened.remove(stream)
                progress = True
            failure = 'PROCESS_STATUS'
            status = owner.poll()
            failure = 'OWNERSHIP'
            if owner.validate_pipes(fds) is not True:
                raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
            failure = 'DEADLINE'
            if time.monotonic() >= deadline:
                raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
            failure = 'WORKER_EXIT'
            if status is not None and (type(status) is not int or status != 0):
                if worker_diagnostics:
                    if stderr_prefix.startswith(b'bwrap:'):
                        failure = 'BWRAP_REPORTED_EXIT'
                    elif stderr_prefix.startswith(b'Traceback (most recent call last):'):
                        failure = _phase_python_failure(stderr_prefix)
                    elif type(status) is int and not stderr_prefix:
                        failure = {
                            126: 'SILENT_EXIT_126',
                            130: 'IMAGE_FIXTURE_ROOT_SETUP',
                            131: 'IMAGE_FIXTURE_IDENTITY',
                            132: 'IMAGE_FIXTURE_BARRIER_OR_EXEC',
                            133: 'IMAGE_FIXTURE_ROOT_DESCRIPTOR',
                            134: 'IMAGE_FIXTURE_NAMESPACE',
                            135: 'IMAGE_FIXTURE_ROOT_SWITCH',
                            136: 'IMAGE_FIXTURE_PROC_MOUNT',
                        }.get(status, failure)
                raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED')
            if status == 0 and not opened:
                accepted = True
                break
            if not progress:
                time.sleep(min(0.005, max(0, deadline - time.monotonic())))
    except (Exception, KeyboardInterrupt):
        accepted = False
    finally:
        try:
            cleanup_deadline = time.monotonic() + 2.0
            cleanup_ok = (owner.retire_and_reap(cleanup_deadline) is True
                          and time.monotonic() < cleanup_deadline)
        except (Exception, KeyboardInterrupt):
            cleanup_ok = False
    if not accepted or not cleanup_ok:
        suffix = ('_' + (failure if cleanup_ok else 'CLEANUP')) if worker_diagnostics else ''
        raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED' + suffix) from None
    try:
        return collector.finish()
    except (Exception, KeyboardInterrupt):
        raise DiagnosticPipeDenied('DIAGNOSTIC_PIPE_DENIED') from None
