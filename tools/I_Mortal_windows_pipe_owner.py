"""I_Mortal unselected operator Job Object pipe owner; no process creation.

A reviewed factory must atomically attach the child to a dedicated unnamed job
before execution, then transfer exclusive job/process/stream ownership here.
Never construct from app/model input or a claimed PID. Factory integration and
native acceptance are pending. Job lifecycle control is not a security sandbox.
"""
import ctypes
import math
import msvcrt
import threading
import time

import I_Mortal_windows_job as native


class WindowsPipeOwner:
    def __init__(self, job, process, stdout, stderr):
        if (type(job) is not int or type(process) is not int
                or job <= 0 or process <= 0 or job == process):
            raise ValueError('I_Mortal_WINDOWS_PIPE_OWNER_DENIED')
        self._thread = threading.current_thread()
        self._job, self._process = job, process
        self._streams = (stdout, stderr)
        self._fds = tuple(stream.fileno() for stream in self._streams)
        if (any(type(fd) is not int or fd < 3 for fd in self._fds)
                or len(set(self._fds)) != 2):
            raise ValueError('I_Mortal_WINDOWS_PIPE_OWNER_DENIED')
        self._handles = tuple(msvcrt.get_osfhandle(fd) for fd in self._fds)
        self._retired = False
        self._faulted = False
        self._cleanup_started = False
        self._cleaning = False
        self._close_uncertain = False
        self._tree_empty = False
        self._process_exited = False
        self._closed_streams = set()
        if len(set(self._fds)) != 2 or not self.validate_pipes(self._fds):
            raise ValueError('I_Mortal_WINDOWS_PIPE_OWNER_DENIED')

    def validate_pipes(self, descriptors):
        try:
            if (self._retired or self._faulted or self._cleanup_started
                    or threading.current_thread() is not self._thread
                    or type(descriptors) is not tuple or len(descriptors) != 2
                    or any(type(fd) is not int for fd in descriptors)
                    or descriptors != self._fds
                    or tuple(s.fileno() for s in self._streams) != self._fds
                    or tuple(msvcrt.get_osfhandle(fd) for fd in self._fds) != self._handles):
                self._faulted = True
                return False
            limits = native.LIMITS()
            if not native.query_job(self._job, 9, ctypes.byref(limits),
                                    ctypes.sizeof(limits), None):
                self._faulted = True
                return False
            # Exact existing operator profile: KILL_ON_JOB_CLOSE, no breakaway.
            member = native.w.BOOL()
            valid = (limits.basic.flags == 0x2000
                     and native.in_job(self._process, self._job,
                                       ctypes.byref(member)) and member.value)
            if not valid:
                self._faulted = True
            return bool(valid)
        except Exception:
            self._faulted = True
            return False

    def poll(self):
        if not self.validate_pipes(self._fds):
            raise ValueError('I_Mortal_WINDOWS_PIPE_OWNER_DENIED')
        result = native.wait(self._process, 0)
        if result == 258:
            return None
        if result != 0:
            raise ValueError('I_Mortal_WINDOWS_PIPE_OWNER_DENIED')
        status = native.w.DWORD()
        if not native.exit_code(self._process, ctypes.byref(status)):
            raise ValueError('I_Mortal_WINDOWS_PIPE_OWNER_DENIED')
        return int(status.value)

    def retire_and_reap(self, deadline):
        if (threading.current_thread() is not self._thread or self._cleaning
                or type(deadline) not in (int, float) or not math.isfinite(deadline)
                or not 0 < deadline - time.monotonic() <= 2):
            return False
        if self._retired:
            return True
        if self._close_uncertain:
            return False
        self._cleanup_started = True
        self._cleaning = True
        # Keep native ownership handles on uncertainty for the outer watchdog.
        try:
            if not self._tree_empty:
                if not native.terminate(self._job, 77):
                    return False
                while time.monotonic() < deadline:
                    if native.accounting(self._job).active == 0:
                        self._tree_empty = True
                        break
                    time.sleep(min(0.005, max(0, deadline - time.monotonic())))
                else:
                    return False
            if not self._process_exited:
                while time.monotonic() < deadline:
                    outcome = native.wait(self._process, 0)
                    if outcome == 0:
                        self._process_exited = True
                        break
                    if outcome != 258:
                        return False
                    time.sleep(min(0.005, max(0, deadline - time.monotonic())))
                else:
                    return False
            for index, stream in enumerate(self._streams):
                if index not in self._closed_streams:
                    fd = self._fds[index]
                    if stream.fileno() != fd or msvcrt.get_osfhandle(fd) != self._handles[index]:
                        self._close_uncertain = True
                        return False
                    try:
                        stream.close()
                    except BaseException:
                        self._close_uncertain = True
                        raise
                    self._closed_streams.add(index)
            for name in ('_process', '_job'):
                handle = getattr(self, name)
                if handle is not None:
                    # An ambiguous close is never retried against a raw value:
                    # it could identify a different object after handle reuse.
                    self._close_uncertain = True
                    if not native.close(handle):
                        return False
                    setattr(self, name, None)
                    self._close_uncertain = False
            self._retired = True
            return time.monotonic() < deadline
        except Exception:
            return False
        finally:
            self._cleaning = False
