"""I_Mortal unselected three-channel cgroup-v2 verifier owner; no launcher.

The independently admitted factory must create a dedicated nondelegated cgroup,
fence child entry before execution and transfer exclusive directory/pidfd/pipe
ownership. This source cannot establish factory admission, cgroup authenticity,
verifier identity or protection from privileged migration. No app/model handle
access. A hard external watchdog remains mandatory when native calls/time fail.
"""
import fcntl
import math
import os
import stat
import threading
import time


class LinuxVerifierPipeOwner:
    def __init__(self, directory_fd, pidfd, payload, machine_status, stderr, *, events_fd, kill_fd):
        # The factory opens fixed cgroup.events/cgroup.kill controls relative
        # to its verified directory before transfer. Constructor failure then
        # leaves every original handle with that factory; no hidden fd leaks.
        self._thread = threading.current_thread()
        self._directory, self._pidfd = directory_fd, pidfd
        self._streams = (payload, machine_status, stderr)
        self._fds = tuple(stream.fileno() for stream in self._streams)
        self._retired = False
        self._faulted = False
        self._kill_sent = False
        self._cleanup_started = False
        self._cleaning = False
        self._close_uncertain = False
        self._tree_empty = False
        self._reaped = False
        self._closed_streams = set()
        self._events, self._kill = events_fd, kill_fd
        if (not hasattr(os, 'P_PIDFD')
                or any(type(fd) is not int or fd < 3
                       for fd in (directory_fd, pidfd, events_fd, kill_fd, *self._fds))
                or len(set((directory_fd, pidfd, events_fd, kill_fd, *self._fds))) != 7
                or not stat.S_ISDIR(os.fstat(directory_fd).st_mode)):
            raise ValueError('I_Mortal_LINUX_VERIFIER_OWNER_DENIED')
        # WNOWAIT confirms direct-child wait authority without dropping identity.
        os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        self._identities = tuple(self._identity(fd)
                                 for fd in (directory_fd, pidfd, *self._fds))
        if len({identity[:2] for identity in self._identities[2:]}) != 3:
            raise ValueError('I_Mortal_LINUX_VERIFIER_OWNER_DENIED')
        self._control_identities = tuple(self._identity(fd)
                                         for fd in (self._events, self._kill))
        if not self.validate_pipes(self._fds):
            raise ValueError('I_Mortal_LINUX_VERIFIER_OWNER_DENIED')

    @staticmethod
    def _identity(fd):
        s = os.fstat(fd)
        if not fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC:
            raise ValueError('I_Mortal_LINUX_VERIFIER_OWNER_DENIED')
        return (s.st_dev, s.st_ino, s.st_mode)

    def validate_pipes(self, descriptors):
        try:
            valid = (not self._retired and not self._faulted
                     and not self._cleanup_started
                     and threading.current_thread() is self._thread
                     and type(descriptors) is tuple and len(descriptors) == 3
                     and all(type(fd) is int for fd in descriptors)
                     and descriptors == self._fds
                     and tuple(s.fileno() for s in self._streams) == self._fds
                     and tuple(self._identity(fd) for fd in
                               (self._directory, self._pidfd, *self._fds))
                     == self._identities
                     and tuple(self._identity(fd) for fd in (self._events, self._kill))
                     == self._control_identities
                     and all(stat.S_ISFIFO(os.fstat(fd).st_mode)
                             and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
                             == os.O_RDONLY for fd in self._fds))
            if not valid:
                self._faulted = True
            return bool(valid)
        except Exception:
            self._faulted = True
            return False

    def poll(self):
        if not self.validate_pipes(self._fds):
            raise ValueError('I_Mortal_LINUX_VERIFIER_OWNER_DENIED')
        result = os.waitid(os.P_PIDFD, self._pidfd,
                           os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if result is None:
            return None
        if result.si_code == os.CLD_EXITED:
            return int(result.si_status)
        return 128 + int(result.si_status)

    def _empty(self):
        raw = os.pread(self._events, 257, 0)
        if len(raw) > 256:
            raise ValueError('I_Mortal_LINUX_VERIFIER_OWNER_DENIED')
        lines = [line for line in raw.splitlines()
                 if line.startswith(b'populated ')]
        if len(lines) != 1 or lines[0] not in (b'populated 0', b'populated 1'):
            raise ValueError('I_Mortal_LINUX_VERIFIER_OWNER_DENIED')
        return lines[0] == b'populated 0'

    def retire_and_reap(self, deadline):
        # An expired deadline must not bypass the identity-checked retirement
        # request. The caller still denies release when its clock is unavailable.
        if (threading.current_thread() is not self._thread or self._cleaning
                or type(deadline) not in (int, float) or not math.isfinite(deadline)):
            return False
        if self._retired:
            return True
        if self._close_uncertain:
            return False
        self._cleanup_started = True
        self._cleaning = True
        try:
            if not self._tree_empty and (tuple(self._identity(fd) for fd in
                        (self._directory, self._pidfd)) != self._identities[:2]
                        or tuple(self._identity(fd) for fd in
                                 (self._events, self._kill))
                        != self._control_identities):
                return False
            if not self._tree_empty and not self._kill_sent:
                # Fixed control write to the retained dedicated cgroup only.
                # Keep ownership on uncertainty; never signal a numeric PID.
                if os.write(self._kill, b'1') != 1:
                    return False
                self._kill_sent = True
            # Own bounded cleanup time, checked only AFTER retirement request.
            # Clock failure leaves ownership retained for the external watchdog.
            current = time.monotonic()
            if type(current) not in (int, float) or not math.isfinite(current) or current < 0:
                return False
            if deadline == 0.0:
                deadline = current + 2.0
            if not 0 < deadline - current <= 2.0:
                return False
            if not self._tree_empty:
                while time.monotonic() < deadline:
                    if self._empty():
                        self._tree_empty = True
                        break
                    time.sleep(min(0.005, max(0, deadline - time.monotonic())))
                else:
                    return False
            if not self._reaped:
                if self._identity(self._pidfd) != self._identities[1]:
                    return False
                while time.monotonic() < deadline:
                    result = os.waitid(os.P_PIDFD, self._pidfd,
                                       os.WEXITED | os.WNOHANG)
                    if result is not None:
                        self._reaped = True
                        break
                    time.sleep(min(0.005, max(0, deadline - time.monotonic())))
                else:
                    return False
            for index, stream in enumerate(self._streams):
                if index not in self._closed_streams:
                    try:
                        stream.close()
                    except BaseException:
                        self._close_uncertain = True
                        raise
                    self._closed_streams.add(index)
            for name in ('_events', '_kill', '_pidfd', '_directory'):
                fd = getattr(self, name)
                if fd is not None:
                    # close(2) failure may already have released the fd. Never
                    # retry an ambiguous descriptor number after possible reuse.
                    self._close_uncertain = True
                    os.close(fd)
                    setattr(self, name, None)
                    self._close_uncertain = False
            self._retired = True
            return time.monotonic() < deadline
        except Exception:
            return False
        finally:
            self._cleaning = False
