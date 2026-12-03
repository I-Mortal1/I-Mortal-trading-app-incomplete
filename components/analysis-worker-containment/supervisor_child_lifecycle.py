"""I_Mortal trusted Linux supervisor candidate; NOT model IPC or authority.

Only a dedicated single-thread supervisor may construct this immediately after
its own spawn, before releasing its child's bootstrap barrier. The PID must
come from that spawn, never wire/argv/environment. This does not launch, kill,
reap, authenticate a channel, authorize an account or issue an epoch/JIT grant.
The owner must retain exclusive descriptor ownership and poll at point of use
and under an independently accepted watchdog. No numeric-PID fallback exists.
"""
import math
import os
import select
import sys
import threading
import time


def _deny():
    raise ValueError('SUPERVISED_CHILD_LIFECYCLE_REQUIRED') from None


class SupervisorChildLifecycle:
    __slots__ = ('_fd', '_owner', '_thread', '_checking', '_deadline', '_last', '_retired', '_handle_identity', '_credentials')

    def __init__(self, child_pid, lifetime_seconds):
        self._fd, self._owner, self._retired = -1, os.getpid(), True
        self._thread, self._checking = threading.current_thread(), False
        if (sys.platform != 'linux' or not hasattr(os, 'pidfd_open')
                or not hasattr(os, 'P_PIDFD') or not hasattr(select, 'poll')
                or os.getuid() == 0 or os.getuid() != os.geteuid()
                or type(child_pid) is not int or not 1 <= child_pid <= 2147483647
                or child_pid == self._owner
                or type(lifetime_seconds) not in (int, float)
                or not math.isfinite(lifetime_seconds) or not 0 < lifetime_seconds <= 60):
            _deny()
        try:
            import fcntl
            self._credentials = self._sample_credentials()
            self._last = time.monotonic()
            if not math.isfinite(self._last) or self._last < 0:
                _deny()
            self._deadline = self._last + lifetime_seconds
            self._fd = os.pidfd_open(child_pid, 0)
            if self._fd < 3 or not fcntl.fcntl(self._fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC:
                _deny()
            self._handle_identity = self._sample_handle()
            self._retired = False
            if not self.current():
                _deny()
        except Exception:
            self.close()
            _deny()
        except BaseException:
            # Preserve cancellation/interrupt semantics after owned cleanup.
            self.close()
            raise

    def __repr__(self):
        return '<I_Mortal supervisor child lifecycle; redacted>'

    def close(self):
        self._retired = True
        # Foreign threads and reentrant owner callbacks may invalidate, but
        # must not close/reuse a descriptor during a kernel liveness operation.
        # The owner must subsequently close; this is not a cleanup watchdog.
        if threading.current_thread() is not self._thread or self._checking:
            return
        fd, self._fd = self._fd, -1
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    def _sample_handle(self):
        import fcntl
        metadata = os.fstat(self._fd)
        flags = fcntl.fcntl(self._fd, fcntl.F_GETFD)
        if flags != fcntl.FD_CLOEXEC:
            _deny()
        return (metadata.st_dev, metadata.st_ino, metadata.st_mode,
                metadata.st_uid, metadata.st_gid, flags)

    @staticmethod
    def _sample_credentials():
        # Saved IDs must not retain a privileged identity. This is an identity
        # check, not a capabilities, namespaces or syscall enforcement proof.
        users, groups, supplementary = os.getresuid(), os.getresgid(), os.getgroups()
        if (type(users) is not tuple or type(groups) is not tuple
                or len(users) != 3 or len(groups) != 3
                or any(type(v) is not int or v <= 0 for v in users + groups)
                or len(set(users)) != 1 or len(set(groups)) != 1
                or type(supplementary) is not list or len(supplementary) > 256
                or any(type(v) is not int or v <= 0 for v in supplementary)
                or len(set(supplementary)) != len(supplementary)):
            _deny()
        return users, groups, tuple(sorted(supplementary))

    def current(self):
        """Nonblocking local liveness check, NOT peer/account/current-trust proof."""
        # Binding the process alone does not establish exclusive thread use.
        # Reject foreign/reentrant entry before any descriptor or kernel probe.
        # Sticky invalidation is observed by the owning invocation below.
        if threading.current_thread() is not self._thread or self._checking:
            self._retired = True
            return False
        self._checking = True
        try:
            now = time.monotonic()
            if (self._retired or self._fd < 3 or os.getpid() != self._owner
                    or not math.isfinite(now) or now < self._last or now >= self._deadline):
                raise ValueError()
            if (self._sample_credentials() != self._credentials
                    or self._sample_handle() != self._handle_identity):
                raise ValueError()
            self._last = now
            watcher = select.poll()
            watcher.register(self._fd, select.POLLIN | select.POLLERR | select.POLLHUP)
            if watcher.poll(0):
                raise ValueError()
            # Kernel child ownership check without reaping. ECHILD, a completed
            # child, unsupported P_PIDFD or any uncertainty permanently retires.
            if os.waitid(os.P_PIDFD, self._fd, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                raise ValueError()
            # Sequential checks narrow substitution races; exclusive supervisor
            # descriptor ownership/native admission are still required.
            if (self._sample_credentials() != self._credentials
                    or self._sample_handle() != self._handle_identity):
                raise ValueError()
            after = time.monotonic()
            if (self._retired or not math.isfinite(after)
                    or after < now or after >= self._deadline):
                raise ValueError()
            self._last = after
            return True
        except Exception:
            self.close()
            return False
        except BaseException:
            self.close()
            raise
        finally:
            self._checking = False
            if self._retired:
                self.close()
