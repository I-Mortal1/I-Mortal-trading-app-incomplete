"""Google SNP hardware verifier + independently enrolled measured-workload proof.

The native worker never grants production approval. This verifier binds its
hardware result to the same report, policy, challenge, measured runtime and
certified channel key. No unsigned policy from a token is ever executed/learned.
Linux-only native invocation pins the executable FD, with no shell, inherited
credentials, retry or unbounded subprocess output. No signing/private key input.
"""
import base64
import hashlib
import os
import selectors
import stat
import subprocess
import time
from copy import deepcopy
from pathlib import Path
from .common import CustodyDenied, canonical, digest, hex_digest, strict_json
from .measured_workload import MeasuredWorkloadProof, _b64


class PinnedSnpHardwareWorker:
    def __init__(self, *, executable, executable_sha256, policy):
        path = Path(executable)
        if not path.is_absolute() or path.resolve() != path or os.name != 'posix' or not Path('/proc/self/fd').is_dir():
            raise CustodyDenied('PINNED_SNP_WORKER_REQUIRED')
        self.path, self.sha = str(path), hex_digest(executable_sha256)
        self._policy = deepcopy(policy)

    @property
    def policy(self):
        return deepcopy(self._policy)

    def verify(self, report, binding, *, now):
        fd, process = None, None
        try:
            if type(report) is not bytes or not 0 < len(report) <= 1024*1024 or type(now) is not int:
                raise ValueError()
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or not info.st_mode & 0o111 or info.st_size > 64*1024*1024:
                raise ValueError()
            if os.pread(fd, 4, 0) != b'\x7fELF':
                raise ValueError()
            with os.fdopen(os.dup(fd), 'rb') as f:
                if hashlib.file_digest(f, 'sha256').hexdigest() != self.sha:
                    raise ValueError()
            # File descriptors share offsets; exec reads the executable itself.
            policy = deepcopy(self.policy)
            wire = canonical({'protocol': 'imortal-snp-hardware-input-v1', 'policy': policy,
                'binding': {'Nonce': binding['nonce'], 'PolicyDigest': binding['policy_digest'],
                    'WorkloadDigest': binding['workload_digest'], 'RequestDigest': binding['request_digest'],
                    'ChannelSPKIDigest': binding['channel_spki_digest']},
                'report_b64': base64.b64encode(report).decode(), 'now': now})
            if len(wire) > 2*1024*1024:
                raise ValueError()
            process = subprocess.Popen(['/proc/self/fd/'+str(fd), '--verify-hardware'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=(fd,), close_fds=True, cwd='/', env={}, start_new_session=True)
            # Nonblocking I/O bounds stdout/stderr AND input-write time.
            output, error = bytearray(), bytearray()
            pending = memoryview(wire)
            deadline = time.monotonic()+35
            with selectors.DefaultSelector() as selector:
                for stream, events in ((process.stdin, selectors.EVENT_WRITE), (process.stdout, selectors.EVENT_READ), (process.stderr, selectors.EVENT_READ)):
                    os.set_blocking(stream.fileno(), False); selector.register(stream, events)
                while selector.get_map():
                    remaining = deadline-time.monotonic()
                    if remaining <= 0:
                        raise ValueError()
                    for key, _ in selector.select(min(remaining, 0.2)):
                        stream = key.fileobj
                        if stream is process.stdin:
                            n = os.write(stream.fileno(), pending[:65536]); pending = pending[n:]
                            if not pending:
                                selector.unregister(stream); stream.close()
                        else:
                            block = os.read(stream.fileno(), 4096)
                            if not block:
                                selector.unregister(stream); stream.close()
                            else:
                                target = output if stream is process.stdout else error
                                target.extend(block)
                                if len(target) > 16384:
                                    raise ValueError()
            if process.wait(timeout=max(0.01, deadline-time.monotonic())) != 0 or error:
                raise ValueError()
            result = strict_json(bytes(output))
            if (type(result) is not dict or set(result) != {'scope', 'hardware_checks_passed', 'report_sha256', 'snp_report_id', 'production_ready', 'live_signing_enabled'}
                or result['scope'] != 'snp-hardware-and-firmware-only' or result['hardware_checks_passed'] is not True
                or result['production_ready'] is not False or result['live_signing_enabled'] is not False
                or result['report_sha256'] != hashlib.sha256(report).hexdigest() or hex_digest(result['snp_report_id']) == '0'*64):
                raise ValueError()
            return result
        except Exception:
            raise CustodyDenied('NATIVE_SNP_HARDWARE_EVIDENCE_REJECTED') from None
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill(); process.wait()
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()
            if fd is not None:
                os.close(fd)


class GoogleSnpTokenVerifier:
    def __init__(self, *, hardware, measured_workload, current_trust, clock, policy_digest, workload_digest, channel_spki_digest):
        if not isinstance(hardware, PinnedSnpHardwareWorker) or not isinstance(measured_workload, MeasuredWorkloadProof) or not callable(current_trust) or not callable(clock):
            raise CustodyDenied('GOOGLE_SNP_PRODUCTION_COMPOSITION_REQUIRED')
        self.hardware, self.workload, self.current, self.clock = hardware, measured_workload, current_trust, clock
        self.policy, self.image, self.channel = map(hex_digest, (policy_digest, workload_digest, channel_spki_digest))
        self.hardware_policy_hash = digest(hardware.policy)
        if (hardware.policy.get('Digest') != self.policy or hardware.policy.get('WorkloadDigest') != self.image
            or hardware.policy.get('ChannelSPKIDigest') != self.channel):
            raise CustodyDenied('SNP_WORKER_POLICY_BINDING_REQUIRED')

    def verify(self, token, binding, *, now, issued_at):
        try:
            if type(token) is not dict or set(token) != {'protocol', 'report_b64', 'workload_proof'} or token['protocol'] != 'imortal-google-snp-token-v1' or len(canonical(token)) > 4*1024*1024:
                raise ValueError()
            fields = {'protocol', 'nonce', 'policy_digest', 'workload_digest', 'request_digest', 'channel_spki_digest'}
            if type(binding) is not dict or set(binding) != fields or binding['protocol'] != 'imortal-trading-attestation-v1':
                raise ValueError()
            for k in fields-{'protocol'}:
                hex_digest(binding[k])
            if binding['policy_digest'] != self.policy or binding['workload_digest'] != self.image or binding['channel_spki_digest'] != self.channel:
                raise ValueError()
            report = _b64(token['report_b64'])
            def current(t):
                if digest(self.hardware.policy) != self.hardware_policy_hash or type(t) is not int or type(issued_at) is not int or not 0 <= t-issued_at < 120 or self.current(self.policy, self.hardware_policy_hash, self.image, self.channel, t) is not True:
                    raise ValueError()
            current(now)
            actual = self.clock()
            if type(actual) is not int or actual < now:
                raise ValueError()
            current(actual)
            hardware = self.hardware.verify(report, deepcopy(binding), now=actual)
            after = self.clock()
            if type(after) is not int or after < actual:
                raise ValueError()
            current(after)
            measured = self.workload.verify(token['workload_proof'], binding=deepcopy(binding), hardware=hardware, now=after)
            if measured != {'binding_digest': digest(binding), 'workload_digest': self.image, 'channel_spki_digest': self.channel}:
                raise ValueError()
            finished = self.clock()
            if type(finished) is not int or finished < after:
                raise ValueError()
            current(finished)
            # Recheck independent bootstrap revocation after blocking proof work.
            self.workload.enrollment.verify(token['workload_proof']['enrollment'], binding=binding, hardware=hardware, now=finished)
            return {'platform': 'amd-sev-snp', 'binding_digest': digest(binding), 'token_digest': digest(token), 'expires_at': min(issued_at+120, token['workload_proof']['enrollment']['payload']['expires_at'])}
        except Exception:
            raise CustodyDenied('GOOGLE_SNP_PRODUCTION_ATTESTATION_REJECTED') from None
