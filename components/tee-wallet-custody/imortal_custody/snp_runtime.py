"""I_Mortal measured SNP production gateway composition. No default provider deployment.

A verified signed release on a read-only installation and the exact SNP verifier
are required before constructing any per-request workflow/secret services. The
factory must live in that approved release. Software fixtures do not establish
hardware acceptance. This never creates cloud resources or enrolls account keys.
"""
import inspect
import importlib.machinery
import os
from types import FunctionType, MethodType, WrapperDescriptorType
from functools import partial
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from .common import CustodyDenied, digest, hex_digest
from .google_snp import GoogleSnpTokenVerifier
from .release_manifest import SignedReleaseVerifier
from .trading_gateway import TradingGatewayProtocol, LIMIT
from .trading_operations import ProtectedTradingOperations
from .dex_execution_admission import require_supported_dex_actions,snapshot_enabled_actions
from .trading_request_budget import new_trading_budget
from .trading_subject import snapshot_trading_subject
from .runtime_dependencies import loaded_runtime_artifacts
from .trading_json import bounded_trading_json as strict_json


# Only the standard contextmanager wrapper may be transparent to artifact lookup.
# Its executable code/globals and closure target must agree, not just metadata.
_context_wrapper = contextmanager(lambda: None)
_CONTEXT_CODE, _CONTEXT_GLOBALS = _context_wrapper.__code__, _context_wrapper.__globals__
del _context_wrapper

def _factory_target(value):
    if type(value) is FunctionType:
        if value.__code__ is _CONTEXT_CODE:
            wrapped = value.__dict__.get('__wrapped__')
            if (value.__globals__ is not _CONTEXT_GLOBALS or value.__closure__ is None
                    or len(value.__closure__) != 1 or value.__closure__[0].cell_contents is not wrapped):
                raise ValueError()
            if type(wrapped) is FunctionType and '__wrapped__' in wrapped.__dict__:
                raise ValueError()
            return wrapped
        if '__wrapped__' in value.__dict__:
            raise ValueError()
    return value


def _factory_implementation(factory):
    """Pin a source or native-compiled factory's actual release artifact.

    Cython factories have no inspectable Python source file. Accept their exact
    loaded extension only; the caller still verifies its signed hash and mount.
    Do not substitute a guessed source path, source map or caller-supplied path.
    """
    function = _factory_target(factory)
    # A Python function's module label cannot promote it into native code.
    if type(function) is FunctionType:
        return Path(inspect.getsourcefile(function))
    if (type(function) is MethodType or issubclass(type(function), (partial, type))
            or type(inspect.getattr_static(type(function), '__call__', None)) is not WrapperDescriptorType):
        raise ValueError()
    module = inspect.getmodule(function)
    specification = getattr(module, '__spec__', None)
    if isinstance(getattr(specification, 'loader', None), importlib.machinery.ExtensionFileLoader):
        path = getattr(module, '__file__', None)
        name = getattr(function, '__name__', None)
        if (type(path) is not str or specification.origin != path
                or not any(path.endswith(suffix) for suffix in importlib.machinery.EXTENSION_SUFFIXES)
                or type(name) is not str
                or _factory_target(getattr(module, name, None)) is not function):
            raise ValueError()
        return Path(path)
    return Path(inspect.getsourcefile(function))


class SnpTradingRuntime:
    def __init__(self, *, release_root, release_wire, release_verifier, attestation,
                 workflow_factory, peer_authority, enabled_actions):
        actions = snapshot_enabled_actions(enabled_actions)
        if (type(release_verifier) is not SignedReleaseVerifier or type(attestation) is not GoogleSnpTokenVerifier
            or not callable(workflow_factory) or not callable(getattr(peer_authority, 'is_current', None))):
            raise CustodyDenied('SNP_RUNTIME_COMPOSITION_REQUIRED')
        self.root = Path(release_root)
        self.wire, self.releases, self.attestation = deepcopy(release_wire), release_verifier, attestation
        self.factory, self.peers = workflow_factory, peer_authority
        self.actions = dict(actions)
        self._check_release()

    def _check_release(self):
        try:
            actions = snapshot_enabled_actions(self.actions)
            root, wire = self.root, deepcopy(self.wire)
            factory, releases, attestation = self.factory, self.releases, self.attestation
            hardware = attestation.hardware
            image, worker_path, worker_sha = attestation.image, hardware.path, hardware.sha
            if any(type(value) is not str for value in (image, worker_path, worker_sha)):
                raise ValueError()
            verified = releases.verify(root, deepcopy(wire))
            if (type(verified) is not dict or type(verified.get('manifest_digest')) is not str
                    or verified['manifest_digest'] != digest(wire['payload'])
                    or type(verified.get('release')) is not str or verified['release'] != image):
                raise ValueError()
            required = (Path(__file__), _factory_implementation(factory),
                        _factory_implementation(require_supported_dex_actions), _factory_implementation(snapshot_enabled_actions),
                        _factory_implementation(new_trading_budget), _factory_implementation(snapshot_trading_subject),
                        _factory_implementation(loaded_runtime_artifacts), _factory_implementation(strict_json),
                        Path(worker_path), *loaded_runtime_artifacts())
            for path in required:
                if path.resolve() != path or not path.is_relative_to(root):
                    raise ValueError()
                relative = path.relative_to(root).as_posix()
                if relative not in wire['payload']['files'] or not os.statvfs(path).f_flag & os.ST_RDONLY:
                    raise ValueError()
            native = Path(worker_path).relative_to(root).as_posix()
            if wire['payload']['files'][native] != worker_sha:
                raise ValueError()
            if not os.statvfs(root).f_flag & os.ST_RDONLY:
                raise ValueError()
            # A writable nested mount must not hide inside a read-only release.
            for name in wire['payload']['files']:
                if not os.statvfs(root/name).f_flag & os.ST_RDONLY:
                    raise ValueError()
            if snapshot_enabled_actions(self.actions) != actions:
                raise ValueError()
            if (self.root is not root or self.factory is not factory or self.releases is not releases
                    or self.attestation is not attestation or attestation.hardware is not hardware
                    or type(attestation.image) is not str or attestation.image != image
                    or type(hardware.path) is not str or hardware.path != worker_path
                    or type(hardware.sha) is not str or hardware.sha != worker_sha):
                raise ValueError()
            return verified
        except Exception:
            raise CustodyDenied('SIGNED_IMMUTABLE_SNP_RUNTIME_REQUIRED') from None

    def handle(self, wire, fingerprint):
        budget = None
        try:
            budget = new_trading_budget()
            budget.check()
            hex_digest(fingerprint)
            if type(wire) is not bytes or not 0 < len(wire) <= LIMIT:
                raise ValueError()
            body = strict_json(wire)
            if type(body) is not dict or set(body) != {'request', 'challenge', 'root_receipt', 'vendor_token'}:
                raise ValueError()
            request, challenge = body['request'], body['challenge']
            if (type(request) is not dict or type(request.get('venue_id')) is not str
                    or type(request.get('action')) is not str):
                raise ValueError()
            preflight_actions = snapshot_enabled_actions(self.actions)
            if request['action'] not in preflight_actions.get(request['venue_id'], ()):
                raise ValueError()
            subject = snapshot_trading_subject(challenge['scope']['subject'])
            budget.check()
            self._check_release()
            budget.check()
            root, factory, releases, attestation, peers = self.root, self.factory, self.releases, self.attestation, self.peers
            actions = snapshot_enabled_actions(self.actions)
            if actions != preflight_actions:
                raise ValueError()
            hardware = attestation.hardware
            image, policy, channel, worker_path, worker_sha = attestation.image, attestation.policy, attestation.channel, hardware.path, hardware.sha
            if any(type(value) is not str for value in (image, policy, channel, worker_path, worker_sha)):
                raise ValueError()
            def current():
                budget.check()
                if snapshot_enabled_actions(self.actions) != actions:
                    raise ValueError()
                if (self.root is not root or self.factory is not factory or self.releases is not releases
                        or self.attestation is not attestation or self.peers is not peers or attestation.hardware is not hardware
                        or any(type(value) is not str for value in (attestation.image, attestation.policy, attestation.channel, hardware.path, hardware.sha))
                        or (attestation.image, attestation.policy, attestation.channel, hardware.path, hardware.sha) != (image, policy, channel, worker_path, worker_sha)):
                    raise ValueError()
            class CurrentPeers:
                def is_current(_self, *args):
                    current()
                    result = peers.is_current(*args)
                    current()
                    return result
            current()
            now = attestation.clock()
            current()
            if peers.is_current(fingerprint, deepcopy(subject), now) is not True:
                raise ValueError()
            current()
            # Verify actual SNP+workload evidence BEFORE opening private stores
            # or constructing signer/credential dependencies on this worker.
            binding = {'protocol': 'imortal-trading-attestation-v1', 'nonce': hex_digest(challenge['nonce']),
                'policy_digest': policy, 'workload_digest': hex_digest(challenge['scope']['workload_digest']),
                'request_digest': digest(request), 'channel_spki_digest': channel}
            attestation.verify(body['vendor_token'], binding, now=now, issued_at=challenge['issued_at'])
            current()
            self._check_release()
            current()
            with factory() as workflow:
                current()
                if (type(workflow) is not ProtectedTradingOperations or workflow.attestation is not attestation
                    or workflow.platform != 'amd-sev-snp' or workflow.channel != channel
                    or workflow.authority.policy != policy or set(workflow.handlers) != set(actions)):
                    raise ValueError()
                result = TradingGatewayProtocol(workflow=workflow, peer_authority=CurrentPeers()).handle(wire, fingerprint, request_current=budget.check)
            current()
            self._check_release()
            current()
            return result
        except Exception:
            raise CustodyDenied('SNP_RUNTIME_DENIED_OR_UNCERTAIN') from None
        finally:
            if budget is not None:budget.retire()

    @contextmanager
    def protocol_factory(self):
        # Existing TLS gateway's request-owned protocol interface. Delaying
        # factory entry until handle() prevents pre-attestation secret setup.
        yield _SnpProtocol(self)


class _SnpProtocol(TradingGatewayProtocol):
    def __init__(self, runtime):
        self.runtime = runtime

    def handle(self, wire, peer_certificate_sha256):
        return self.runtime.handle(wire, peer_certificate_sha256)
