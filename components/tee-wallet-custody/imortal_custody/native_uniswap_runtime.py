"""Release-gated one-shot native enrollment composition, not a service launcher.

The external supervisor must supply the independently admitted handoff and all
authority adapters. No listener, approval issuer, key prompt or accepting default.
"""
import os
import sys
import threading
from pathlib import Path
from types import MethodType
from .common import CustodyDenied, digest, snapshot_public_json
from .release_manifest import SignedReleaseVerifier
from .google_snp_channel import GoogleSnpChannelVerifier
from .native_uniswap_admission import SignedNativeUniswapAdmission
from .native_uniswap_factory import ProtectedNativeUniswapInputFactory
from .native_tls_handoff import NativeTlsHandoff
from .native_uniswap_worker import dispatch_native_uniswap
from .snp_runtime import _factory_implementation
from . import native_tls_handoff, native_uniswap_admission, native_uniswap_factory, native_uniswap_worker


class NativeUniswapEnrollmentRuntime:
    def __init__(self, *, release_root, release_wire, release_verifier,
                 channel_adapter, admission, workflow_factory):
        try:
            if (sys.platform != 'linux' or os.geteuid() == 0
                    or type(release_root) not in (str,type(Path()))
                    or type(release_verifier) is not SignedReleaseVerifier
                    or type(channel_adapter) is not GoogleSnpChannelVerifier
                    or type(admission) is not SignedNativeUniswapAdmission
                    or not callable(workflow_factory)):
                raise ValueError()
            self.root = Path(release_root)
            self.wire = snapshot_public_json(release_wire)
            self.releases, self.adapter = release_verifier, channel_adapter
            self.admission, self.factory = admission, workflow_factory
            self._thread = threading.get_ident()
            self._attempted = False
            self._objects = (release_verifier, channel_adapter, admission, workflow_factory)
            self._methods = (release_verifier.verify, channel_adapter.request_binding,
                             admission.authorize_current,channel_adapter._profile)
            self._pin = (self.root, digest(self.wire), digest(snapshot_public_json(admission.scope)))
            self._check_release()
        except Exception:
            raise CustodyDenied('IMMUTABLE_NATIVE_ENROLLMENT_RUNTIME_REQUIRED') from None

    def _local_profile(self):
        if (type(self._thread) is not int or threading.get_ident()!=self._thread
                or type(self._objects) is not tuple or len(self._objects)!=4
                or type(self._methods) is not tuple or len(self._methods)!=4
                or type(self._pin) is not tuple or len(self._pin)!=3
                or type(self.root) is not type(Path()) or self.root is not self._pin[0]
                or type(self.releases) is not SignedReleaseVerifier
                or type(self.adapter) is not GoogleSnpChannelVerifier
                or type(self.admission) is not SignedNativeUniswapAdmission
                or any(a is not b for a,b in zip(
                    (self.releases,self.adapter,self.admission,self.factory),self._objects))):raise ValueError()
        for a,b in zip((self.releases.verify,self.adapter.request_binding,
                self.admission.authorize_current,self.adapter._profile),self._methods):
            if not(a is b or(type(a) is MethodType and type(b) is MethodType
                    and a.__self__ is b.__self__ and a.__func__ is b.__func__)):raise ValueError()
        if [digest(snapshot_public_json(self.wire)),digest(snapshot_public_json(self.admission.scope))]!=snapshot_public_json(list(self._pin[1:])):raise ValueError()
        return self._objects,self._methods,self._pin

    def _check_release(self):
        objects,methods,pin=NativeUniswapEnrollmentRuntime._local_profile(self)
        def local():
            current=NativeUniswapEnrollmentRuntime._local_profile(self)
            if any(a is not b for a,b in zip(current,(objects,methods,pin))):raise ValueError()
        methods[3]();local()
        SignedNativeUniswapAdmission._profile(self.admission)
        local()
        verified=methods[0](self.root,snapshot_public_json(self.wire));local()
        verified=snapshot_public_json(verified)
        if verified['release'] != snapshot_public_json(self.adapter.verifier.image):
            raise ValueError()
        required = [Path(__file__), _factory_implementation(self.factory),
                    Path(self.adapter.verifier.hardware.path)]
        required.extend(Path(module.__file__) for module in (
            native_tls_handoff,native_uniswap_admission,native_uniswap_factory,native_uniswap_worker))
        for path in [self.root,*required]:
            if (path.resolve() != path or not path.is_relative_to(self.root)
                    or not os.statvfs(path).f_flag & os.ST_RDONLY):
                raise ValueError()
        files = self.wire['payload']['files']
        if any(path.relative_to(self.root).as_posix() not in files for path in required):
            raise ValueError()
        native = Path(self.adapter.verifier.hardware.path).relative_to(self.root).as_posix()
        if files[native] != self.adapter.verifier.hardware.sha:
            raise ValueError()
        # The complete signed tree must not hide a writable nested mount.
        if any(not os.statvfs(self.root/name).f_flag & os.ST_RDONLY for name in files):
            raise ValueError()
        local()

    def handle(self, *, channel, expected_binding):
        owned = False
        try:
            if threading.get_ident() != self._thread or type(channel) is not NativeTlsHandoff:
                raise ValueError()
            owned = True
            if self._attempted:
                raise ValueError()
            self._attempted = True
            NativeUniswapEnrollmentRuntime._check_release(self)
            # Validate primitive fields before cloning: callers must not supply
            # an object whose deepcopy/descriptor can execute provider code.
            fields = {'protocol','origin','policy_digest','workload_digest',
                      'release_digest','channel_spki_digest','nonce'}
            if (type(expected_binding) is not dict or len(expected_binding) != 7
                    or any(type(k) is not str for k in expected_binding)
                    or set(expected_binding) != fields
                    or any(type(v) is not str or len(v)>2048 for v in expected_binding.values())):
                raise ValueError()
            binding = dict(expected_binding)
            self.adapter.request_binding(snapshot_public_json(binding))
            SignedNativeUniswapAdmission.authorize_current(self.admission, channel=channel)
            NativeUniswapEnrollmentRuntime._check_release(self)
            # No private record/factory construction before current signed
            # release and exact native-process/session admission checks pass.
            with self.factory() as workflow:
                if (type(workflow) is not ProtectedNativeUniswapInputFactory
                        or workflow.adapter is not self.adapter
                        or workflow.admission is not self.admission):
                    raise ValueError()
                workflow._profile()
                NativeUniswapEnrollmentRuntime._check_release(self)
                result = dispatch_native_uniswap(channel=channel,factory=workflow,
                                                 expected_binding=binding)
            NativeUniswapEnrollmentRuntime._check_release(self)
            return result
        except Exception:
            raise CustodyDenied('NATIVE_ENROLLMENT_RUNTIME_DENIED_OR_UNCERTAIN') from None
        finally:
            if owned:
                try:
                    NativeTlsHandoff.close(channel)
                except Exception:
                    raise CustodyDenied('NATIVE_ENROLLMENT_RUNTIME_DENIED_OR_UNCERTAIN') from None
