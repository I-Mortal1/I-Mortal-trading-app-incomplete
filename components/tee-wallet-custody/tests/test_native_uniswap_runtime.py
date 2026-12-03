"""Real TLS/IPC and signed release tree; immutable mounts/SNP remain fixtures."""
import base64
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from contextlib import contextmanager
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import ed25519
import test_native_uniswap_factory as native
import test_registration_tee as tee
from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.google_snp import PinnedSnpHardwareWorker
from imortal_custody.release_manifest import SignedReleaseVerifier
from imortal_custody.native_uniswap_runtime import NativeUniswapEnrollmentRuntime
from imortal_custody import native_uniswap_runtime as module


@unittest.skipUnless(sys.platform=='linux' and os.geteuid()!=0,'non-root Linux IPC required')
class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): native.Tests.setUpClass()

    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)
        executable=self.root/'snp-worker';executable.write_bytes(b'\x7fELF synthetic hardware fixture')
        executable.chmod(0o500)
        def worker(**kwargs):
            return PinnedSnpHardwareWorker(**{**kwargs,'executable':str(executable),
                'executable_sha256':hashlib.sha256(executable.read_bytes()).hexdigest()})
        with patch.object(tee,'PinnedSnpHardwareWorker',worker):
            self.f=native.Tests('test_public_proof_then_private_input_then_inactive_encrypted_staging')
            self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.case.send_preamble=True
        self.opens=[];self.current=True
        factory_source='@contextmanager\ndef factory():\n    opens.append(True)\n    with fixture.factory() as workflow:\n        yield workflow\n'
        factory_path=self.root/'factory.py';factory_path.write_text(factory_source)
        namespace=dict(contextmanager=contextmanager,opens=self.opens,fixture=self.f)
        exec(compile(factory_source,str(factory_path),'exec'),namespace)
        # Only module location and immutable-mount observations are synthesized.
        # The release verifier still reads/hashes the whole tree and checks a
        # genuine software signature/current-release decision each time.
        for index,target in enumerate((module,module.native_tls_handoff,module.native_uniswap_admission,
                                       module.native_uniswap_factory,module.native_uniswap_worker)):
            artifact=self.root/f'module-{index}.bin';artifact.write_bytes(Path(target.__file__).read_bytes())
            location=patch.object(target,'__file__',str(artifact));location.start();self.addCleanup(location.stop)
        readonly=patch.object(module.os,'statvfs',return_value=types.SimpleNamespace(f_flag=os.ST_RDONLY))
        readonly.start();self.addCleanup(readonly.stop)
        self.readonly=readonly
        key=ed25519.Ed25519PrivateKey.generate();self.release_key=key
        now=self.f.case.case.now
        payload=dict(protocol='imortal-release-v1',release=self.f.case.adapter.verifier.image,
                     version=1,issued_at=now-1,expires_at=now+100,
                     files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in self.root.iterdir()})
        self.wire=dict(payload=payload,signature=base64.urlsafe_b64encode(key.sign(canonical(payload))).decode().rstrip('='))
        self.arguments=dict(release_root=self.root,release_wire=self.wire,
            release_verifier=SignedReleaseVerifier(public_key=key.public_key().public_bytes_raw(),
                current_release=lambda *_:self.current,clock=lambda:self.f.case.case.now),
            channel_adapter=self.f.case.adapter,admission=self.f.admission,workflow_factory=namespace['factory'])
        self.runtime=NativeUniswapEnrollmentRuntime(**self.arguments)

    def handle(self,**changes):
        self.f.case.go.set()
        return self.runtime.handle(**{'channel':self.f.channel,'expected_binding':self.f.case.binding,**changes})

    def denied_before_factory(self,**changes):
        with self.assertRaises(CustodyDenied):self.handle(**changes)
        self.assertEqual(self.opens,[])
        self.assertNotIn(2,self.f.calls)
        self.assertEqual(self.f.case.root_state(),'issued')

    def test_signed_immutable_composition_stages_inactive_once(self):
        result=self.handle();self.f.case.thread.join(timeout=5)
        self.assertTrue(result['staged']);self.assertFalse(result['activated'])
        self.assertEqual(self.opens,[True]);self.assertTrue(self.f.case.result['proof_verified'])
        self.assertTrue(self.f.case.result['input_sent'])
        self.assertEqual(self.f.case.root_state(),'signed')
        with self.assertRaises(CustodyDenied):self.handle()

    def test_revoked_release_denies_before_factory(self):
        self.current=False;self.denied_before_factory()

    def test_changed_release_artifact_denies_before_factory(self):
        (self.root/'module-0.bin').write_bytes(b'tampered');self.denied_before_factory()

    def test_writable_mount_denies_before_factory(self):
        self.readonly.stop()
        with patch.object(module.os,'statvfs',return_value=types.SimpleNamespace(f_flag=0)):
            self.denied_before_factory()

    def test_revoked_native_admission_denies_before_factory(self):
        self.f.transport.approved=False;self.denied_before_factory()

    def test_wrong_exact_binding_denies_before_factory(self):
        self.denied_before_factory(expected_binding={**self.f.case.binding,'release_digest':'0'*64})

    def test_factory_substitution_denies_before_call(self):
        self.runtime.factory=lambda:self.opens.append('substitute');self.denied_before_factory()

    def test_poison_binding_never_deepcopied(self):
        class Poison:
            def __deepcopy__(self,memo):raise AssertionError('untrusted code ran')
        self.denied_before_factory(expected_binding={**self.f.case.binding,'origin':Poison()})

    def test_profile_requires_exact_services(self):
        for change in ({'release_verifier':object()},{'channel_adapter':object()},{'admission':object()}):
            with self.assertRaises(CustodyDenied):NativeUniswapEnrollmentRuntime(**{**self.arguments,**change})

    def test_constructor_release_wire_never_invokes_copy_hook(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append(True);return {}
        with self.assertRaises(CustodyDenied):
            NativeUniswapEnrollmentRuntime(**{**self.arguments,'release_wire':{'payload':Poison()}})
        self.assertEqual(touched,[]);self.assertEqual(self.opens,[])

    def test_constructor_root_never_invokes_path_hook(self):
        touched=[]
        class Poison:
            def __fspath__(self):touched.append(True);return '/never-open'
        with self.assertRaises(CustodyDenied):
            NativeUniswapEnrollmentRuntime(**{**self.arguments,'release_root':Poison()})
        self.assertEqual(touched,[]);self.assertEqual(self.opens,[])

    def test_release_revocation_during_factory_entry_denies_before_input(self):
        # Construct a separately signed release containing this fixture factory;
        # never mutate an existing runtime's pinned callable to authorize it.
        source='@contextmanager\ndef factory():\n    with fixture.factory() as workflow:\n        outer.current=False\n        yield workflow\n'
        path=self.root/'factory.py';path.write_text(source)
        namespace=dict(contextmanager=contextmanager,fixture=self.f,outer=self)
        exec(compile(source,str(path),'exec'),namespace)
        wire=deepcopy(self.wire);wire['payload']['files']['factory.py']=hashlib.sha256(path.read_bytes()).hexdigest()
        wire['signature']=base64.urlsafe_b64encode(self.release_key.sign(canonical(wire['payload']))).decode().rstrip('=')
        runtime=NativeUniswapEnrollmentRuntime(**{**self.arguments,'release_wire':wire,'workflow_factory':namespace['factory']})
        self.f.case.go.set()
        with self.assertRaises(CustodyDenied):runtime.handle(channel=self.f.channel,expected_binding=self.f.case.binding)
        self.assertNotIn(2,self.f.calls);self.assertEqual(self.f.case.root_state(),'issued')

    def test_independent_release_must_match_measured_workload(self):
        # No locally matching file hash substitutes for the enrolled image.
        wire=deepcopy(self.wire);wire['payload']['release']='0'*64
        wire['signature']=base64.urlsafe_b64encode(self.release_key.sign(canonical(wire['payload']))).decode().rstrip('=')
        with self.assertRaises(CustodyDenied):NativeUniswapEnrollmentRuntime(**{**self.arguments,'release_wire':wire})
        self.assertEqual(self.opens,[])
