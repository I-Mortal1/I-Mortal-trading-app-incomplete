"""Software TPM/root/release signatures; SNP hardware and readonly mount mocked."""
import copy,hashlib,types,unittest
from pathlib import Path
from unittest.mock import Mock,patch
from cryptography.hazmat.primitives.asymmetric import ed25519
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.checkpoint import b64
from imortal_custody.release_manifest import SignedReleaseVerifier
from imortal_custody.evm_runtime_authority import SignedV3WorkerRuntimeAuthority
import imortal_custody.evm_runtime_authority as module
import test_registration_tee as fixture

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture.TeeTests.setUpClass()
    def setUp(self):
        self.f=fixture.TeeTests();self.f.setUp();self.addCleanup(self.f.tearDown)
        self.root=Path(self.f.tmp.name)/'runtime';self.root.mkdir()
        self.node=self.root/'node';self.node.write_bytes(b'ELF fixture only')
        self.release=self.root/'release.json';self.release.write_bytes(b'{}')
        self.config=self.root/'configuration.json';self.config.write_bytes(canonical({'chain_id':8453}))
        (self.root/'custody').mkdir();(self.root/'custody/deployment-worker-cli-v3.mjs').write_bytes(b'public CLI fixture')
        native=self.root/'snp';native.write_bytes(b'SNP worker fixture')
        self.f.worker.path=str(native);self.f.worker.sha=self.sha(native)
        # Re-enroll the software gate profile BEFORE creating an operation.
        self.f.gate=self.f.make_gate()
        for name,m in [('runtime',module),('transport',module.evm_worker_transport),('adapter',module.evm_deployment),('registration',module.registration_tee),('release',module.release_manifest)]:
            path=self.root/(name+'.py');path.write_bytes((name+' fixture').encode())
            patcher=patch.object(m,'__file__',str(path));patcher.start();self.addCleanup(patcher.stop)
        self.key=ed25519.Ed25519PrivateKey.generate();self.current=True;self.release_action=None
        payload=dict(protocol='imortal-release-v1',release=self.f.verifier.image,version=1,issued_at=900,expires_at=1100,
                     files={p.relative_to(self.root).as_posix():self.sha(p) for p in self.root.rglob('*') if p.is_file()})
        self.wire=dict(payload=payload,signature=b64(self.key.sign(canonical(payload))))
        self.identity=dict(protocol='imortal-v3-proof-runtime-v1',runtime_digest=digest(payload),node_sha256=self.sha(self.node),
                           script_sha256=self.sha(self.root/'custody/deployment-worker-cli-v3.mjs'),release_sha256=self.sha(self.release),configuration_digest=digest({'chain_id':8453}))
        self.verifier=SignedReleaseVerifier(public_key=self.key.public_key().public_bytes_raw(),current_release=lambda *args:self.release_action(*args) if self.release_action is not None else self.current,clock=lambda:self.f.now)
        self.mount=patch.object(module.os,'statvfs',return_value=types.SimpleNamespace(f_flag=module.os.ST_RDONLY));self.mount.start();self.addCleanup(self.mount.stop)
        self.runtime=self.make();self.operation=self.f.consume()
    @staticmethod
    def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    def make(self):return SignedV3WorkerRuntimeAuthority(authority=self.f.gate,release_verifier=self.verifier,release_root=str(self.root),release_wire=self.wire,worker_identity=self.identity,node_path=str(self.node),release_path=str(self.release),configuration_path=str(self.config))
    def check(self):return self.runtime.verify_current(runtime_root=str(self.root),identity=copy.deepcopy(self.identity),authorize=lambda:True)
    def denied(self):
        with self.assertRaisesRegex(CustodyDenied,'^SIGNED_V3_RUNTIME_DENIED$'):self.check()
    def test_live_root_signed_release_and_software_attestation(self):self.assertTrue(self.check())
    def test_completed_root_allowed_only_with_current_result(self):
        self.f.gate.finish(self.operation,result_digest='2'*64);self.assertTrue(self.check())
    def test_denied_root_rejected_even_with_true_callback(self):self.f.gate.finish(self.operation);self.denied()
    def test_missing_operation(self):self.runtime.authority=self.f.make_gate();self.denied()
    def test_release_revocation(self):self.current=False;self.denied()
    def test_hardware_or_bootstrap_trust_revocation(self):self.f.trusted=False;self.denied()
    def test_bad_measurement(self):self.f.collector.collect.return_value={};self.f.collector.collect.side_effect=None;self.denied()
    def test_channel_change(self):self.f.channel.current_spki_digest.return_value='0'*64;self.denied()
    def test_file_change(self):self.node.write_bytes(b'changed');self.denied()
    def test_extra_file(self):(self.root/'unexpected').write_bytes(b'extra');self.denied()
    def test_symlink(self):(self.root/'link').symlink_to(self.node);self.denied()
    def test_writable_nested_mount(self):
        module.os.statvfs.side_effect=lambda p:types.SimpleNamespace(f_flag=0 if Path(p)==self.node else module.os.ST_RDONLY)
        self.denied()
    def test_wrong_expected_runtime(self):self.identity['runtime_digest']='0'*64;self.denied()
    def test_wrong_root(self):
        with self.assertRaises(CustodyDenied):self.runtime.verify_current(runtime_root='/tmp',identity=self.identity,authorize=lambda:True)
    def test_mutated_wire(self):self.runtime._wire['payload']['version']=2;self.denied()
    def test_rebound_release_provider(self):self.verifier.current=lambda *_:True;self.denied()
    def test_false_authorization(self):
        with self.assertRaises(CustodyDenied):self.runtime.verify_current(runtime_root=str(self.root),identity=self.identity,authorize=lambda:False)
    def test_missing_operation_on_same_authority(self):self.f.gate._operation=None;self.denied()
    def test_expired_signed_release(self):self.f.now=1100;self.denied()
    def test_bad_release_signature(self):
        self.wire['signature']=b64(bytes(64));self.runtime=self.make();self.denied()
    def test_signed_release_wrong_image(self):
        self.wire['payload']['release']='f'*64
        self.wire['signature']=b64(self.key.sign(canonical(self.wire['payload'])))
        self.identity['runtime_digest']=digest(self.wire['payload']);self.runtime=self.make();self.denied()
    def test_worker_hash_not_same_as_signed_tree(self):
        self.identity['node_sha256']='0'*64;self.runtime=self.make();self.denied()
    def test_root_revoked_during_release_approval(self):
        def revoke(*args):self.f.gate.finish(self.operation);return True
        self.release_action=revoke;self.runtime=self.make();self.denied()
    def test_configuration_not_bound_to_signed_release(self):
        self.identity['configuration_digest']='f'*64;self.runtime=self.make();self.denied()
    def test_configuration_tampering(self):self.config.write_bytes(b'{"chain_id":1}');self.denied()
    def test_composition_helper_uses_actual_signed_pins(self):
        worker=module.compose_signed_v3_worker(authority=self.f.gate,release_verifier=self.verifier,release_root=str(self.root),release_wire=self.wire,node_path=str(self.node),release_path=str(self.release),configuration_path=str(self.config))
        self.assertTrue(worker.is_current(authorize=lambda:True))
        self.current=False
        with self.assertRaises(CustodyDenied):worker.is_current(authorize=lambda:True)
    def test_fake_composition(self):
        with self.assertRaises(CustodyDenied):SignedV3WorkerRuntimeAuthority(authority=Mock(),release_verifier=self.verifier,release_root=str(self.root),release_wire=self.wire,worker_identity=self.identity,node_path=str(self.node),release_path=str(self.release),configuration_path=str(self.config))

if __name__=='__main__':unittest.main()
