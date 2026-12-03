"""I_Mortal composition integration with software TPM/root fixtures.
Only hardware acceptance and the immutable mount observation are mocked. These
mocks are confined to tests; this is not evidence of a deployed SNP workload.
"""
import base64, copy, hashlib, tempfile, types, unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.google_snp import PinnedSnpHardwareWorker, GoogleSnpTokenVerifier
from imortal_custody.measured_workload import MeasuredWorkloadProof, SignedWorkloadEnrollment
from imortal_custody.release_manifest import SignedReleaseVerifier
from imortal_custody.snp_runtime import SnpTradingRuntime
import imortal_custody.snp_runtime as runtime_module
import test_measured_workload as measured
import test_trading_gateway as gateway


class SnpRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enrollment_key = ed25519.Ed25519PrivateKey.generate()
        cls.ak = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.channel = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def setUp(self):
        self.f = gateway.TradingGatewayTests(); self.f.setUp()
        self.tmp = tempfile.TemporaryDirectory(); self.root = Path(self.tmp.name)
        workflow = self.f.f.workflow
        # This fixture exercises Kraken only; generic dummy DEX handlers do not
        # establish supported production DEX execution capabilities.
        workflow.handlers = {'kraken': workflow.handlers['kraken']}
        original_binding = workflow.binding(self.f.body['request'], self.f.body['challenge'])
        # The channel public key in this synthetic proof must also be the exact
        # channel pinned by the workflow and vendor policy.
        override = dict(original_binding); override.pop('channel_spki_digest')
        self.binding, self.hardware, self.proof = measured.fixture(self.enrollment_key, self.ak, self.channel, override)
        workflow.channel = self.binding['channel_spki_digest']
        self.native = self.root/'native'; self.native.write_bytes(b'\x7fELF fixture only'); self.native.chmod(0o500)
        worker = PinnedSnpHardwareWorker(executable=str(self.native), executable_sha256=hashlib.sha256(self.native.read_bytes()).hexdigest(), policy={'Digest': self.binding['policy_digest'], 'WorkloadDigest': self.binding['workload_digest'], 'ChannelSPKIDigest': self.binding['channel_spki_digest']})
        vendor = GoogleSnpTokenVerifier(hardware=worker, measured_workload=MeasuredWorkloadProof(enrollment=SignedWorkloadEnrollment(public_key=self.enrollment_key.public_key().public_bytes_raw(), current=lambda *_: True)), current_trust=lambda *_: True, clock=lambda: self.f.f.f.now, policy_digest=self.binding['policy_digest'], workload_digest=self.binding['workload_digest'], channel_spki_digest=self.binding['channel_spki_digest'])
        workflow.attestation = vendor
        self.body = copy.deepcopy(self.f.body)
        self.body['vendor_token'] = {'protocol': 'imortal-google-snp-token-v1', 'report_b64': measured.b64(b'fixture-report'), 'workload_proof': self.proof}
        self.opens = []
        factory_path = self.root/'factory.py'
        factory_source = '@contextmanager\ndef factory():\n    opens.append(True)\n    yield workflow\n'
        factory_path.write_text(factory_source)
        namespace = {'contextmanager': contextmanager, 'workflow': workflow, 'opens': self.opens}
        exec(compile(factory_source, str(factory_path), 'exec'), namespace)
        self.json_path = self.root/'trading_json.py'; self.json_path.write_bytes(b'fixture immutable bounded JSON source')
        self.dependencies_path = self.root/'runtime_dependencies.py'; self.dependencies_path.write_bytes(b'fixture immutable dependency inventory source')
        self.subject_path = self.root/'trading_subject.py'; self.subject_path.write_bytes(b'fixture immutable trading subject source')
        self.budget_path = self.root/'trading_request_budget.py'; self.budget_path.write_bytes(b'fixture immutable request budget source')
        self.admission_path = self.root/'dex_execution_admission.py'; self.admission_path.write_bytes(b'fixture immutable DEX admission source')
        self.module_path = self.root/'snp_runtime.py'; self.module_path.write_bytes(b'fixture immutable runtime source')
        self.release_key = ed25519.Ed25519PrivateKey.generate(); self.release_current = True
        payload = {'protocol': 'imortal-release-v1', 'release': vendor.image, 'version': 1, 'issued_at': 900, 'expires_at': 1100, 'files': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in self.root.iterdir()}}
        wire = {'payload': payload, 'signature': base64.urlsafe_b64encode(self.release_key.sign(canonical(payload))).decode().rstrip('=')}
        self.readonly = patch.object(runtime_module.os, 'statvfs', return_value=types.SimpleNamespace(f_flag=runtime_module.os.ST_RDONLY)); self.readonly.start()
        self.module = patch.object(runtime_module, '__file__', str(self.module_path)); self.module.start()
        self.native_mock = patch.object(worker, 'verify', return_value=self.hardware); self.native_mock.start()
        original_artifact = runtime_module._factory_implementation
        self.loaded_artifacts = patch.object(runtime_module, 'loaded_runtime_artifacts', return_value=()); self.loaded_artifacts.start()
        self.admission_artifact = patch.object(runtime_module, '_factory_implementation', side_effect=lambda function: self.admission_path if (function is runtime_module.require_supported_dex_actions or function is runtime_module.snapshot_enabled_actions) else self.budget_path if function is runtime_module.new_trading_budget else self.subject_path if function is runtime_module.snapshot_trading_subject else self.dependencies_path if function is runtime_module.loaded_runtime_artifacts else self.json_path if function is runtime_module.strict_json else original_artifact(function)); self.admission_artifact.start()
        self.arguments = dict(release_root=self.root, release_wire=wire, release_verifier=SignedReleaseVerifier(public_key=self.release_key.public_key().public_bytes_raw(), current_release=lambda *_: self.release_current, clock=lambda: self.f.f.f.now), attestation=vendor, workflow_factory=namespace['factory'], peer_authority=self.f.protocol.peers, enabled_actions={v: frozenset({'exchange.order'}) for v in workflow.handlers})
        self.runtime = SnpTradingRuntime(**self.arguments)

    def tearDown(self):
        self.loaded_artifacts.stop(); self.admission_artifact.stop(); self.native_mock.stop(); self.module.stop(); self.readonly.stop(); self.tmp.cleanup(); self.f.tearDown()

    def test_measured_runtime_executes_root_operation_once(self):
        result = self.runtime.handle(canonical(self.body), self.f.fingerprint)
        self.assertEqual(result['result'], {'id': 'order-1'})
        with self.assertRaises(CustodyDenied): self.runtime.handle(canonical(self.body), self.f.fingerprint)
        self.assertEqual(self.f.f.effects, 1)

    def test_unattested_or_unknown_peer_never_constructs_private_workflow(self):
        bad = copy.deepcopy(self.body); bad['vendor_token']['workload_proof']['channel_signature_b64'] = measured.b64(b'bad')
        for body, peer in ((bad, self.f.fingerprint), (self.body, '0'*64)):
            with self.assertRaises(CustodyDenied): self.runtime.handle(canonical(body), peer)
        self.assertEqual(self.opens, []); self.assertEqual(self.f.f.f.key_uses, 0)

    def test_modified_revoked_or_writable_release_stops_before_private_factory(self):
        self.release_current = False
        with self.assertRaises(CustodyDenied): self.runtime.handle(canonical(self.body), self.f.fingerprint)
        self.release_current = True
        self.module_path.write_bytes(b'tampered')
        with self.assertRaises(CustodyDenied): self.runtime.handle(canonical(self.body), self.f.fingerprint)
        self.assertEqual(self.opens, [])
        with patch.object(runtime_module.os, 'statvfs', return_value=types.SimpleNamespace(f_flag=0)), self.assertRaises(CustodyDenied): SnpTradingRuntime(**self.arguments)

    def test_valid_attestation_cannot_replace_root_authorization(self):
        self.body['root_receipt']['signature'] = 'bad'
        with self.assertRaises(CustodyDenied): self.runtime.handle(canonical(self.body), self.f.fingerprint)
        self.assertEqual(self.f.f.effects, 0); self.assertEqual(self.f.f.f.key_uses, 0)

    def test_no_other_platform_or_venue_fallback(self):
        self.f.f.workflow.platform = 'intel-tdx'
        with self.assertRaises(CustodyDenied): self.runtime.handle(canonical(self.body), self.f.fingerprint)
        self.f.f.workflow.platform = 'amd-sev-snp'
        self.body['request']['venue_id'] = 'unknown'
        with self.assertRaises(CustodyDenied): self.runtime.handle(canonical(self.body), self.f.fingerprint)
        self.assertEqual(self.f.f.effects, 0)
