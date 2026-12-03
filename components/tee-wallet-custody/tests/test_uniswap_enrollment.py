"""Synthetic API credential staging; no production authority or key enrollment."""
import base64
import traceback
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.private_records import RecordScope
from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.uniswap_enrollment import ProtectedUniswapCredentialStager


class Records(AnchoredPrivateRecordRepository):
    def __init__(self): self.writes = []
    def save(self, scope, value, *, previous_revision):
        self.writes.append((scope, dict(value), previous_revision))
        return dict(record_ref=scope.record_ref, revision=scope.revision)


class Registry:
    def __init__(self):
        self.allowed = True
        self.binding = dict(scope=RecordScope('11111111-1111-4111-8111-111111111111',
            '22222222-2222-4222-8222-222222222222',
            '33333333-3333-4333-8333-333333333333', 1, 'connection'),
            previous_revision=0, inactive=True)
    def quote_enrollment_is_current(self, request): return self.allowed
    def quote_enrollment_binding(self, request): return self.binding


class Tests(unittest.TestCase):
    def setUp(self):
        self.records, self.registry = Records(), Registry()
        self.stager = ProtectedUniswapCredentialStager(records=self.records, registry=self.registry)
        self.key = bytearray(b'synthetic-api-credential')
        self.args = dict(enrollment_ref='a'*64, credential_ref='b'*64,
                         api_key=self.key, authorize=lambda: True)
    def stage(self): return self.stager.stage_quote_api_key(**self.args)
    def denied(self):
        with self.assertRaises(CustodyDenied) as caught: self.stage()
        self.assertEqual(str(caught.exception), 'PROTECTED_QUOTE_ENROLLMENT_DENIED_OR_UNCERTAIN')
        self.assertFalse(any(self.key))
    def test_staged_not_activated(self):
        result = self.stage()
        self.assertTrue(result['staged']); self.assertFalse(result['activated'])
        self.assertNotIn('api_key_b64', result); self.assertFalse(any(self.key))
        self.assertEqual(base64.b64decode(self.records.writes[0][1]['api_key_b64']),
                         b'synthetic-api-credential')
    def test_revoked_never_writes(self):
        self.registry.allowed = False; self.denied(); self.assertFalse(self.records.writes)
    def test_active_scope_copy_hook_denies_and_wipes_without_write(self):
        touched=[]
        class Poison:
            def __deepcopy__(self,memo):touched.append(True);return {}
        self.registry.binding['scope']=Poison()
        self.denied();self.assertEqual(touched,[]);self.assertFalse(self.records.writes)
    def test_nonboolean_authorization_never_writes(self):
        for answer in (None, False, 1, 'true'):
            self.setUp(); self.args['authorize'] = lambda: answer
            self.denied(); self.assertFalse(self.records.writes)
    def test_registry_truthy_is_not_authority(self):
        self.registry.allowed = 1; self.denied(); self.assertFalse(self.records.writes)
    def test_invalid_ref_wipes_without_write(self):
        self.args['enrollment_ref'] = 'invalid'; self.denied(); self.assertFalse(self.records.writes)
    def test_active_or_extra_binding_rejected(self):
        for change in ({'inactive':False}, {'extra':True}, {'previous_revision':True}, {'previous_revision':1}):
            self.setUp(); self.registry.binding.update(change)
            self.denied(); self.assertFalse(self.records.writes)
    def test_wrong_purpose_rejected(self):
        old=self.registry.binding['scope']
        self.registry.binding['scope']=RecordScope(old.tenant_ref, old.record_ref, old.key_ref, 1, 'profile')
        self.denied(); self.assertFalse(self.records.writes)
    def test_method_replacement_rejected(self):
        self.registry.quote_enrollment_is_current=lambda request: True
        self.denied(); self.assertFalse(self.records.writes)
    def test_binding_change_during_authorization_denied(self):
        count=[0]
        def authorize():
            count[0]+=1
            if count[0]==5: self.registry.binding['previous_revision']=5
            return True
        self.args['authorize']=authorize
        self.denied(); self.assertFalse(self.records.writes)
    def test_revocation_after_write_uncertain_not_success(self):
        original=self.records.save
        def save(*args, **kwargs):
            result=original(*args, **kwargs); self.registry.allowed=False; return result
        self.records.save=save
        self.stager=ProtectedUniswapCredentialStager(records=self.records, registry=self.registry)
        self.denied(); self.assertEqual(len(self.records.writes), 1)
    def test_bad_input_and_recognizable_private_scalar_denied(self):
        for value in (b'bad\nheader', b'a'*4097, b'1'*64, b'0x'+b'a'*64, b''):
            self.setUp(); self.key=bytearray(value); self.args['api_key']=self.key
            self.denied(); self.assertFalse(self.records.writes)
    def test_immutable_secret_input_denied(self):
        self.args['api_key']=b'synthetic-api-credential'
        with self.assertRaises(CustodyDenied): self.stage()
        self.assertFalse(self.records.writes)
    def test_provider_diagnostics_hidden_and_input_wiped(self):
        def save(*args, **kwargs): raise RuntimeError('synthetic-secret-diagnostic')
        self.records.save=save
        self.stager=ProtectedUniswapCredentialStager(records=self.records, registry=self.registry)
        try: self.stage(); self.fail('Failure accepted')
        except CustodyDenied as error:
            self.assertNotIn('synthetic-secret-diagnostic', ''.join(traceback.format_exception(error)))
        self.assertFalse(any(self.key))
    def test_missing_providers_denied(self):
        for records, registry in ((object(),self.registry),(self.records,object())):
            with self.assertRaises(CustodyDenied):
                ProtectedUniswapCredentialStager(records=records, registry=registry)


class DurableTests(unittest.TestCase):
    def setUp(self):
        import test_anchored_records as fixtures
        self.fixture=fixtures.AnchoredRecordTests()
        self.fixture.setUp()
        self.registry=Registry()
        self.registry.binding['scope']=self.fixture.scope
        self.stager=ProtectedUniswapCredentialStager(records=self.fixture.repo, registry=self.registry)
        self.args=dict(enrollment_ref='a'*64, credential_ref='b'*64,
                       api_key=bytearray(b'synthetic-staging-only'), authorize=lambda: True)
    def tearDown(self): self.fixture.tearDown()
    def test_durable_ciphertext_and_duplicate_stage_denied(self):
        self.stager.stage_quote_api_key(**self.args)
        record=self.fixture.repo.read(self.fixture.scope)
        self.assertEqual(base64.b64decode(record['api_key_b64']), b'synthetic-staging-only')
        for path in self.fixture.root.glob('records*'):
            raw=path.read_bytes()
            self.assertNotIn(b'synthetic-staging-only', raw)
            self.assertNotIn(base64.b64encode(b'synthetic-staging-only'), raw)
        self.args['api_key']=bytearray(b'another-synthetic-value')
        with self.assertRaises(CustodyDenied): self.stager.stage_quote_api_key(**self.args)
        self.assertEqual(self.fixture.repo.read(self.fixture.scope),record)
    def test_independent_codec_revocation_prevents_storage(self):
        self.fixture.allowed=False
        with self.assertRaises(CustodyDenied): self.stager.stage_quote_api_key(**self.args)
        self.assertFalse(any(self.args['api_key']))
        self.fixture.allowed=True
        with self.assertRaises(CustodyDenied): self.fixture.repo.read(self.fixture.scope)


if __name__ == '__main__': unittest.main()
