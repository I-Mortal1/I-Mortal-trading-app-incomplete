"""Real local journals/software cipher; synthetic authority, no TEE acceptance."""
import base64
import traceback
import unittest
from dataclasses import replace
import test_anchored_records as fixtures
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.uniswap_credential_registry import ProtectedUniswapCredentialRegistry
from imortal_custody.uniswap_enrollment import ProtectedUniswapCredentialStager
from imortal_custody.uniswap_credentials import ProtectedUniswapQuoteCredentials, ORIGIN, PURPOSE


class Authority:
    def __init__(self): self.allowed=True; self.denied=set(); self.requests=[]
    def authorize_quote_credential(self, **kwargs):
        self.requests.append(kwargs)
        return self.allowed if kwargs['operation'] not in self.denied else False


class Tests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.AnchoredRecordTests();self.f.setUp()
        self.f.anchor.enroll('c'*64,dict(sequence=0,head=GENESIS))
        self.journal=AuthorizationJournal(self.f.root/'registry',stream='c'*64,
                                           anchor=self.f.anchor,bootstrap=True)
        self.authority=Authority();self.registry=self.make_registry()
        self.args=dict(enrollment_ref='d'*64,credential_ref='e'*64,authorize=lambda:True)
        self.request=dict(credential_ref='e'*64,origin=ORIGIN,purpose=PURPOSE)
    def make_registry(self):
        return ProtectedUniswapCredentialRegistry(journal=self.journal,records=self.f.repo,
                    authority=self.authority,reserved_streams=('9'*64,))
    def tearDown(self): self.journal.close();self.f.tearDown()
    def reserve(self, **changes):
        return self.registry.reserve(**{**self.args,'scope':self.f.scope,**changes})
    def stage(self):
        key=bytearray(b'synthetic-registry-api-only')
        result=ProtectedUniswapCredentialStager(records=self.f.repo,registry=self.registry).stage_quote_api_key(
            **self.args,api_key=key)
        self.assertFalse(any(key));return result
    def release(self):
        return ProtectedUniswapQuoteCredentials(records=self.f.repo,registry=self.registry).release_quote_api_key(
            **self.request,authorize=lambda:True)
    def test_separate_publication_then_revocation(self):
        self.assertFalse(self.reserve()['activated'])
        self.assertFalse(self.registry.quote_credential_is_current(self.request))
        self.assertFalse(self.stage()['activated'])
        with self.assertRaises(CustodyDenied): self.release()
        result=self.registry.publish(**self.args)
        self.assertTrue(result['quote_use_published']);self.assertFalse(result['signing_enabled'])
        key=self.release();self.assertEqual(key,b'synthetic-registry-api-only');key[:]=b'\0'*len(key)
        self.assertFalse(self.registry.quote_enrollment_is_current({**self.request,'enrollment_ref':'d'*64}))
        self.assertTrue(self.registry.revoke(**self.args)['revoked'])
        with self.assertRaises(CustodyDenied): self.release()
        with self.assertRaises(CustodyDenied): self.registry.publish(**self.args)
    def test_publication_without_record_denied(self):
        self.reserve()
        with self.assertRaises(CustodyDenied): self.registry.publish(**self.args)
        self.assertFalse(self.registry.quote_credential_is_current(self.request))
    def test_unreserved_stage_denied_and_wipes(self):
        with self.assertRaises(CustodyDenied): self.stage()
    def test_invalid_authorization_never_reserves(self):
        for value in (None,False,1,'true'):
            with self.subTest(value=value),self.assertRaises(CustodyDenied):
                self.reserve(authorize=lambda:value)
        self.assertIsNone(self.journal.current(self.registry._slot('e'*64)))
    def test_independent_authority_strict_boolean(self):
        self.authority.allowed=1
        with self.assertRaises(CustodyDenied): self.reserve()
    def test_duplicate_reservation_and_scope_reuse_denied(self):
        self.reserve()
        with self.assertRaises(CustodyDenied): self.reserve()
        with self.assertRaises(CustodyDenied): self.reserve(enrollment_ref='f'*64,credential_ref='0'*64)
    def test_enrollment_reference_reuse_denied(self):
        self.reserve()
        other=replace(self.f.scope,record_ref='44444444-4444-4444-8444-444444444444')
        with self.assertRaises(CustodyDenied): self.reserve(credential_ref='0'*64,scope=other)
    def test_existing_record_not_adopted(self):
        self.f.repo.save(self.f.scope,{'unrelated':'synthetic'},previous_revision=0)
        with self.assertRaises(CustodyDenied): self.reserve()
    def test_nonfirst_revision_and_wrong_purpose_denied(self):
        for scope in (replace(self.f.scope,revision=2),replace(self.f.scope,purpose='profile')):
            with self.assertRaises(CustodyDenied): self.reserve(scope=scope)
    def test_binding_substitution_denied(self):
        self.reserve()
        for changed in ({'origin':'https://invalid.example'},{'purpose':'wallet-signing'},
                        {'credential_ref':'0'*64},{'enrollment_ref':'f'*64},{'approval':True}):
            request={**self.request,'enrollment_ref':'d'*64,**changed}
            self.assertFalse(self.registry.quote_enrollment_is_current(request))
    def test_method_replacement_denied(self):
        self.reserve();self.authority.authorize_quote_credential=lambda **kwargs:True
        self.assertFalse(self.registry.quote_enrollment_is_current({**self.request,'enrollment_ref':'d'*64}))
    def test_revoked_reservation_cannot_stage(self):
        self.reserve();self.registry.revoke(**self.args)
        with self.assertRaises(CustodyDenied): self.stage()
    def test_authority_rejection_prevents_publication_and_release(self):
        self.reserve();self.stage();self.authority.denied.add('publish')
        with self.assertRaises(CustodyDenied): self.registry.publish(**self.args)
        self.authority.denied.clear();self.registry.publish(**self.args)
        self.authority.denied.add('release')
        with self.assertRaises(CustodyDenied): self.release()
    def test_mismatched_record_not_published(self):
        self.reserve()
        self.f.repo.save(self.f.scope,dict(protocol='imortal-uniswap-quote-credential-v1',
            credential_ref='0'*64,origin=ORIGIN,purpose=PURPOSE,
            api_key_b64=base64.b64encode(b'synthetic-only').decode()),previous_revision=0)
        with self.assertRaises(CustodyDenied): self.registry.publish(**self.args)
    def test_persisted_active_binding_survives_registry_restart(self):
        self.reserve();self.stage();self.registry.publish(**self.args)
        self.journal.close()
        self.journal=AuthorizationJournal(self.f.root/'registry',stream='c'*64,anchor=self.f.anchor)
        self.registry=self.make_registry()
        key=self.release();self.assertEqual(key,b'synthetic-registry-api-only');key[:]=b'\0'*len(key)
    def test_registry_rollback_denies_release(self):
        self.reserve();self.stage();self.registry.publish(**self.args)
        self.journal.db.execute('DELETE FROM events WHERE seq=2')
        with self.assertRaises(CustodyDenied): self.release()
    def test_reserved_stream_collision_or_missing_separation_denied(self):
        for reserved in ((),('a'*64,),('c'*64,),('9'*64,'9'*64)):
            with self.assertRaises(CustodyDenied):
                ProtectedUniswapCredentialRegistry(journal=self.journal,records=self.f.repo,
                    authority=self.authority,reserved_streams=reserved)
    def test_provider_error_has_fixed_diagnostic(self):
        def broken(**kwargs): raise RuntimeError('synthetic-private-diagnostic')
        self.authority.authorize_quote_credential=broken;self.registry=self.make_registry()
        try: self.reserve();self.fail('Unsafe authority accepted')
        except CustodyDenied as error:
            self.assertNotIn('synthetic-private-diagnostic',''.join(traceback.format_exception(error)))
    def test_stream_mutation_denied_before_release(self):
        self.reserve();self.stage();self.registry.publish(**self.args)
        original=self.journal.stream
        try:
            self.journal.stream='f'*64
            with self.assertRaises(CustodyDenied): self.release()
        finally: self.journal.stream=original
    def test_revocation_during_staged_read_prevents_publication(self):
        original=self.f.repo.read
        def read(scope):
            value=original(scope);self.authority.allowed=False;return value
        self.f.repo.read=read;self.registry=self.make_registry()
        self.reserve();self.stage()
        with self.assertRaises(CustodyDenied): self.registry.publish(**self.args)
        self.authority.allowed=True
        self.assertFalse(self.registry.quote_credential_is_current(self.request))
    def test_independent_codec_revocation_prevents_publication(self):
        self.reserve();self.stage();self.f.allowed=False
        with self.assertRaises(CustodyDenied): self.registry.publish(**self.args)
        self.assertFalse(self.registry.quote_credential_is_current(self.request))
    def test_scalar_record_cannot_be_published(self):
        self.reserve()
        self.f.repo.save(self.f.scope,dict(protocol='imortal-uniswap-quote-credential-v1',
            credential_ref='e'*64,origin=ORIGIN,purpose=PURPOSE,
            api_key_b64=base64.b64encode(b'1'*64).decode()),previous_revision=0)
        with self.assertRaises(CustodyDenied): self.registry.publish(**self.args)


if __name__=='__main__':unittest.main()
