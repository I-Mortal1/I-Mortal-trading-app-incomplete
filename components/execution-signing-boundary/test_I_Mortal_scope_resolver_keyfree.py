"""I_Mortal public evidence processing. Positive signature checks are MOCKED.

Only two fixed public curve points are constructed. No private-key object,
generation, signing or real authority is used. Real bad-signature denial is
tested separately; these tests cannot accept positive cryptographic service trust.
"""
from dataclasses import FrozenInstanceError
import hashlib
import json
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tee-wallet-custody'))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from imortal_custody.common import CustodyDenied,canonical
from jit_scope_resolver import SignedJitScopeResolver,check_public_scope_query,prepare_public_scope_payload,check_public_scope_payload


def public_profiles():
    # Fixed public points and public point doubling, never private-key derivation.
    x=int('6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296',16)
    y=int('4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5',16)
    prime=int('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',16)
    slope=((3*x*x-3)*pow(2*y,-1,prime))%prime
    second_x=(slope*slope-2*x)%prime;second_y=(slope*(x-second_x)-y)%prime
    return tuple(ec.EllipticCurvePublicNumbers(a,b,ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo) for a,b in ((x,y),(second_x,second_y)))


class Tests(unittest.TestCase):
    def check_proposal(self,proposal,raw,**changes):
        args=dict(expected_intent=self.sample(),expected_context_manifest='5'*64,
                  expected_client_binding_digest='6'*64,scope_epoch=1,trust_epoch=2,
                  minimum_revision=1,current_revision=7,now=1001)
        args.update(changes);return check_public_scope_payload(proposal,raw,**args)
    def test_same_public_proposal_remains_valid_for_separate_review_times(self):
        raw=self.checked_query();proposal=self.payload(raw)
        for now in (1001,1002,1006):self.assertIsNone(self.check_proposal(proposal,raw,now=now))
    def test_public_proposal_tampering_and_revision_drift_rejected(self):
        raw=self.checked_query();proposal=json.loads(self.payload(raw))
        for field,bad in (('request_digest','7'*64),('context_manifest','7'*64),('native_scope','0'*784),('revision',8),('scope_epoch',2),('trust_epoch',3),('revision',True),('approved',True)):
            value=dict(proposal);value[field]=bad
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.check_proposal(canonical(value),raw)
        with self.assertRaises(CustodyDenied):self.check_proposal(canonical(proposal),raw,current_revision=8)
    def test_public_proposal_stale_future_expired_or_widened_time_rejected(self):
        raw=self.checked_query();proposal=json.loads(self.payload(raw))
        for issued,expires in ((1002,1016),(999,1004),(1001,1017),(1001,1001)):
            value={**proposal,'issued_at':issued,'expires_at':expires}
            with self.subTest(issued=issued,expires=expires),self.assertRaises(CustodyDenied):self.check_proposal(canonical(value),raw)
        with self.assertRaises(CustodyDenied):self.check_proposal(canonical(proposal),raw,now=1007)
        value=json.loads(self.payload(raw,now=1059));value['expires_at']=1061
        with self.assertRaises(CustodyDenied):self.check_proposal(canonical(value),raw,now=1059)
    def test_public_proposal_shorter_valid_expiry_is_preserved(self):
        raw=self.checked_query();value=json.loads(self.payload(raw));value['expires_at']=1003
        self.assertIsNone(self.check_proposal(canonical(value),raw,now=1002))
        with self.assertRaises(CustodyDenied):self.check_proposal(canonical(value),raw,now=1003)
    def test_public_proposal_exact_canonical_bytes_required(self):
        raw=self.checked_query();proposal=self.payload(raw)
        for value in (b' '*4097,b'null',json.dumps(json.loads(proposal)).encode(),proposal[:-1]+b',"revision":7}'):
            with self.assertRaises(CustodyDenied):self.check_proposal(value,raw)
    def test_client_rejects_receipt_predating_intent_before_signature_checks(self):
        def exchange(raw):
            value=self.envelope(raw);value['payload']['issued_at']=999
            return canonical(value)
        with patch('jit_scope_resolver._signature') as verify:
            with self.assertRaises(CustodyDenied):self.resolve(self.resolver(exchange))
        verify.assert_not_called()
    def test_client_accepts_receipt_at_intent_start_with_mocked_signatures(self):
        def exchange(raw):
            value=self.envelope(raw);value['payload']['issued_at']=1000
            return canonical(value)
        with patch('jit_scope_resolver._signature') as verify:
            result=self.resolve(self.resolver(exchange))
        self.assertEqual(verify.call_count,2)
        self.assertEqual(json.loads(result.receipt)['payload']['issued_at'],1000)
    def payload(self,raw,**changes):
        args=dict(expected_intent=self.sample(),expected_context_manifest='5'*64,
                  expected_client_binding_digest='6'*64,scope_epoch=1,trust_epoch=2,
                  minimum_revision=1,current_revision=7,now=1001)
        args.update(changes);return prepare_public_scope_payload(raw,**args)
    def test_public_payload_exact_binding_and_no_signature_or_grant(self):
        raw=self.checked_query();payload=json.loads(self.payload(raw))
        self.assertEqual(set(payload),{'protocol','request_digest','scope_epoch','trust_epoch','revision','issued_at','expires_at','native_scope','context_manifest'})
        self.assertEqual(payload['request_digest'],hashlib.sha256(raw).hexdigest())
        self.assertEqual(payload['native_scope'],json.loads(raw)['native_scope'])
        self.assertEqual((payload['revision'],payload['issued_at'],payload['expires_at']),(7,1001,1016))
    def test_public_payload_never_outlives_original_intent(self):
        raw=self.checked_query();payload=json.loads(self.payload(raw,now=1059))
        self.assertEqual((payload['issued_at'],payload['expires_at']),(1059,1060))
        with self.assertRaises(CustodyDenied):self.payload(raw,now=1060)
    def test_public_payload_rejects_unmatched_or_future_query(self):
        raw=self.checked_query()
        for changes in (dict(expected_context_manifest='7'*64),dict(current_revision=True),dict(minimum_revision=8,current_revision=7)):
            with self.subTest(changes=changes),self.assertRaises(CustodyDenied):self.payload(raw,**changes)
        query=json.loads(raw);query['minimum_revision']=8
        with self.assertRaises(CustodyDenied):self.payload(canonical(query))
    def test_public_payload_round_trip_preserves_client_bindings(self):
        calls=[]
        def exchange(raw):
            calls.append(raw)
            return canonical(dict(payload=json.loads(self.payload(raw)),scope_signature='01'*64,trust_signature='01'*64))
        with patch('jit_scope_resolver._signature') as verify:
            result=self.resolve(self.resolver(exchange))
        self.assertEqual(verify.call_count,2)
        self.assertEqual(result.request,calls[0])
        self.assertEqual(json.loads(result.receipt)['payload']['request_digest'],hashlib.sha256(result.request).hexdigest())
    def checked_query(self):
        with patch('jit_scope_resolver._signature'):
            return self.resolve(self.resolver()).request
    def check_query(self,raw,**changes):
        args=dict(expected_intent=self.sample(),expected_context_manifest='5'*64,
                  expected_client_binding_digest='6'*64,scope_epoch=1,trust_epoch=2,
                  minimum_revision=1,current_revision=7,now=1001)
        args.update(changes);return check_public_scope_query(raw,**args)
    def test_independent_public_query_binding_returns_no_grant(self):
        self.assertIsNone(self.check_query(self.checked_query()))
    def test_query_future_revision_rejected_without_promoting_authority(self):
        query=json.loads(self.checked_query());query['minimum_revision']=8
        with self.assertRaises(CustodyDenied):self.check_query(canonical(query))
    def test_query_current_revision_and_accepted_floor_remain_usable(self):
        query=json.loads(self.checked_query())
        for revision in (3,7):
            query['minimum_revision']=revision
            self.assertIsNone(self.check_query(canonical(query),minimum_revision=3,current_revision=7))
        query['minimum_revision']=2
        with self.assertRaises(CustodyDenied):self.check_query(canonical(query),minimum_revision=3,current_revision=7)
    def test_query_authority_revision_window_requires_exact_integers(self):
        raw=self.checked_query()
        for changes in (dict(current_revision=True),dict(current_revision=0),dict(current_revision=2**63),dict(current_revision=1.0),dict(minimum_revision=8,current_revision=7)):
            with self.subTest(changes=changes),self.assertRaises(CustodyDenied):self.check_query(raw,**changes)
    def test_query_rebinding_to_other_intent_or_context_denies(self):
        raw=self.checked_query()
        for field in ('tenant','account','device','session','provider','network','audience','role','immutable_key_version','exact_operation_digest','consent','nonce'):
            intent=json.loads(self.sample())
            intent[field]=('agent_trade' if field=='role' else '7'*64 if field in ('immutable_key_version','exact_operation_digest','consent','nonce') else 'other')
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.check_query(raw,expected_intent=canonical(intent))
        for name in ('expected_context_manifest','expected_client_binding_digest'):
            with self.subTest(name=name),self.assertRaises(CustodyDenied):self.check_query(raw,**{name:'7'*64})
    def test_query_epoch_revision_and_expiry_checks(self):
        raw=self.checked_query()
        for changes in (dict(scope_epoch=2),dict(trust_epoch=3),dict(minimum_revision=2),dict(minimum_revision=True),dict(now=1060)):
            with self.subTest(changes=changes),self.assertRaises(CustodyDenied):self.check_query(raw,**changes)
    def test_query_exact_schema_and_challenge_checks(self):
        query=json.loads(self.checked_query())
        for field,bad in (('nonce','0'*64),('nonce','A'*64),('minimum_revision',True),('minimum_revision',2**63),('native_scope','0'*784),('intent_digest','0'*64),('approved',True)):
            value=dict(query);value[field]=bad
            with self.subTest(field=field),self.assertRaises(CustodyDenied):self.check_query(canonical(value))
    def test_query_bounded_canonical_input_without_active_objects(self):
        class Active:
            def __getattribute__(self,name):raise AssertionError('active input inspected')
        raw=self.checked_query()
        for value in (Active(),b' '*4097,b'null',json.dumps(json.loads(raw)).encode(),raw[:-1]+b',"nonce":"duplicate"}'):
            with self.assertRaises(CustodyDenied):self.check_query(value)
    def sample(self):
        return canonical(dict(protocol='imortal-treasury-jit-intent-v1',tenant='tenant-1',account='account-1',device='device-1',session='session-1',provider='provider-1',network='eip155:1',audience='manual-signer-1',role='manual_wallet',immutable_key_version='1'*64,exact_operation_digest='2'*64,consent='3'*64,nonce='4'*64,authority_epoch=7,issued_at=1000,expiry=1060))
    def envelope(self,wire):
        request=json.loads(wire)
        return dict(payload=dict(protocol='imortal-jit-scope-evidence-v1',request_digest=hashlib.sha256(wire).hexdigest(),scope_epoch=1,trust_epoch=2,revision=7,issued_at=1001,expires_at=1005,native_scope=request['native_scope'],context_manifest=request['context_manifest']),scope_signature='01'*64,trust_signature='01'*64)
    def resolver(self,exchange=None,**changes):
        scope,trust=public_profiles()
        args=dict(scope_authority_der=scope,trust_authority_der=trust,scope_epoch=1,trust_epoch=2,minimum_revision=1,client_binding_digest='6'*64,exchange=exchange or (lambda wire:canonical(self.envelope(wire))),clock=lambda:1001,monotonic=lambda:1.0)
        args.update(changes);return SignedJitScopeResolver(**args)
    def resolve(self,obj):return obj.resolve(self.sample(),context_manifest='5'*64)
    def test_public_processing_with_explicit_signature_mock(self):
        obj=self.resolver()
        with patch('jit_scope_resolver._signature') as verifier:result=self.resolve(obj)
        self.assertEqual(verifier.call_count,2)
        self.assertNotEqual(verifier.call_args_list[0].args[2],verifier.call_args_list[1].args[2])
        self.assertEqual(len(result.native_scope),392)
        request=json.loads(result.request);payload=json.loads(result.receipt)['payload']
        self.assertEqual(request['context_manifest'],payload['context_manifest'])
        with self.assertRaises(FrozenInstanceError):result.receipt=b'changed'
    def test_real_signature_verifier_rejects_invalid_signature(self):
        with self.assertRaisesRegex(CustodyDenied,'^JIT_SCOPE_EVIDENCE_DENIED_OR_UNCERTAIN$'):self.resolve(self.resolver())
    def test_same_key_and_invalid_profiles_rejected(self):
        public,_=public_profiles()
        for change in (dict(trust_authority_der=public),dict(scope_epoch=True),dict(minimum_revision=0),dict(client_binding_digest='0'*64),dict(scope_authority_der=b'not-public-der')):
            with self.subTest(change=next(iter(change))),self.assertRaises(CustodyDenied):self.resolver(**change)
    def test_foreign_or_stale_payload_rejected(self):
        changes=(('request_digest','0'*64),('scope_epoch',2),('trust_epoch',1),('revision',0),('revision',True),('issued_at',1002),('expires_at',1001),('expires_at',1030),('context_manifest','7'*64),('native_scope','0'*784))
        for field,bad in changes:
            with self.subTest(field=field):
                def exchange(wire):
                    value=self.envelope(wire);value['payload'][field]=bad;return canonical(value)
                with patch('jit_scope_resolver._signature'),self.assertRaises(CustodyDenied):self.resolve(self.resolver(exchange))
    def test_oversize_noncanonical_or_active_adapter_data_rejected(self):
        class Active:
            def __getattribute__(self,name):raise AssertionError('adapter object inspected')
        for exchange in (lambda wire:Active(),lambda wire:b' '*4097,lambda wire:json.dumps(self.envelope(wire)).encode(),lambda wire:b'null'):
            with patch('jit_scope_resolver._signature'),self.assertRaises(CustodyDenied):self.resolve(self.resolver(exchange))
    def test_replayed_receipt_rejected_by_new_query_nonce(self):
        cached=[]
        def exchange(wire):
            if not cached:cached.append(canonical(self.envelope(wire)))
            return cached[0]
        obj=self.resolver(exchange)
        with patch('jit_scope_resolver._signature'):
            self.resolve(obj)
            with self.assertRaises(CustodyDenied):self.resolve(obj)
    def test_late_clock_or_monotonic_rollback_rejected(self):
        for clock,tick in ((iter([1001,1001,1001,1006]),iter([1.0,2.0,3.0,4.0])),(iter([1001,1001,1001,1001]),iter([1.0,2.0,3.0,2.5]))):
            obj=self.resolver(clock=lambda:next(clock),monotonic=lambda:next(tick))
            with patch('jit_scope_resolver._signature') as verify:
                with self.assertRaises(CustodyDenied):self.resolve(obj)
                self.assertEqual(verify.call_count,2)
    def test_revision_rollback_and_zero_challenge_rejected(self):
        count=[]
        def exchange(wire):
            value=self.envelope(wire);value['payload']['revision']=7 if not count else 6;count.append(1);return canonical(value)
        obj=self.resolver(exchange)
        with patch('jit_scope_resolver._signature'):
            self.resolve(obj)
            with self.assertRaises(CustodyDenied):self.resolve(obj)
        with patch('jit_scope_resolver.secrets.token_hex',return_value='0'*64),self.assertRaises(CustodyDenied):self.resolve(self.resolver())
    def test_invalid_intent_or_context_never_contacts_transport(self):
        calls=[];obj=self.resolver(lambda wire:calls.append(1))
        for raw,context in ((b'{}','5'*64),(self.sample(),'0'*64),(self.sample(),True)):
            with self.assertRaises(CustodyDenied):obj.resolve(raw,context_manifest=context)
        self.assertEqual(calls,[])
    def test_preparation_deadline_prevents_transport(self):
        calls=[];tick=[1.0]
        obj=self.resolver(lambda wire:calls.append(wire),monotonic=lambda:tick[0])
        def nonce(size):
            tick[0]=6.0;return '9'*64
        with patch('jit_scope_resolver.secrets.token_hex',side_effect=nonce),self.assertRaises(CustodyDenied):self.resolve(obj)
        self.assertEqual(calls,[])
    def test_preparation_expiry_prevents_transport(self):
        calls=[];now=[1001]
        obj=self.resolver(lambda wire:calls.append(wire),clock=lambda:now[0])
        def nonce(size):
            now[0]=1060;return '9'*64
        with patch('jit_scope_resolver.secrets.token_hex',side_effect=nonce),self.assertRaises(CustodyDenied):self.resolve(obj)
        self.assertEqual(calls,[])
    def test_preparation_clock_rollback_prevents_transport(self):
        calls=[];now=[1001]
        obj=self.resolver(lambda wire:calls.append(wire),clock=lambda:now[0])
        def nonce(size):
            now[0]=1000;return '9'*64
        with patch('jit_scope_resolver.secrets.token_hex',side_effect=nonce),self.assertRaises(CustodyDenied):self.resolve(obj)
        self.assertEqual(calls,[])
    def test_valid_preparation_just_within_budget_remains_usable(self):
        calls=[];tick=[1.0]
        def exchange(wire):
            calls.append(wire);return canonical(self.envelope(wire))
        obj=self.resolver(exchange,monotonic=lambda:tick[0])
        def nonce(size):
            tick[0]=5.999;return '9'*64
        with patch('jit_scope_resolver.secrets.token_hex',side_effect=nonce),patch('jit_scope_resolver._signature') as verify:
            result=self.resolve(obj)
        self.assertEqual(len(calls),1);self.assertEqual(verify.call_count,2)
        self.assertEqual(result.request,calls[0])
        self.assertEqual(json.loads(result.request)['native_scope'],result.native_scope.hex())
    def test_failed_preparation_releases_client_for_fresh_query(self):
        calls=[];tick=[1.0];nonces=[]
        def exchange(wire):
            calls.append(wire);return canonical(self.envelope(wire))
        obj=self.resolver(exchange,monotonic=lambda:tick[0])
        def nonce(size):
            nonces.append(1)
            if len(nonces)==1:tick[0]=6.0
            return ('8' if len(nonces)==1 else '9')*64
        with patch('jit_scope_resolver.secrets.token_hex',side_effect=nonce),patch('jit_scope_resolver._signature') as verify:
            with self.assertRaises(CustodyDenied):self.resolve(obj)
            self.assertEqual(calls,[]);self.assertEqual(verify.call_count,0)
            result=self.resolve(obj)
        self.assertEqual(len(calls),1);self.assertEqual(verify.call_count,2)
        self.assertEqual(json.loads(result.request)['nonce'],'9'*64)
        self.assertEqual(json.loads(result.request)['minimum_revision'],1)
    def test_authenticated_late_revision_still_fences_rollback(self):
        requests=[];time=[1001]
        def exchange(wire):
            requests.append(json.loads(wire));value=self.envelope(wire)
            value['payload']['revision']=10 if len(requests)==1 else 8
            if len(requests)>1:value['payload'].update(issued_at=1005,expires_at=1009)
            return canonical(value)
        verified=[]
        def verify(*args):
            verified.append(1)
            if len(verified)==2:time[0]=1005
        obj=self.resolver(exchange,clock=lambda:time[0])
        with patch('jit_scope_resolver._signature',side_effect=verify):
            with self.assertRaises(CustodyDenied):self.resolve(obj)
            with self.assertRaises(CustodyDenied):self.resolve(obj)
        self.assertEqual([r['minimum_revision'] for r in requests],[1,10])
        self.assertEqual(len(verified),2)
    def test_incomplete_signature_pair_cannot_advance_revision(self):
        requests=[]
        def exchange(wire):
            requests.append(json.loads(wire));value=self.envelope(wire)
            value['payload']['revision']=10 if len(requests)==1 else 8
            return canonical(value)
        obj=self.resolver(exchange)
        with patch('jit_scope_resolver._signature',side_effect=[None,ValueError('public invalid-signature fixture'),None,None]):
            with self.assertRaises(CustodyDenied):self.resolve(obj)
            self.resolve(obj)
        self.assertEqual([r['minimum_revision'] for r in requests],[1,1])
    def test_overlap_denies_without_second_exchange_or_scope_rebinding(self):
        entered=threading.Event();release=threading.Event();calls=[];results=[];errors=[]
        def exchange(wire):
            calls.append(wire);entered.set()
            if not release.wait(2):raise ValueError('public fixture wait expired')
            return canonical(self.envelope(wire))
        obj=self.resolver(exchange)
        def run():
            try:results.append(self.resolve(obj))
            except BaseException as error:errors.append(type(error).__name__)
        with patch('jit_scope_resolver._signature'):
            thread=threading.Thread(target=run);thread.start()
            try:
                self.assertTrue(entered.wait(1))
                with self.assertRaises(CustodyDenied):self.resolve(obj)
                self.assertEqual(len(calls),1)
            finally:release.set();thread.join(3)
            self.assertFalse(thread.is_alive());self.assertEqual(errors,[])
            self.assertEqual(len(results),1)
            self.assertEqual(results[0].native_scope.hex(),json.loads(calls[0])['native_scope'])
            self.resolve(obj)
        self.assertEqual(len(calls),2)

if __name__=='__main__':unittest.main(verbosity=2)
