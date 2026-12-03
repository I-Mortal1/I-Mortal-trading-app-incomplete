"""Ephemeral in-memory fixture authorities; never service/deployment acceptance."""
import copy
import hashlib
import json
import threading
import unittest
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from imortal_custody.common import CustodyDenied,canonical
from guarded_hsm import ExecutionHsmSigner
from signed_registry import SignedExecutionKeyRegistry
from signed_claims import ORDER
import test_guarded_hsm as fixture

class SignedRegistryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.GuardedHsmTests();self.f.setUp();self.keys=[ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
        self.calls=0;self.mode=None;self.change=None;self.saved=None;self.nonces=[]
        der=lambda key:key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.config=dict(account_ref='a'*64,key_fingerprint=self.f.fp,key_version=fixture.VERSION,algorithm='EC_SIGN_P256_SHA256',policy_digest='c'*64,client_binding_digest='9'*64,hardware_profiles=frozenset({'fixture-hardware'}),registry_public_der=der(self.keys[0]),current_trust_public_der=der(self.keys[1]),registry_epoch=1,trust_epoch=2,minimum_revision=1,exchange=self.exchange,clock=lambda:self.f.now,monotonic=lambda:self.f.ticks)
        self.client=SignedExecutionKeyRegistry(**self.config)
    def signature(self,index,domain,payload):
        der=self.keys[index].sign(domain+canonical(payload),ec.ECDSA(hashes.SHA256()));r,s=utils.decode_dss_signature(der)
        return (r.to_bytes(32,'big')+min(s,ORDER-s).to_bytes(32,'big')).hex()
    def exchange(self,wire):
        self.calls+=1;request=json.loads(wire);self.nonces.append(request['nonce']);mode=self.mode
        if mode=='transport-error':raise RuntimeError('fixture sensitive error must not escape')
        if mode=='replay' and self.saved:return self.saved
        payload=dict(protocol='imortal-execution-key-registry-receipt-v1',request_digest=hashlib.sha256(wire).hexdigest(),registry_epoch=1,trust_epoch=2,record=copy.deepcopy(self.f.record),accounts=['a'*64],system_identity=False,revoked=False,history_complete=True,issued_at=1000,expires_at=1010)
        if mode=='wrong-request':payload['request_digest']='0'*64
        if mode=='wrong-epoch':payload['registry_epoch']=2
        if mode=='bool-epoch':payload['trust_epoch']=True
        if mode=='revoked':payload['revoked']=True
        if mode=='system':payload['system_identity']=True
        if mode=='cross-account':payload['accounts'].append('5'*64)
        if mode=='history-incomplete':payload['history_complete']=False
        if mode=='future':payload['issued_at']=1001
        if mode=='old':payload['issued_at']=994
        if mode=='expired':payload['expires_at']=1000
        if mode=='long-lived':payload['expires_at']=1030
        if mode=='unknown-field':payload['new_field']=True
        if self.change:self.change()
        envelope=dict(payload=payload,registry_signature=self.signature(0,b'I-MORTAL:EXECUTION-REGISTRY:V1\0',payload),trust_signature=self.signature(1,b'I-MORTAL:EXECUTION-REGISTRY-TRUST:V1\0',payload))
        if mode=='bad-registry':envelope['registry_signature']='00'*64
        if mode=='bad-trust':envelope['trust_signature']='00'*64
        if mode=='wrong-signer':envelope['trust_signature']=self.signature(0,b'I-MORTAL:EXECUTION-REGISTRY-TRUST:V1\0',payload)
        if mode=='wrong-domain':envelope['trust_signature']=self.signature(1,b'I-MORTAL:EXECUTION-REGISTRY:V1\0',payload)
        if mode=='high-s':
            raw=bytes.fromhex(envelope['registry_signature']);envelope['registry_signature']=(raw[:32]+(ORDER-int.from_bytes(raw[32:],'big')).to_bytes(32,'big')).hex()
        result=canonical(envelope)
        if mode=='noncanonical':result=json.dumps(envelope,indent=2).encode()
        if mode=='duplicate':result=result[:-1]+b',"payload":{}}'
        if mode=='oversize':result=b'x'*16385
        self.saved=result;return result
    def resolve(self):return self.client.resolve_execution_key('a'*64,self.f.fp)
    def denied(self):
        with self.assertRaisesRegex(CustodyDenied,'^SIGNED_EXECUTION_REGISTRY_DENIED$'):self.resolve()
    def test_valid_fresh_snapshot_and_public_queries(self):
        record=self.resolve();self.assertEqual(record,self.f.record);self.assertEqual(self.client.accounts_for_key(self.f.fp),['a'*64]);self.assertIs(self.client.is_system_identity(self.f.fp),False);self.assertIs(self.client.is_current_execution_key(record,1000),True);self.assertEqual(self.calls,1)
    def test_dual_signatures_and_receipt_bindings(self):
        for mode in ['wrong-request','wrong-epoch','bool-epoch','revoked','system','cross-account','history-incomplete','future','old','expired','long-lived','unknown-field','bad-registry','bad-trust','wrong-signer','wrong-domain','high-s','noncanonical','duplicate','oversize','transport-error']:
            with self.subTest(mode=mode):self.setUp();self.mode=mode;self.denied();self.assertEqual(self.calls,1)
    def test_invalid_key_records(self):
        for change in [{'role':'agent'},{'roles':['gateway','agent']},{'owner_fingerprints':['SELF']},{'owner_fingerprints':[]},{'owner_fingerprints':['0'*64]},{'owner_fingerprints':['b'*64,'b'*64]},{'account_ref':'5'*64},{'algorithm':'other'},{'key_version':fixture.VERSION+'0'},{'key_fingerprint':'5'*64},{'policy_digest':'5'*64},{'custody':'device'},{'hardware_profile':'software'},{'non_exportable':False},{'imported':True},{'revision':True},{'revision':0},{'expires_at':1000}]:
            with self.subTest(change=change):
                self.setUp();change={k:([self.f.fp] if k=='owner_fingerprints' and v==['SELF'] else v) for k,v in change.items()};self.f.record.update(change);self.denied()
    def test_same_revision_equivocation_or_rollback_denied(self):
        self.resolve();self.f.record['owner_fingerprints'].append('4'*64);self.denied()
        self.setUp();self.f.record['revision']=2;self.resolve();self.f.record['revision']=1;self.denied()
    def test_newer_revision_and_same_record_refresh_allowed(self):
        self.resolve();self.resolve();self.f.record['revision']=2;self.resolve();self.assertEqual(len(set(self.nonces)),3)
    def test_replay_rejected_by_nonce(self):
        self.mode='replay';self.resolve();self.denied()
    def test_failed_refresh_clears_prior_snapshot(self):
        self.resolve();self.mode='transport-error';self.denied()
        with self.assertRaises(CustodyDenied):self.client.accounts_for_key(self.f.fp)
    def test_no_snapshot_no_public_queries(self):
        for operation in [lambda:self.client.accounts_for_key(self.f.fp),lambda:self.client.is_system_identity(self.f.fp),lambda:self.client.is_current_execution_key(self.f.record,1000)]:
            with self.assertRaises(CustodyDenied):operation()
    def test_mutating_returned_record_cannot_change_signed_snapshot(self):
        record=self.resolve();record['role']='agent'
        with self.assertRaises(CustodyDenied):self.client.is_current_execution_key(record,1000)
    def test_wrong_account_or_key_never_transmits(self):
        for account,fingerprint in [('5'*64,self.f.fp),('a'*64,'5'*64)]:
            with self.assertRaises(CustodyDenied):self.client.resolve_execution_key(account,fingerprint)
        self.assertEqual(self.calls,0)
    def test_time_budget_and_clock_rollback_denied(self):
        for name,value in [('ticks',6.0),('ticks',0.0),('ticks',float('nan')),('now',999),('now',1010)]:
            with self.subTest(name=name,value=value):
                self.setUp();self.resolve();setattr(self.f,name,value)
                with self.assertRaises(CustodyDenied):self.client.accounts_for_key(self.f.fp)
    def test_late_response_never_installs_snapshot(self):
        self.change=lambda:setattr(self.f,'ticks',6.0);self.denied()
    def test_snapshot_is_thread_local(self):
        self.resolve();results=[]
        def work():
            try:self.client.accounts_for_key(self.f.fp)
            except CustodyDenied:results.append('denied')
        thread=threading.Thread(target=work);thread.start();thread.join(2);self.assertEqual(results,['denied'])
    def test_refresh_in_another_thread_invalidates_old_snapshot(self):
        self.resolve();results=[]
        def refresh():
            try:self.resolve();results.append('refreshed')
            except Exception:results.append('failed')
        thread=threading.Thread(target=refresh);thread.start();thread.join(2);self.assertEqual(results,['refreshed'])
        with self.assertRaises(CustodyDenied):self.client.accounts_for_key(self.f.fp)
    def test_failed_refresh_in_another_thread_invalidates_old_snapshot(self):
        self.resolve();self.mode='revoked';results=[]
        def refresh():
            try:self.resolve()
            except CustodyDenied:results.append('denied')
        thread=threading.Thread(target=refresh);thread.start();thread.join(2);self.assertEqual(results,['denied'])
        with self.assertRaises(CustodyDenied):self.client.accounts_for_key(self.f.fp)

    def test_missing_ports_same_authority_and_bad_pins_rejected(self):
        for field,value in [('current_trust_public_der',self.config['registry_public_der']),('registry_public_der',b'not-public-der'),('minimum_revision',0),('registry_epoch',True),('key_version',fixture.VERSION.rsplit('/',1)[0]+'/latest'),('exchange',None),('clock',None),('hardware_profiles',frozenset())]:
            with self.subTest(field=field):
                config=dict(self.config);config[field]=value
                with self.assertRaisesRegex(CustodyDenied,'^SIGNED_EXECUTION_REGISTRY_ENROLLMENT_REQUIRED$'):SignedExecutionKeyRegistry(**config)
    def test_signed_registry_composes_with_actual_hsm_guard(self):
        self.f.config['registry']=self.client;self.f.signer=ExecutionHsmSigner(**self.f.config)
        self.assertEqual(len(self.f.sign()),64);self.assertGreater(self.calls,1);self.assertEqual(self.f.calls,['metadata','sign'])
    def test_revocation_stops_private_operation(self):
        self.f.config['registry']=self.client;self.f.signer=ExecutionHsmSigner(**self.f.config);self.mode='revoked'
        self.f.denied();self.assertEqual(self.f.calls,[]);self.assertEqual(self.f.claims,0)

if __name__=='__main__':unittest.main()
