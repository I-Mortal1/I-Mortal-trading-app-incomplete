"""Actual encrypted journals/root/session code, synthetic authority providers only."""
import copy
from dataclasses import replace
import unittest
import uuid
from pathlib import Path
import test_session_validation as fixtures
from imortal_custody.common import CustodyDenied
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.private_records import RecordScope
from imortal_model_principal import ProtectedModelPrincipalResolver, ModelSessionValidationRequest


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): fixtures.SessionValidationTests.setUpClass()

    def setUp(self):
        self.f = fixtures.SessionValidationTests(); self.f.setUp(); self.addCleanup(self.f.tearDown)
        self.f.anchor.enroll('e'*64, {'sequence':0, 'head':GENESIS})
        journal = AuthorizationJournal(Path(self.f.tmp.name)/'model-principals', stream='e'*64, anchor=self.f.anchor, bootstrap=True)
        self.addCleanup(journal.close)
        self.records = AnchoredPrivateRecordRepository(journal=journal, codec=self.f.providers.codec)
        self.sessions = self.f.validator(); self.current = True; self.requests = 0; self.lookups = 0; self.hook = None
        self.claim = dict(protocol='imortal-model-principal-claim-v1',account_digest='1'*64,
                          session_digest='2'*64,frame_sha256='3'*64,request_id='11111111-1111-4111-8111-111111111111')
        self.record = dict(protocol='imortal-model-principal-record-v1',account_digest='1'*64,session_digest='2'*64,
            subject=copy.deepcopy(self.f.subject),registration_ref='7'*64,session_revision=self.f.state.revision,
            identity=dict(accountId='account',agentId='agent',ownerDeviceId='device',sessionId='session'),expires_at=self.f.now+60)
        self.seed()
        outer = self
        class Directory:
            def scope_for_claim(_, claim):
                outer.lookups += 1
                return outer.scope
            def principal_is_current(_, claim, scope, record_digest, now): return outer.current
            def validation_request(_, claim, record):
                outer.requests += 1
                if outer.hook: outer.hook()
                validator, args, owned = outer.f.request()
                outer.buffers.append(owned)
                def dispose():
                    # Test factory owns only this staged request, never all inputs.
                    inputs=outer.f.inputs
                    with inputs.lock:
                        entry=inputs._entries.pop(args['plan']['intent_ref'],None)
                        if entry:inputs._wipe(entry)
                    return True
                return ModelSessionValidationRequest(validator,args,dispose)
        self.buffers = []; self.directory = Directory()
        self.resolver = self.make()

    def make(self, **overrides):
        return ProtectedModelPrincipalResolver(**dict(dict(sessions=self.sessions, records=self.records,
            directory=self.directory, clock=lambda:self.f.now), **overrides))

    def seed(self):
        self.scope = RecordScope(str(uuid.UUID('9'*32)),str(uuid.uuid4()),str(uuid.UUID('8'*32)),1,'inference')
        self.records.save(self.scope, self.record, previous_revision=0)

    def resolve(self, claim=None, authorize=lambda:True):
        try: return self.resolver.resolve(self.claim if claim is None else claim, authorize=authorize)
        finally:
            for b in self.buffers: self.assertEqual(b, b'\0'*32)

    def denied(self, **kwargs):
        with self.assertRaisesRegex(CustodyDenied, '^MODEL_PRINCIPAL_DENIED$'): self.resolve(**kwargs)

    def test_verified_projection_returns_only_four_public_ids(self):
        self.assertEqual(self.resolve(),self.record['identity']); self.assertEqual(self.requests,2)

    def test_native_authorization_denies_before_lookup(self):
        self.denied(authorize=lambda:False); self.assertEqual(self.lookups,0); self.assertEqual(self.requests,0)

    def test_no_caller_scope_identity_or_token_fields(self):
        for key in ('identity','record_scope','token','accountId'):
            self.denied(claim={**self.claim,key:'forbidden'})
        self.assertEqual(self.lookups,0)

    def test_other_native_account_or_session_cannot_use_mapping(self):
        for key in ('account_digest','session_digest'):
            self.denied(claim={**self.claim,key:'9'*64})
        self.assertEqual(self.requests,0)

    def test_invalid_id_or_expired_record_denied(self):
        self.record['identity']['agentId']='agent with space';self.seed();self.denied()
        self.record['identity']['agentId']='agent';self.record['expires_at']=self.f.now;self.seed();self.denied()

    def test_directory_revocation_denies_before_lookup(self):
        self.current=False;self.denied();self.assertEqual(self.lookups,0)

    def test_invalid_root_denied_and_no_projection(self):
        original=self.directory.validation_request
        def bad(*args):
            value=original(*args);value.arguments['root_receipt']['signature']='invalid';return value
        self.directory.validation_request=bad
        self.resolver=self.make();self.denied()

    def test_root_replay_cannot_replace_second_validation(self):
        original=self.directory.validation_request; cached=[]
        def replay(*args):
            if not cached:cached.append(original(*args))
            return cached[0]
        self.directory.validation_request=replay;self.resolver=self.make();self.denied()

    def test_mfa_revocation_between_validations_denies(self):
        def hook():
            if self.requests==2:self.f.mfa.is_current_session.return_value=False
        self.hook=hook;self.denied();self.assertEqual(self.requests,2)

    def test_record_tombstone_between_validations_denies(self):
        self.hook=lambda:self.records.tombstone(self.scope)
        self.denied()

    def test_clock_rollback_and_slow_lookup_deny(self):
        self.hook=lambda:setattr(self.f,'now',self.f.now-1)
        self.denied()

    def test_native_revocation_during_validation_denies(self):
        live=[True];self.hook=lambda:live.__setitem__(0,False)
        self.denied(authorize=lambda:live[0])

    def test_validation_subject_cannot_change_under_mapping(self):
        self.record['subject']['device_ref']='0'*64;self.seed();self.denied()

    def test_session_revision_cannot_be_guessed_from_public_id(self):
        self.record['session_revision']+=1;self.seed();self.denied()

    def test_service_replacement_is_denied(self):
        self.resolver.sessions=self.f.validator();self.denied()

    def test_cross_thread_is_denied(self):
        import threading
        errors=[]
        def run():
            try:self.resolve()
            except CustodyDenied:errors.append(True)
        worker=threading.Thread(target=run);worker.start();worker.join()
        self.assertEqual(errors,[True]);self.assertEqual(self.requests,0)

    def test_slow_directory_cannot_extend_deadline(self):
        self.hook=lambda:setattr(self.f,'now',self.f.now+15)
        self.denied()

    def test_reentrant_lookup_cannot_reset_outer_busy_state(self):
        original=self.directory.scope_for_claim
        def lookup(claim):
            with self.assertRaises(CustodyDenied):self.resolver.resolve(claim,authorize=lambda:True)
            return original(claim)
        self.directory.scope_for_claim=lookup;self.resolver=self.make()
        self.assertEqual(self.resolve(),self.record['identity'])

    def test_forged_validation_method_cannot_return_public_flags(self):
        original=self.directory.validation_request
        def forged(*args):
            value=original(*args);value.validator.apply=lambda **kw:dict(session_ref=self.f.subject['session_ref'],revision=self.f.state.revision,current=True,wallet_recovery_required=False,session_issued=False,can_transact=False)
            return value
        self.directory.validation_request=forged;self.resolver=self.make();self.denied()

    def test_uncertain_input_disposal_withholds_projection(self):
        original=self.directory.validation_request
        def uncertain(*args):
            value=original(*args)
            def dispose():value.dispose();return False
            return ModelSessionValidationRequest(value.validator,value.arguments,dispose)
        self.directory.validation_request=uncertain;self.resolver=self.make();self.denied()

    def test_untyped_validation_service_is_not_accepted(self):
        with self.assertRaises(CustodyDenied):self.make(sessions=object())


if __name__=='__main__':unittest.main()
