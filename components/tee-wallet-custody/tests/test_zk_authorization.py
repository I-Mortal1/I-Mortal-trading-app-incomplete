"""I_Mortal public statement fixtures only; no proof/keys/provider/build."""
import json
import unittest
from pathlib import Path
from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.zk_authorization import parse_zk_statement, match_zk_statement, bind_zk_statement_to_jit, require_accepted_zk_authorization
from imortal_custody.treasury_jit_intent import parse_public_signing_intent, ROLES
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing

class Tests(unittest.TestCase):
    def test_mandatory_policy_excludes_fake_remote_and_ambient_proving(self):
        root=Path(__file__).resolve().parents[3]
        policy=json.loads((root/'deployment/production-completion/I_Mortal-zk-authorization.policy.json').read_text())
        self.assertEqual(policy['platforms'],['windows','linux','android','ios','macos','browser'])
        for field in ('development_mode_or_fake_receipts_allowed','ambient_default_prover_selection_allowed','remote_private_witness_proving_allowed','proof_deadline_extension_or_key_reuse_allowed','private_key_or_share_witness_allowed','cryptographic_verifier_accepted','production_ready','live_signing_enabled'):
            self.assertIs(policy[field],False)
        self.assertIsNone(policy['selected_audited_proof_system'])
    def setUp(self):
        self.value={k:format(i+1,'064x') for i,k in enumerate(('tenant_commitment','account_commitment','device_identity_digest','session_commitment','event_id','operation_digest','key_fingerprint','policy_commitment','consent_commitment','jit_commitment','nullifier','circuit_digest','verification_key_digest'))}
        self.value.update(protocol='imortal-zk-authorization-statement-v1',network='eip155:1',audience='imortal:transaction',authority_epoch=1,issued_at=100,expiry=160)
        self.raw=canonical(self.value)
    def test_public_exact_statement_and_stable_domain_digest(self):
        parsed=match_zk_statement(self.raw,self.raw,now=100)
        self.assertEqual(len(parsed.digest()),64)
        self.assertNotIn('operation_digest',repr(parsed))
    def test_every_binding_substitution_denied_for_all_clients(self):
        for platform in ('windows','linux','android','ios','macos','browser'):
            for field in self.value:
                with self.subTest(platform=platform,field=field):
                    value=dict(self.value)
                    if field in ('issued_at','expiry','authority_epoch'):value[field]+=1
                    elif field=='protocol':value[field]='other'
                    elif field in ('network','audience'):value[field]+=':other'
                    else:value[field]='f'*64
                    with self.assertRaises(CustodyDenied):match_zk_statement(canonical(value),self.raw,now=101)
    def test_deadline_zero_boolean_and_long_lifetime_denied(self):
        for now in (99,160,161,True,-1,float('nan')):
            with self.subTest(now=now),self.assertRaises(CustodyDenied):parse_zk_statement(self.raw,now=now)
        for edits in ({'expiry':161},{'expiry':100},{'issued_at':True},{'authority_epoch':0},{'nullifier':'0'*64}):
            with self.subTest(edits=edits),self.assertRaises(CustodyDenied):parse_zk_statement(canonical({**self.value,**edits}),now=100)
    def test_private_fields_and_caller_verifier_configuration_denied(self):
        for field in ('privateKey','keyShare','witness','policyRules','proof','verifier','accepted','jitHandle'):
            with self.subTest(field=field),self.assertRaises(CustodyDenied):parse_zk_statement(canonical({**self.value,field:'PUBLIC_CANARY'}),now=100)
    def test_noncanonical_duplicate_oversized_and_active_inputs_denied(self):
        for raw in (b' '+self.raw,self.raw.replace(b'"expiry":160',b'"expiry":159,"expiry":160'),b'x'*4097,json.dumps(self.value).encode(),{},self.raw.decode()):
            with self.subTest(kind=type(raw).__name__),self.assertRaises(CustodyDenied):parse_zk_statement(raw,now=100)
    def test_statement_match_never_enables_zk_or_legacy_signing(self):
        match_zk_statement(self.raw,self.raw,now=100)
        with self.assertRaisesRegex(CustodyDenied,'^ZK_AUTHORIZATION_ACCEPTANCE_REQUIRED$'):require_accepted_zk_authorization()
        with self.assertRaisesRegex(CustodyDenied,'^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):require_accepted_treasury_jit_signing()

    def test_hostile_json_fails_with_bounded_public_error(self):
        cases=(b'['*1500+b'0'+b']'*1500, b'{', b'null', b'[]',
               b'\xff', self.raw+b'{}', self.raw.replace(b'"expiry":160',b'"expiry":1e999'),
               self.raw.replace(b'"expiry":160',b'"expiry":NaN'),
               self.raw.replace(b'"expiry":160',b'"expiry":Infinity'),
               self.raw.replace(b'"expiry":160',b'"expiry":-Infinity'))
        for raw in cases:
            with self.subTest(length=len(raw)),self.assertRaisesRegex(CustodyDenied,'^ZK_AUTHORIZATION_STATEMENT_INVALID$'):
                parse_zk_statement(raw,now=100)

    def test_schema_type_confusion_cannot_become_a_binding(self):
        for field in self.value:
            for replacement in (None, [], {}, True, 1.0):
                raw=canonical({**self.value,field:replacement})
                with self.subTest(field=field,kind=type(replacement).__name__),self.assertRaisesRegex(CustodyDenied,'^ZK_AUTHORIZATION_STATEMENT_INVALID$'):
                    parse_zk_statement(raw,now=100)

    def test_deadline_upper_bound_remains_exact_without_overflow(self):
        value={**self.value,'issued_at':2**63-61,'expiry':2**63-1}
        raw=canonical(value)
        self.assertEqual(parse_zk_statement(raw,now=2**63-2).encoded,raw)
        with self.assertRaises(CustodyDenied):parse_zk_statement(raw,now=2**63-1)
        for field in ('issued_at','expiry','authority_epoch'):
            with self.subTest(field=field),self.assertRaises(CustodyDenied):
                parse_zk_statement(canonical({**value,field:2**63}),now=2**63-2)

    def jit_fixture(self):
        jit=dict(protocol='imortal-treasury-jit-intent-v1',tenant='tenant-a',account='account-a',device='device-a',session='session-a',provider='provider-a',network=self.value['network'],audience=self.value['audience'],role='manual_wallet',immutable_key_version='a'*64,exact_operation_digest=self.value['operation_digest'],consent='b'*64,nonce='c'*64,authority_epoch=1,issued_at=100,expiry=160)
        value=dict(self.value);value['jit_commitment']=parse_public_signing_intent(canonical(jit),now=100).digest()
        return jit,value

    def test_every_jit_field_substitution_denies_even_with_self_consistent_statement(self):
        jit,value=self.jit_fixture();raw=canonical(value)
        for field in jit:
            if field=='protocol':continue
            changed=dict(jit)
            if field=='role':changed[field]='agent_trade'
            elif field in ('issued_at','authority_epoch'):changed[field]+=1
            elif field=='expiry':changed[field]-=1
            elif field in ('immutable_key_version','exact_operation_digest','consent','nonce'):changed[field]='d'*64
            else:changed[field]+='-other'
            with self.subTest(field=field),self.assertRaises(CustodyDenied):bind_zk_statement_to_jit(raw,raw,canonical(changed),now=101)

    def test_cross_field_mismatch_denies_despite_updated_jit_digest(self):
        jit,value=self.jit_fixture()
        for field in ('operation_digest','network','audience','authority_epoch','issued_at','expiry'):
            changed=dict(value)
            changed[field]=(changed[field]+1 if field in ('authority_epoch','issued_at') else changed[field]-1 if field=='expiry' else 'e'*64 if field=='operation_digest' else changed[field]+'-other')
            raw=canonical(changed)
            with self.subTest(field=field),self.assertRaises(CustodyDenied):bind_zk_statement_to_jit(raw,raw,canonical(jit),now=101)

    def test_all_jit_roles_preserve_public_binding_without_equating_key_reference(self):
        jit,value=self.jit_fixture()
        self.assertNotEqual(jit['immutable_key_version'],value['key_fingerprint'])
        for role in ROLES:
            jit['role']=role;value['jit_commitment']=parse_public_signing_intent(canonical(jit),now=100).digest();raw=canonical(value)
            with self.subTest(role=role):self.assertEqual(bind_zk_statement_to_jit(raw,raw,canonical(jit),now=100).encoded,raw)

if __name__=='__main__':unittest.main()
