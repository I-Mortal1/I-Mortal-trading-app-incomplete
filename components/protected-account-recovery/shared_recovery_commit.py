"""Verify issuance provenance from anchored root/factor records, not signatures alone."""
import hashlib
from copy import deepcopy
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from imortal_custody.common import CustodyDenied,canonical,digest,hex_digest,snapshot_public_json
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.operation_authority import UserOperationAuthority
from imortal_custody.root_receipt import RootReceiptVerifier
from shared_recovery_authorization import DOMAIN,FIELDS,NUMBERS
from I_Mortal_shared_recovery_slots import shared_recovery_issue_slot
from I_Mortal_shared_recovery_public_grant import snapshot_shared_recovery_grant

class ProtectedSharedRecoveryCommitVerifier:
    def __init__(self, *, issuer_journal, root_authority, issuer_spki, issuer_fingerprint,
                 workload_digest, read_operation, require_current_workload,
                 require_current_issuer, maximum_lifetime_seconds):
        try:
            if type(issuer_journal) is not AuthorizationJournal or type(root_authority) is not UserOperationAuthority or type(root_authority.journal) is not AuthorizationJournal or type(root_authority.root) is not RootReceiptVerifier or issuer_journal.stream==root_authority.journal.stream:raise ValueError()
            if type(issuer_spki) is not bytes or not 1<=len(issuer_spki)<=512 or hashlib.sha256(issuer_spki).hexdigest()!=hex_digest(issuer_fingerprint):raise ValueError()
            hex_digest(workload_digest)
            key=serialization.load_der_public_key(issuer_spki)
            if not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1) or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=issuer_spki:raise ValueError()
            if not all(callable(v) for v in (read_operation,require_current_workload,require_current_issuer)) or type(maximum_lifetime_seconds) is not int or not 1<=maximum_lifetime_seconds<=600:raise ValueError()
        except Exception:raise CustodyDenied('EXPLICIT_SHARED_ISSUANCE_COMMIT_VERIFIER_REQUIRED') from None
        self.journal,self.authority,self.key,self.pin=issuer_journal,root_authority,key,issuer_fingerprint
        self.workload,self.read,self.workload_current,self.issuer,self.lifetime=workload_digest,read_operation,require_current_workload,require_current_issuer,maximum_lifetime_seconds
        self._pins=self._objects()

    def __repr__(self):return 'ProtectedSharedRecoveryCommitVerifier [public-evidence-only]'

    def _objects(self):
        a=self.authority
        return (self.journal,a,self.key,self.pin,self.workload,self.read,self.workload_current,self.issuer,self.lifetime,a.journal,a.root,a.root.key,a.root.is_current,a.clock,a.policy)

    def __call__(self, *,grant,authorize):
        try:
            grant=snapshot_shared_recovery_grant(grant)
            pins=self._pins
            def ports_current():
                if type(pins) is not tuple or len(pins)!=15 or self._pins is not pins:raise ValueError()
                objects=self._objects()
                if type(objects) is not tuple or len(objects)!=15 or any(a is not b for a,b in zip(pins,objects)):raise ValueError()
            def current():
                if not callable(authorize):raise ValueError()
                ports_current()
                if authorize() is not None:raise ValueError()
                ports_current()
            current()
            if type(grant) is not dict or set(grant)!={'payload','signature'} or type(grant['payload']) is not dict or type(grant['signature']) is not bytes or len(grant['signature'])!=64:raise ValueError()
            p=grant['payload'];sig=grant['signature']
            if set(p)!=FIELDS or p['protocol']!='imortal-shared-recovery-authorization-v1' or p['issuer_fingerprint']!=self.pin or p['action'] not in {'request-recovery','complete-recovery'}:raise ValueError()
            for k in FIELDS-NUMBERS-{'protocol','action'}:hex_digest(p[k])
            for k in NUMBERS:
                if type(p[k]) is not int or not 0<=p[k]<2**63:raise ValueError()
            if not p['issued_at']<p['expires_at'] or p['expires_at']-p['issued_at']>self.lifetime:raise ValueError()
            self.key.verify(encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big')),DOMAIN+canonical(p),ec.ECDSA(hashes.SHA256()));current()
            slot=shared_recovery_issue_slot('grant',p['grant_ref'])
            expected={'request_id':slot,'state':'shared-recovery-issued-or-uncertain','factor_slot':shared_recovery_issue_slot('factor',p['independent_factor_ref']),'binding_digest':digest(p)}
            op=snapshot_public_json(self.read(evidence_ref=p['grant_ref'],authorize=authorize));current()
            if type(op) is not dict or set(op)!={'request_id','scope_digest','resource_digest','scope','root_receipt','issued_at','expires_at'}:raise ValueError()
            op=deepcopy(op);scope=op['scope']
            if type(scope) is not dict or set(scope)!={'subject','operation','resource_digest','workload_digest','policy_digest','policy_revision','grant_revision'}:raise ValueError()
            subject=scope['subject']
            if type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}:raise ValueError()
            for value in subject.values():hex_digest(value)
            plan_digest=digest({'protocol':'imortal-shared-recovery-issue-v1','payload':p})
            if scope['operation']!='record.write' or scope['workload_digest']!=self.workload or scope['policy_digest']!=self.authority.policy or scope['resource_digest']!=plan_digest or op['resource_digest']!=plan_digest or op['scope_digest']!=digest(scope) or digest(subject)!=p['subject_digest'] or subject['account_ref']!=p['helper_account_ref'] or subject['device_ref']!=p['helper_device_ref']:raise ValueError()
            for k in ('policy_revision','grant_revision'):
                if type(scope[k]) is not int or not 1<=scope[k]<2**63:raise ValueError()
            for k in ('issued_at','expires_at'):
                if type(op[k]) is not int or not 0<=op[k]<2**63:raise ValueError()
            result_digest=digest({'payload':p,'signature_sha256':hashlib.sha256(sig).hexdigest()})
            observed=-1
            def verify():
                nonlocal observed
                current()
                now=self.authority.clock()
                if type(now) is not int or not max(0,observed,p['issued_at'])<=now<p['expires_at']:raise ValueError()
                observed=now
                if self.journal.current(slot)!=expected:raise ValueError()
                current()
                if self.issuer(issuer_fingerprint=self.pin,purpose='shared-account-recovery-authorization',authorize=authorize) is not None:raise ValueError()
                current()
                # This root verifies exact signatures, current grants/revocation and
                # root lifetime independently of storage/current caller authorization.
                if self.authority.revalidate_completed(deepcopy(op),result_digest=result_digest) is not True:raise ValueError()
                if self.workload_current(operation=deepcopy(op),issuer_fingerprint=self.pin,authorize=authorize) is not None:raise ValueError()
                current()
                fresh=snapshot_public_json(self.read(evidence_ref=p['grant_ref'],authorize=authorize))
                if type(fresh) is not dict or canonical(fresh)!=canonical(op):raise ValueError()
                current()
                if self.journal.current(slot)!=expected:raise ValueError()
                if self.authority.revalidate_completed(deepcopy(op),result_digest=result_digest) is not True:raise ValueError()
                after=self.authority.clock()
                if type(after) is not int or not observed<=after<p['expires_at']:raise ValueError()
                observed=after;current()
            verify();verify()
            return None
        except Exception:raise CustodyDenied('SHARED_ISSUANCE_COMMIT_DENIED_OR_UNCERTAIN') from None
