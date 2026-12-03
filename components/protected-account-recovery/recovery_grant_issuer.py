"""Root-authorized recovery grant issuance with externally protected signing.

No OTP sender, issuer private key, HTTP route, session or wallet right is supplied.
The separately accepted email issuer must attest fresh registered-email proof.
"""
from copy import deepcopy
import hashlib
import re
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from imortal_custody.common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.registration_tee import RegistrationTeeAuthority
from imortal_custody.google_hsm import GoogleHsmDigestSigner
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing
from recovery_authorization import DOMAIN, FIELDS

EMAIL_DOMAIN=b'I-MORTAL:RECOVERY-EMAIL-PROOF:V1\n'
EMAIL_FIELDS=FIELDS|{'proof_ref'}


def _ref(value):
    if type(value) is not str:raise ValueError()
    return hex_digest(value)


def _revision(value):
    if type(value) is not int or not 1<=value<2**63:raise ValueError()
    return value


def _public_key(spki,pin):
    if type(spki) is not bytes or not 1<=len(spki)<=512 or hashlib.sha256(spki).hexdigest()!=_ref(pin):raise ValueError()
    key=serialization.load_der_public_key(spki)
    if (not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1)
            or key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=spki):raise ValueError()
    return key


def _verify(key,message,signature):
    if type(signature) is not bytes or len(signature)!=64:raise ValueError()
    key.verify(encode_dss_signature(int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big')),
               message,ec.ECDSA(hashes.SHA256()))


class ProtectedRecoveryGrantIssuer:
    def __init__(self, *, journal, authority, reserved_streams, email_issuer_spki,
                 email_issuer_fingerprint, grant_issuer_spki, grant_issuer_fingerprint,
                 read_email_proof, current_email_binding, key_current, sign_digest,
                 clock, maximum_proof_lifetime_seconds, grant_lifetime_seconds):
        try:
            if (type(journal) is not AuthorizationJournal or type(authority) is not RegistrationTeeAuthority
                    or type(reserved_streams) is not tuple or len(reserved_streams)<3):raise ValueError()
            for stream in reserved_streams:_ref(stream)
            _ref(journal.stream);_ref(authority.journal.stream)
            if (len(set(reserved_streams))!=len(reserved_streams)
                    or authority.journal.stream not in reserved_streams or journal.stream in reserved_streams):raise ValueError()
            _ref(email_issuer_fingerprint);_ref(grant_issuer_fingerprint)
            if (email_issuer_fingerprint==grant_issuer_fingerprint
                    or not all(callable(x) for x in (read_email_proof,current_email_binding,key_current,sign_digest,clock))
                    or type(maximum_proof_lifetime_seconds) is not int or not 1<=maximum_proof_lifetime_seconds<=600
                    or type(grant_lifetime_seconds) is not int or not 1<=grant_lifetime_seconds<=maximum_proof_lifetime_seconds):raise ValueError()
            self.email_key=_public_key(email_issuer_spki,email_issuer_fingerprint)
            self.grant_key=_public_key(grant_issuer_spki,grant_issuer_fingerprint)
        except Exception:raise CustodyDenied('PROTECTED_RECOVERY_GRANT_ISSUER_REQUIRED') from None
        self.journal,self.authority=journal,authority
        self.email_pin,self.grant_pin=email_issuer_fingerprint,grant_issuer_fingerprint
        self.read_email,self.email,self.key_current,self.sign=read_email_proof,current_email_binding,key_current,sign_digest
        self.clock,self.proof_lifetime,self.grant_lifetime=clock,maximum_proof_lifetime_seconds,grant_lifetime_seconds

    def __repr__(self):return 'ProtectedRecoveryGrantIssuer [public-key-only]'

    @staticmethod
    def slot(grant_ref):return digest({'protocol':'imortal-recovery-grant-issue-slot-v1','grant_ref':_ref(grant_ref)})

    @staticmethod
    def describe(*, subject, registration_ref, action, target, pending, plan_digest, evidence_ref, email_proof_ref, intent_ref):
        try:
            subject,registration_ref,action,target,pending,plan_digest,evidence_ref,email_proof_ref,intent_ref=snapshot_public_json(
                [subject,registration_ref,action,target,pending,plan_digest,evidence_ref,email_proof_ref,intent_ref])
            if (type(subject) is not dict or set(subject)!={'account_ref','device_ref','session_ref','grant_ref'}
                    or type(target) is not dict or set(target)!={'device_ref','public_key_fingerprint','revision'}
                    or type(pending) is not dict or set(pending)!={'target_device_ref','fingerprint','request_ref','not_before','expires_at'}
                    or action not in {'request-recovery','complete-recovery'}):raise ValueError()
            for value in (*subject.values(),registration_ref,plan_digest,evidence_ref,email_proof_ref,intent_ref,
                          target['device_ref'],target['public_key_fingerprint'],pending['target_device_ref'],pending['fingerprint'],pending['request_ref']):_ref(value)
            _revision(target['revision'])
            if (subject['device_ref']!=target['device_ref'] or pending['target_device_ref']!=target['device_ref']
                    or pending['fingerprint']!=target['public_key_fingerprint']
                    or type(pending['not_before']) is not int or type(pending['expires_at']) is not int
                    or not 0<=pending['not_before']<pending['expires_at']<2**63):raise ValueError()
            return deepcopy(dict(protocol='imortal-recovery-grant-issue-v1',subject_digest=digest(subject),
                registration_ref=registration_ref,action=action,target=target,pending=pending,
                plan_digest=plan_digest,evidence_ref=evidence_ref,email_proof_ref=email_proof_ref,intent_ref=intent_ref))
        except Exception:raise CustodyDenied('EXACT_RECOVERY_GRANT_PLAN_REQUIRED') from None

    def apply(self, *, plan, challenge, root_receipt):
        require_accepted_treasury_jit_signing()
        try:
            plan,challenge,root_receipt=snapshot_public_json([plan,challenge,root_receipt]);subject=challenge['scope']['subject']
            expected=self.describe(subject=subject,**{name:plan[name] for name in (
                'registration_ref','action','target','pending','plan_digest','evidence_ref','email_proof_ref','intent_ref')})
            if plan!=expected or challenge['scope']['operation']!='record.write':raise ValueError()
        except Exception:raise CustodyDenied('RECOVERY_GRANT_ROOT_REQUIRED') from None
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        committed=None;observed=-1
        try:
            def authorize():
                nonlocal observed
                if committed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=committed)
                now=self.clock()
                if type(now) is not int or not max(0,observed)<=now<2**63-600:raise ValueError()
                observed=now
                pending=plan['pending']
                if plan['action']=='request-recovery':
                    if not now<pending['not_before']<pending['expires_at']:raise ValueError()
                elif not pending['not_before']<=now<pending['expires_at']:raise ValueError()
                return now
            authorize()
            proof=self.read_email(proof_ref=plan['email_proof_ref'],authorize=authorize);authorize()
            if (type(proof) is not dict or any(type(key) is not str for key in proof)
                    or set(proof)!={'payload','signature'} or type(proof['payload']) is not dict):raise ValueError()
            payload=snapshot_public_json(proof['payload'])
            if set(payload)!=EMAIL_FIELDS or payload['protocol']!='imortal-recovery-email-proof-v1':raise ValueError()
            for name in EMAIL_FIELDS-{'protocol','target_revision','email_revision','action','issued_at','expires_at'}:_ref(payload[name])
            _revision(payload['target_revision']);_revision(payload['email_revision'])
            if (type(payload['issued_at']) is not int or type(payload['expires_at']) is not int
                    or not 0<=payload['issued_at']<payload['expires_at']<2**63
                    or payload['expires_at']-payload['issued_at']>self.proof_lifetime):raise ValueError()
            target=plan['target']
            bound=dict(issuer_fingerprint=self.email_pin,proof_ref=plan['email_proof_ref'],grant_ref=plan['evidence_ref'],
                subject_digest=digest(subject),registration_ref=plan['registration_ref'],target_device_ref=target['device_ref'],
                target_fingerprint=target['public_key_fingerprint'],target_revision=target['revision'],
                action=plan['action'],plan_digest=plan['plan_digest'],recovery_ref=plan['pending']['request_ref'])
            if any(payload[name]!=value for name,value in bound.items()):raise ValueError()
            _verify(self.email_key,EMAIL_DOMAIN+canonical(payload),proof['signature'])
            def current():
                authorize()
                for pin,purpose in ((self.email_pin,'recovery-email-proof'),(self.grant_pin,'account-recovery-authorization')):
                    if self.key_current(issuer_fingerprint=pin,purpose=purpose,authorize=authorize) is not None:raise ValueError()
                    authorize()
                binding=self.email(account_ref=subject['account_ref'],registration_ref=plan['registration_ref'],authorize=authorize)
                if (type(binding) is not dict or set(binding)!={'binding_digest','revision'}
                        or _ref(binding['binding_digest'])!=payload['email_binding_digest']
                        or _revision(binding['revision'])!=payload['email_revision']):raise ValueError()
                now=authorize()
                if not payload['issued_at']<=now<payload['expires_at']:raise ValueError()
                return now
            now=current()
            grant={name:payload[name] for name in FIELDS}
            grant.update(protocol='imortal-recovery-authorization-v1',issuer_fingerprint=self.grant_pin,
                issued_at=now,expires_at=min(now+self.grant_lifetime,payload['expires_at'],plan['pending']['expires_at']))
            if grant['expires_at']<=now:raise ValueError()
            slot=self.slot(plan['evidence_ref'])
            proof_slot=digest({'protocol':'imortal-recovery-email-spent-v1','proof_ref':plan['email_proof_ref']})
            event=dict(request_id=slot,state='recovery-grant-issued-or-uncertain',proof_slot=proof_slot,payload_digest=digest(grant))
            def reserve(rows):
                current()
                if slot in rows or any(row.get('proof_slot')==proof_slot for row in rows.values()):raise ValueError()
                return event
            # Reserve durably BEFORE asking the protected signer. Lost responses
            # and all later uncertainty stay spent; never retry the same grant.
            self.journal._append(reserve)
            def final_current():
                current()
                if not grant['issued_at']<=authorize()<grant['expires_at']:raise ValueError()
                if self.journal.current(slot)!=event:raise ValueError()
                authorize()
            final_current()
            signature=self.sign(issuer_fingerprint=self.grant_pin,purpose='account-recovery-authorization',
                digest=hashlib.sha256(DOMAIN+canonical(grant)).digest(),authorize=authorize)
            _verify(self.grant_key,DOMAIN+canonical(grant),signature)
            final_current()
            result=dict(payload=grant,signature=signature)
            # Signatures are public, but canonical JSON does not encode bytes.
            result_digest=digest({'payload':grant,'signature_sha256':hashlib.sha256(signature).hexdigest()})
            self.authority.finish(operation,result_digest=result_digest);committed=result_digest
            final_current();return result
        except Exception:
            try:self.authority.finish(operation)
            except Exception:pass
            raise CustodyDenied('RECOVERY_GRANT_ISSUANCE_DENIED_OR_UNCERTAIN') from None


class GoogleHsmRecoveryDigestAdapter:
    """Dedicated recovery role only; independent HSM authorization is required."""
    def __init__(self, *, signer, key_version, public_key_fingerprint, resolve_authorization):
        try:
            if (type(signer) is not GoogleHsmDigestSigner or type(key_version) is not str
                    or not re.fullmatch(r'projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/recovery-authorization/cryptoKeyVersions/[1-9][0-9]*',key_version)
                    or not callable(resolve_authorization)):raise ValueError()
            self.signer,self.version,self.fingerprint=signer,key_version,_ref(public_key_fingerprint)
            self.resolve=resolve_authorization;self._profile()
        except Exception:raise CustodyDenied('DEDICATED_RECOVERY_HSM_ENROLLMENT_REQUIRED') from None

    def _profile(self):
        if (self.signer.version!=self.version or self.signer.fingerprint!=self.fingerprint
                or self.signer.algorithm!='EC_SIGN_P256_SHA256'):raise ValueError()

    def __call__(self, *, issuer_fingerprint, purpose, digest, authorize):
        require_accepted_treasury_jit_signing()
        try:
            if (issuer_fingerprint!=self.fingerprint or purpose!='account-recovery-authorization'
                    or type(digest) is not bytes or len(digest)!=32 or not callable(authorize)):raise ValueError()
            authorize();self._profile()
            authorization=self.resolve(key_version=self.version,issuer_fingerprint=self.fingerprint,
                purpose=purpose,message_digest=digest.hex(),authorize=authorize)
            if authorization is None:raise ValueError()
            authorize();self._profile()
            # GoogleHsmDigestSigner independently verifies role/digest provenance,
            # current HSM metadata, CRC32C and the returned signature. It exposes
            # no private key and returns the consumer's P1363 signature format.
            signature=self.signer.sign(digest,authorization)
            authorize();self._profile();return signature
        except Exception:raise CustodyDenied('RECOVERY_HSM_SIGNING_DENIED_OR_UNCERTAIN') from None


class GoogleHsmRecoveryEmailDigestAdapter:
    """Dedicated fresh recovery-email proof role only; independent HSM authorization is required."""
    def __init__(self, *, signer, key_version, public_key_fingerprint, resolve_authorization):
        try:
            if (type(signer) is not GoogleHsmDigestSigner or type(key_version) is not str
                    or not re.fullmatch(r'projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/recovery-email-proof/cryptoKeyVersions/[1-9][0-9]*',key_version)
                    or not callable(resolve_authorization)):raise ValueError()
            self.signer,self.version,self.fingerprint=signer,key_version,_ref(public_key_fingerprint)
            self.resolve=resolve_authorization;self._profile()
        except Exception:raise CustodyDenied('DEDICATED_RECOVERY_EMAIL_HSM_ENROLLMENT_REQUIRED') from None

    def _profile(self):
        if (self.signer.version!=self.version or self.signer.fingerprint!=self.fingerprint
                or self.signer.algorithm!='EC_SIGN_P256_SHA256'):raise ValueError()

    def __call__(self, *, issuer_fingerprint, purpose, digest, authorize):
        require_accepted_treasury_jit_signing()
        try:
            if (issuer_fingerprint!=self.fingerprint or purpose!='recovery-email-proof'
                    or type(digest) is not bytes or len(digest)!=32 or not callable(authorize)):raise ValueError()
            authorize();self._profile()
            authorization=self.resolve(key_version=self.version,issuer_fingerprint=self.fingerprint,
                purpose=purpose,message_digest=digest.hex(),authorize=authorize)
            if authorization is None:raise ValueError()
            authorize();self._profile()
            # GoogleHsmDigestSigner independently verifies role/digest provenance,
            # current HSM metadata, CRC32C and the returned signature. It exposes
            # no private key and returns the consumer's P1363 signature format.
            signature=self.signer.sign(digest,authorization)
            authorize();self._profile();return signature
        except Exception:raise CustodyDenied('RECOVERY_EMAIL_HSM_SIGNING_DENIED_OR_UNCERTAIN') from None
