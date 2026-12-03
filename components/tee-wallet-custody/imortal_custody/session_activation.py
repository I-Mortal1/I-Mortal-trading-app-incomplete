"""Root-bound P-256/HSM native pending-credential promotion receipt.

No key creation/import, token delivery, wallet permission or public HTTP route.
Signing authorizes only the exact public activation assertion and nonce.
"""
import base64,hashlib
from urllib.parse import urlsplit
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils
from .common import CustodyDenied,canonical,digest,hex_digest,snapshot_public_json
from .treasury_jit import require_accepted_treasury_jit_signing
from .registration_tee import RegistrationTeeAuthority
from .session_delivery import ProtectedSessionDelivery
from .google_hsm import GoogleHsmDigestSigner

ACTIVATION_DOMAIN=b'I-MORTAL:NATIVE-SESSION-ACTIVATION:V1\n'

class ProtectedSessionActivation:
    def __init__(self, *, authority, delivery, signer, journal, audience, clock):
        try:
            origin=urlsplit(audience)
            if (type(authority) is not RegistrationTeeAuthority or type(delivery) is not ProtectedSessionDelivery
                    or type(signer) is not GoogleHsmDigestSigner or signer.algorithm!='EC_SIGN_P256_SHA256'
                    or '/cryptoKeys/native-session-issuer/cryptoKeyVersions/' not in signer.version
                    or not callable(clock) or origin.scheme!='https' or not origin.hostname
                    or origin.username or origin.password or origin.path or origin.query or origin.fragment
                    or authority.journal is not delivery.authority.journal or authority is delivery.authority
                    or (authority.policy,authority._verifier.image,authority._verifier.channel)!=
                       (delivery.authority.policy,delivery.authority._verifier.image,delivery.authority._verifier.channel)
                    or len({journal.stream,delivery.journal.stream,delivery.sessions.journal.stream,authority.journal.stream})!=4):raise ValueError()
            if hasattr(delivery.sessions,'accounts') and journal.stream==delivery.sessions.accounts.journal.stream:raise ValueError()
        except Exception:raise CustodyDenied('PROTECTED_NATIVE_ACTIVATION_REQUIRED') from None
        self.authority,self.delivery,self.signer,self.journal=authority,delivery,signer,journal
        self.audience,self.clock,self._last=audience,clock,-1
        self._key_version,self._fingerprint=signer.version,signer.fingerprint
        self._public_der=signer.public_key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    def _now(self):
        now=self.clock()
        if type(now) is not int or not max(0,self._last)<=now<2**63:raise CustodyDenied('ACTIVATION_CLOCK_DENIED')
        self._last=now;return now
    @staticmethod
    def slot(subject,native_nonce):
        subject,native_nonce=snapshot_public_json([subject,native_nonce])
        return digest(dict(protocol='imortal-native-activation-slot-v1',subject_digest=digest(subject),native_nonce=hex_digest(native_nonce)))
    def _payload(self, *, subject, request_digest, envelope_digest, native_nonce, issued_at):
        subject,request_digest,envelope_digest,native_nonce,issued_at=snapshot_public_json(
            [subject,request_digest,envelope_digest,native_nonce,issued_at])
        if (self.signer.version!=self._key_version or self.signer.fingerprint!=self._fingerprint
                or self.signer.algorithm!='EC_SIGN_P256_SHA256' or self.signer.public_key.public_bytes(
                    serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=self._public_der):
            raise CustodyDenied('ACTIVATION_SIGNER_PROFILE_CHANGED')
        self.delivery._subject(subject)
        for ref in (request_digest,envelope_digest,native_nonce):hex_digest(ref)
        event,state=self.delivery._session(subject)
        activation_ref=self.delivery.require_acknowledged(subject=subject,session_event=event)
        ack=self.delivery.journal.current(self.delivery.current_slot(subject=subject,session_event=event))
        if ack['request_digest']!=request_digest or ack['envelope_digest']!=envelope_digest:
            raise CustodyDenied('ACTIVATION_DELIVERY_MISMATCH')
        now=self._now()
        if type(issued_at) is not int or not 0<=issued_at<=now<min(issued_at+30,state.idle_expiry,state.absolute_expiry):
            raise CustodyDenied('ACTIVATION_EXPIRED')
        return dict(protocol='imortal-native-session-activation-v1',audience=self.audience,subject=snapshot_public_json(subject),
            request_digest=request_digest,envelope_digest=envelope_digest,delivery_commit_digest=activation_ref,
            session_commit_digest=digest(event),session_revision=state.revision,native_nonce=native_nonce,
            issued_at=issued_at,expires_at=min(issued_at+30,state.idle_expiry,state.absolute_expiry),
            signer_fingerprint=self._fingerprint,scope='account-session-only')
    def describe(self, *, subject, request_digest, envelope_digest, native_nonce, intent_ref):
        subject,request_digest,envelope_digest,native_nonce,intent_ref=snapshot_public_json(
            [subject,request_digest,envelope_digest,native_nonce,intent_ref])
        hex_digest(intent_ref)
        payload=self._payload(subject=subject,request_digest=request_digest,envelope_digest=envelope_digest,
                              native_nonce=native_nonce,issued_at=self._now())
        return dict(protocol='imortal-native-session-activation-plan-v1',payload=payload,intent_ref=intent_ref)
    def _plan(self,plan):
        plan=snapshot_public_json(plan)
        if type(plan) is not dict or set(plan)!={'protocol','payload','intent_ref'} or plan['protocol']!='imortal-native-session-activation-plan-v1':
            raise CustodyDenied('INVALID_ACTIVATION_PLAN')
        hex_digest(plan['intent_ref']);p=plan['payload']
        expected=self._payload(**{k:p[k] for k in ('subject','request_digest','envelope_digest','native_nonce','issued_at')})
        if expected!=p:raise CustodyDenied('ACTIVATION_PLAN_CHANGED')
        return p
    def issue(self, *, plan, challenge, root_receipt):
        require_accepted_treasury_jit_signing()
        plan,challenge,root_receipt=snapshot_public_json([plan,challenge,root_receipt]);p=self._plan(plan)
        if challenge['scope']['subject']!=p['subject'] or challenge['scope']['operation']!='record.write':
            raise CustodyDenied('ACTIVATION_ROOT_SCOPE_REQUIRED')
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan));completed=None
        slot=self.slot(p['subject'],p['native_nonce'])
        try:
            def current():
                if completed is None:self.authority.revalidate(operation)
                else:self.authority.revalidate_completed(operation,result_digest=completed)
                self._plan(plan)
            current()
            pending=dict(request_id=slot,state='native-activation-signing',operation_id=operation['request_id'],plan_digest=digest(plan))
            def reserve(rows):
                if slot in rows:raise CustodyDenied('ACTIVATION_NONCE_ALREADY_USED')
                current();return pending
            self.journal._append(reserve);current()
            message=ACTIVATION_DOMAIN+canonical(p);message_digest=hashlib.sha256(message).digest()
            authorization=dict(role='native-session-issuer',operation=snapshot_public_json(operation),plan=plan,message_digest=message_digest.hex())
            # Request-local wrapper rechecks current session/root state at every
            # HSM provenance boundary, including AFTER a slow metadata request.
            # Never mutate the shared deployment signer's authorization callback.
            def provenance(fingerprint,approved,message_hash):
                current()
                if fingerprint!=self.signer.fingerprint or approved!=authorization or message_hash!=message_digest:return False
                accepted=self.signer.verify_provenance(fingerprint,snapshot_public_json(approved),message_hash) is True
                current();return accepted
            scoped_signer=GoogleHsmDigestSigner(transport=self.signer.transport,version=self.signer.version,
                algorithm=self.signer.algorithm,public_key_der=self.signer.public_key.public_bytes(
                    serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo),verify_provenance=provenance)
            signature=scoped_signer.sign(message_digest,authorization)
            if type(signature) is not bytes or len(signature)!=64:raise ValueError()
            r,s=int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big')
            self.signer.public_key.verify(utils.encode_dss_signature(r,s),message,ec.ECDSA(hashes.SHA256()))
            current()
            wire=dict(payload_base64=base64.b64encode(canonical(p)).decode(),signature_base64=base64.b64encode(signature).decode())
            event={**pending,'state':'native-activation-issued','wire':wire}
            self.authority.finish(operation,result_digest=digest(event));completed=digest(event);current()
            def publish(rows):
                if rows.get(slot)!=pending:raise CustodyDenied('ACTIVATION_NOT_CURRENT')
                current();return event
            self.journal._append(publish);current()
            if self.journal.current(slot)!=event:raise CustodyDenied('ACTIVATION_NOT_CURRENT')
            return wire
        except Exception:
            if completed is None:
                try:self.authority.finish(operation)
                except Exception:pass
            raise CustodyDenied('ACTIVATION_SIGNING_UNCERTAIN_DO_NOT_RETRY') from None
    def recovery_plan(self, *, subject, native_nonce, intent_ref):
        subject,native_nonce,intent_ref=snapshot_public_json([subject,native_nonce,intent_ref])
        self.delivery._subject(subject);hex_digest(intent_ref)
        return dict(protocol='imortal-native-activation-recover-v1',subject_digest=digest(subject),native_nonce=hex_digest(native_nonce),intent_ref=intent_ref)
    def recover(self, *, subject, native_nonce, intent_ref, challenge, root_receipt):
        subject,native_nonce,intent_ref,challenge,root_receipt=snapshot_public_json(
            [subject,native_nonce,intent_ref,challenge,root_receipt])
        plan=self.recovery_plan(subject=subject,native_nonce=native_nonce,intent_ref=intent_ref)
        if challenge['scope']['subject']!=subject or challenge['scope']['operation']!='record.read':
            raise CustodyDenied('ACTIVATION_ROOT_SCOPE_REQUIRED')
        operation=self.authority.consume(challenge,root_receipt,resource_digest=digest(plan))
        try:
            def current():
                event=self.journal.current(self.slot(subject,native_nonce))
                if not event or event['state']!='native-activation-issued':raise ValueError()
                root=self.authority.journal.current(event['operation_id'])
                if not root or root['state']!='signed' or root['signature_digest']!=digest(event):raise ValueError()
                from .common import strict_json
                payload=strict_json(base64.b64decode(event['wire']['payload_base64'],validate=True))
                if payload['subject']!=subject or payload['native_nonce']!=native_nonce:raise ValueError()
                self._plan(dict(protocol='imortal-native-session-activation-plan-v1',payload=payload,intent_ref='0'*64))
                return event
            self.authority.revalidate(operation);event=current()
            self.authority.finish(operation,result_digest=digest(event))
            self.authority.revalidate_completed(operation,result_digest=digest(event))
            if current()!=event:raise ValueError()
            return snapshot_public_json(event['wire'])
        except Exception:
            try:self.authority.finish(operation)
            except Exception:pass
            raise CustodyDenied('ACTIVATION_RECOVERY_DENIED') from None
