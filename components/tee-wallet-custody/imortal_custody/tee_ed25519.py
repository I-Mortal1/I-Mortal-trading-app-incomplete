"""Public-reference Ed25519 orchestration. No private key/seed/DEK API.

A separately enrolled measured native engine must own key creation, sealing and
signing. Callback availability does not establish hardware/TEE provenance. No
engine, listener, credential discovery or accepting authority is supplied here.
"""
import base64
from types import MethodType
import hashlib
import os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .common import CustodyDenied,canonical,digest,hex_digest,snapshot_public_json
from .treasury_jit import require_accepted_treasury_jit_signing

SCOPE={'protocol','account_ref','device_ref','key_ref','network_ref','revision'}
CUSTODY='protected-native-ed25519-reference-v2'

def scope_snapshot(scope, protocol="imortal-tee-solana-key-v1"):
    scope,protocol=snapshot_public_json([scope,protocol])
    if type(scope) is not dict or set(scope)!=SCOPE or scope.get('protocol')!=protocol or type(scope.get('revision')) is not int or scope['revision']<1:raise ValueError()
    for k in SCOPE-{'protocol','revision'}:hex_digest(scope[k])
    return scope

def decode(value,length):
    if type(value) is not str or len(value)>16384:raise ValueError()
    raw=base64.b64decode(value,validate=True)
    if len(raw)!=length or base64.b64encode(raw).decode()!=value:raise ValueError()
    return raw

class ProtectedEd25519Engine:
    """Required protected provider, public receipt identity and current authority.

    Providers receive public scope/authorization digests and exact message bytes.
    They must independently validate the consumed operation and measured caller.
    Neither callbacks nor a self-issued receipt enroll a production engine.
    """
    def __init__(self,*,binding_digest,receipt_public_key,enroll,sign,current):
        try:
            hex_digest(binding_digest)
            if binding_digest=='0'*64:raise ValueError()
            if type(receipt_public_key) is not bytes or len(receipt_public_key)!=32 or receipt_public_key==bytes(32):raise ValueError()
            Ed25519PublicKey.from_public_bytes(receipt_public_key)
            if any(not callable(x) for x in (enroll,sign,current)):raise ValueError()
            self.binding_digest,self.receipt_public_key=binding_digest,receipt_public_key
            self.enroll_provider,self.sign_provider,self.current=enroll,sign,current
            self._configuration=(binding_digest,receipt_public_key,enroll,sign,current)
        except Exception:raise CustodyDenied('PROTECTED_ED25519_ENGINE_REQUIRED') from None
    def _profile(self):
        pins=self._configuration
        if (type(pins) is not tuple or len(pins)!=5
                or type(self.binding_digest) is not str or type(pins[0]) is not str
                or type(self.receipt_public_key) is not bytes or type(pins[1]) is not bytes
                or self.binding_digest!=pins[0] or self.receipt_public_key!=pins[1]):raise ValueError()
        for a,b in zip((self.enroll_provider,self.sign_provider,self.current),pins[2:]):
            if not(a is b or(type(a) is MethodType and type(b) is MethodType
                    and a.__self__ is b.__self__ and a.__func__ is b.__func__)):raise ValueError()
    def _current(self,operation,authorize):
        operation=snapshot_public_json(operation)
        pins=self._configuration
        def check():
            if self._configuration is not pins:raise ValueError()
            ProtectedEd25519Engine._profile(self)
        check()
        if authorize() is not True:raise ValueError()
        check()
        if self.current(snapshot_public_json(operation)) is not True:raise ValueError()
        check()
        if authorize() is not True:raise ValueError()
        check()
    def _reference(self,envelope,scope_protocol):
        envelope,scope_protocol=snapshot_public_json([envelope,scope_protocol])
        if type(envelope) is not dict or set(envelope)!={'protocol','scope','public_key','engine_key_ref','engine_binding','enrollment_operation','enrollment_receipt'} or envelope['protocol']!='imortal-native-ed25519-reference-v2':raise ValueError()
        scope=scope_snapshot(envelope['scope'],scope_protocol)
        if envelope['engine_binding']!=self.binding_digest:raise ValueError()
        hex_digest(envelope['engine_key_ref']);public=bytes.fromhex(hex_digest(envelope['public_key']))
        if envelope['engine_key_ref']=='0'*64:raise ValueError()
        if public==bytes(32):raise ValueError()
        operation=envelope['enrollment_operation'];receipt=envelope['enrollment_receipt']
        if type(operation) is not dict or set(operation)!={'protocol','engine_binding','scope','authorization_digest','nonce'} or operation['protocol']!='imortal-native-ed25519-enroll-v2' or operation['engine_binding']!=self.binding_digest or operation['scope']!=scope:raise ValueError()
        hex_digest(operation['authorization_digest']);hex_digest(operation['nonce'])
        if type(receipt) is not dict or set(receipt)!={'payload','signature','possession_signature'}:raise ValueError()
        expected={'protocol':'imortal-native-ed25519-enrollment-receipt-v2','operation_digest':digest(operation),'engine_binding':self.binding_digest,'engine_key_ref':envelope['engine_key_ref'],'public_key':public.hex()}
        if receipt['payload']!=expected:raise ValueError()
        Ed25519PublicKey.from_public_bytes(self.receipt_public_key).verify(decode(receipt['signature'],64),canonical(expected))
        Ed25519PublicKey.from_public_bytes(public).verify(decode(receipt['possession_signature'],64),canonical(operation))
        return scope,public
    def provision(self,scope,authorization,*,authorize):
        require_accepted_treasury_jit_signing()
        try:
            scope,authorization=snapshot_public_json([scope,authorization])
            operation={'protocol':'imortal-native-ed25519-enroll-v2','engine_binding':self.binding_digest,'scope':scope,'authorization_digest':digest(authorization),'nonce':os.urandom(32).hex()}
            self._current(operation,authorize)
            response=snapshot_public_json(self.enroll_provider(snapshot_public_json(operation)))
            self._current(operation,authorize)
            if type(response) is not dict or set(response)!={'payload','signature','possession_signature'} or type(response['payload']) is not dict:raise ValueError()
            payload=response['payload']
            envelope={'protocol':'imortal-native-ed25519-reference-v2','scope':scope,'public_key':payload['public_key'],'engine_key_ref':payload['engine_key_ref'],'engine_binding':self.binding_digest,'enrollment_operation':operation,'enrollment_receipt':response}
            self._reference(envelope,scope['protocol'])
            self._current(operation,authorize)
            return envelope
        except Exception:raise CustodyDenied('PROTECTED_ED25519_ENROLLMENT_DENIED_OR_UNCERTAIN') from None
    def sign(self,envelope,message,authorization,*,scope_protocol,authorize):
        require_accepted_treasury_jit_signing()
        try:
            envelope,authorization=snapshot_public_json([envelope,authorization])
            scope,public=self._reference(envelope,scope_protocol)
            if type(message) is not bytes or not 1<=len(message)<=8192:raise ValueError()
            operation={'protocol':'imortal-native-ed25519-sign-v2','engine_binding':self.binding_digest,'engine_key_ref':envelope['engine_key_ref'],'scope':scope,'envelope_digest':digest(envelope),'message_sha256':hashlib.sha256(message).hexdigest(),'authorization_digest':digest(authorization)}
            self._current(operation,authorize)
            signature=self.sign_provider(snapshot_public_json(operation),message)
            self._current(operation,authorize)
            if type(signature) is not bytes or len(signature)!=64:raise ValueError()
            Ed25519PublicKey.from_public_bytes(public).verify(signature,message)
            self._current(operation,authorize)
            return signature
        except Exception:raise CustodyDenied('PROTECTED_ED25519_SIGNATURE_DENIED_OR_UNCERTAIN') from None

class TeeEd25519Vault:
    scope_protocol="imortal-tee-solana-key-v1"
    max_message_bytes=1232
    def __init__(self,*,root,tee_guard,protector=None,engine=None):
        methods=('reserve_key','authorize_provision','commit_key','load_key_reference','authorize_sign','consume_sign','finish_sign')
        if root is None or protector is not None or type(engine) is not ProtectedEd25519Engine or not callable(tee_guard) or any(not callable(getattr(root,m,None)) for m in methods):raise CustodyDenied('TEE_ED25519_NATIVE_ENGINE_REQUIRED')
        self.root,self.guard,self.engine=root,tee_guard,engine
        self._configuration=(root,tee_guard,engine,self.scope_protocol,self.max_message_bytes)
    def _tee(self,scope,operation):
        scope,operation=snapshot_public_json([scope,operation])
        pins=self._configuration
        def local():
            if(type(pins) is not tuple or len(pins)!=5 or self._configuration is not pins
                    or any(a is not b for a,b in zip((self.root,self.guard,self.engine),pins[:3]))
                    or type(self.scope_protocol) is not str or type(pins[3]) is not str
                    or type(self.max_message_bytes) is not int or type(pins[4]) is not int
                    or (self.scope_protocol,self.max_message_bytes)!=(pins[3],pins[4])):raise ValueError()
        local()
        if self.guard(snapshot_public_json(scope),operation) is not True:raise ValueError()
        local()
        ProtectedEd25519Engine._profile(self.engine)
        local()
    def provision(self,authorization):
        require_accepted_treasury_jit_signing()
        try:
            authorization=snapshot_public_json(authorization)
            scope=scope_snapshot(self.root.reserve_key(authorization),self.scope_protocol)
            def current():
                self._tee(scope,'provision')
                if self.root.authorize_provision(scope,authorization) is not True:raise ValueError()
                return True
            current()
            envelope=self.engine.provision(scope,authorization,authorize=current)
            current()
            if self.root.commit_key(scope,snapshot_public_json(envelope),authorization) is not True:raise ValueError()
            current()
            return {'scope':scope,'public_key':envelope['public_key'],'envelope_digest':digest(envelope),'custody':CUSTODY}
        except Exception:raise CustodyDenied('TEE_ED25519_ENROLLMENT_DENIED_OR_UNCERTAIN') from None
    def sign(self,key_ref,message,authorization):
        require_accepted_treasury_jit_signing()
        try:
            key_ref,authorization=snapshot_public_json([key_ref,authorization])
            hex_digest(key_ref)
            if type(message) is not bytes or not 1<=len(message)<=self.max_message_bytes:raise ValueError()
            # No legacy ciphertext record is read before checking the engine.
            self.engine._profile()
            envelope=snapshot_public_json(self.root.load_key_reference(key_ref,authorization))
            scope,public=self.engine._reference(envelope,self.scope_protocol)
            if scope['key_ref']!=key_ref:raise ValueError()
            envelope_hash=digest(envelope);message_hash=hashlib.sha256(message).hexdigest()
            def current():
                self._tee(scope,'sign')
                if self.root.authorize_sign(scope,envelope_hash,message_hash,authorization) is not True:raise ValueError()
                return True
            current()
            if self.root.consume_sign(scope,envelope_hash,message_hash,authorization) is not True:raise ValueError()
            current()
            signature=self.engine.sign(envelope,message,authorization,scope_protocol=self.scope_protocol,authorize=current)
            current()
            if self.root.finish_sign(scope,envelope_hash,message_hash,hashlib.sha256(signature).hexdigest(),authorization) is not True:raise ValueError()
            current()
            return signature
        except Exception:raise CustodyDenied('TEE_ED25519_SIGNING_DENIED_OR_UNCERTAIN') from None
