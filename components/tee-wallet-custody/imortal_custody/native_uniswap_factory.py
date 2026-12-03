"""I_Mortal native-IPC enrollment attempt; never an SSL socket fallback.

No listener, worker launcher, enrollment issuer or production approval. All
controller inputs and independently signed admission must already be supplied.
"""
import math
import struct
import threading
import time
from pathlib import PosixPath,WindowsPath
from types import MethodType
from .common import CustodyDenied,canonical,digest,hex_digest,strict_json,snapshot_public_json
from .journal import AuthorizationJournal
from .private_records import PrivateRecordCodec,RecordScope
from .record_cipher import AttestedRecordCipher
from .anchored_records import AnchoredPrivateRecordRepository
from .registration_tee import RegistrationTeeAuthority
from .google_snp_channel import GoogleSnpChannelVerifier
from .release_status import SignedChannelReleaseAuthority
from .native_tls_handoff import NativeTlsHandoff
from .native_uniswap_admission import SignedNativeUniswapAdmission
from .uniswap_enrollment_authority import ProtectedUniswapEnrollmentAuthorization,describe
from .uniswap_credential_registry import ProtectedUniswapCredentialRegistry
from .uniswap_enrollment import ProtectedUniswapCredentialStager


def _channel_info_snapshot(channel,methods):
    def check():
        if (type(channel) is not NativeTlsHandoff or type(methods) is not tuple or len(methods)!=4):raise ValueError()
        for actual,pinned in zip((channel.channel_info,channel.read_owned,channel.write_owned,channel.close),methods):
            if not (actual is pinned or (type(actual) is MethodType and type(pinned) is MethodType
                    and actual.__self__ is pinned.__self__ and actual.__func__ is pinned.__func__)):raise ValueError()
    check()
    info=snapshot_public_json(methods[0]())
    if type(info) is not dict:raise ValueError()
    check()
    return info


class ProtectedNativeUniswapInputFactory:
    def __init__(self, *, authority, operator_digest, plan, challenge, root_receipt, records,
                 registry_journal, channel_adapter, peer_authority, admission):
        try:
            if (type(authority) is not RegistrationTeeAuthority or authority._operation is not None
                    or type(records) is not AnchoredPrivateRecordRepository
                    or type(records.codec) is not PrivateRecordCodec or type(records.codec.cipher) is not AttestedRecordCipher
                    or not callable(getattr(records.codec.authorizer,'authorize',None))
                    or not callable(getattr(records.codec.cipher.release,'release_record_dek',None))
                    or type(channel_adapter) is not GoogleSnpChannelVerifier
                    or type(channel_adapter.release_authority) is not SignedChannelReleaseAuthority
                    or channel_adapter.verifier is not authority._verifier
                    or type(admission) is not SignedNativeUniswapAdmission
                    or not callable(getattr(peer_authority,'is_current',None))):raise ValueError()
            self.authority,self.records,self.registry_journal=authority,records,registry_journal
            self.adapter,self.peers,self.admission=channel_adapter,peer_authority,admission
            self.actor=hex_digest(operator_digest)
            self.plan,self.challenge,self.receipt=(snapshot_public_json(value) for value in (plan,challenge,root_receipt))
            if (self.plan!=describe(request=self.plan['request'],scope=RecordScope(**self.plan['scope']),
                    intent_ref=self.plan['intent_ref'],operator_digest=self.actor,root_policy=authority.policy)
                    or digest(self.challenge['scope']['subject'])!=self.actor
                    or admission.scope['plan_digest']!=digest(self.plan)
                    or admission.scope['root_request_digest']!=digest(self.challenge)
                    or admission.scope['operator_digest']!=self.actor):raise ValueError()
            self._thread=threading.get_ident();self._attempted=False;self._closed=False;self._root=None
            self._monotonic=time.monotonic
            self._objects=self._identities();self._methods=self._bound_methods();self._pin=self._values()
            self._profile()
        except Exception:raise CustodyDenied('PROTECTED_NATIVE_UNISWAP_FACTORY_REQUIRED') from None

    def _journals(self):return (self.authority.journal,self.records.journal,self.registry_journal)
    def _identities(self):
        return (self.authority,self.records,self.registry_journal,self.adapter,self.peers,self.admission,self._monotonic,
            self.authority._collector,self.records.codec,self.records.codec.cipher,self.records.codec.authorizer,
            self.records.codec.cipher.release,*ProtectedNativeUniswapInputFactory._journals(self),
            *(j.anchor for j in ProtectedNativeUniswapInputFactory._journals(self)))
    def _bound_methods(self):
        return (self.authority._assert_profile,self.authority.consume,self.authority.revalidate,self.authority.finish,
            self.authority.revalidate_completed,self.authority._collector.collect,self.records.save,self.records.read,
            self.peers.is_current,self.records.codec.authorizer.authorize,self.records.codec.cipher.release.release_record_dek,
            self.adapter.request_binding,self.adapter.verify,self.adapter.release_authority.verify_current,
            self.admission.authorize_current,self.admission._profile,
            self.adapter._profile,self.adapter.release_authority._profile,
            *(m for j in ProtectedNativeUniswapInputFactory._journals(self)
              for m in (j.current,j._append,j.anchor.read,j.anchor.compare_and_swap)))
    def _values(self):
        journals=ProtectedNativeUniswapInputFactory._journals(self)
        if any(type(j) is not AuthorizationJournal or type(j.path) not in (PosixPath,WindowsPath)
               for j in journals):raise ValueError()
        return digest(snapshot_public_json(dict(actor=self.actor,plan=self.plan,challenge=self.challenge,receipt=self.receipt,
            admission=self.admission.scope,origin=self.adapter.origin,release=self.adapter.release,
            journals=[dict(stream=j.stream,path=str(j.path)) for j in journals])))
    def _profile(self):
        objects,methods,pin=self._objects,self._methods,self._pin
        def same(a,b):
            return a is b or (type(a) is MethodType and type(b) is MethodType
                and a.__self__ is b.__self__ and a.__func__ is b.__func__)
        if (type(objects) is not tuple or len(objects)!=18
                or type(methods) is not tuple or len(methods)!=30 or type(pin) is not str):raise ValueError()
        def local():
            if (self._closed is not False or type(self._thread) is not int or threading.get_ident()!=self._thread
                    or self._objects is not objects or self._methods is not methods or self._pin is not pin
                    or type(self.authority) is not RegistrationTeeAuthority
                    or type(self.records) is not AnchoredPrivateRecordRepository
                    or type(self.records.codec) is not PrivateRecordCodec
                    or type(self.records.codec.cipher) is not AttestedRecordCipher
                    or type(self.adapter) is not GoogleSnpChannelVerifier
                    or type(self.adapter.release_authority) is not SignedChannelReleaseAuthority
                    or type(self.admission) is not SignedNativeUniswapAdmission):raise ValueError()
            journals=ProtectedNativeUniswapInputFactory._journals(self)
            if (any(type(j) is not AuthorizationJournal or j.db is None for j in journals)
                    or any(a is not b for a,b in zip(ProtectedNativeUniswapInputFactory._identities(self),objects))
                    or not all(same(a,b)for a,b in zip(ProtectedNativeUniswapInputFactory._bound_methods(self),methods))
                    or ProtectedNativeUniswapInputFactory._values(self)!=pin
                    or len({j.stream for j in journals})!=3
                    or len({str(j.path.resolve()) for j in journals})!=3
                    or self.adapter.verifier is not self.authority._verifier):raise ValueError()
        local()
        for check in (methods[0],methods[16],methods[17]):
            check();local()
        SignedNativeUniswapAdmission._profile(self.admission)
        local()

    def serve(self, *, channel, binding, remaining):
        if threading.get_ident()!=self._thread:raise CustodyDenied('NATIVE_UNISWAP_WORKER_THREAD_REQUIRED')
        owned=type(channel) is NativeTlsHandoff;key=None
        try:
            self._profile()
            if self._attempted or not owned or not callable(remaining):raise ValueError()
            self._attempted=True
            methods=(channel.channel_info,channel.read_owned,channel.write_owned,channel.close)
            started=self._monotonic();wall=self.authority._now()
            binding=snapshot_public_json(binding);inner=self.adapter.request_binding(binding)
            binding_hash=digest(binding);completion=None
            def budget():
                self._profile();tick=self._monotonic();now=self.authority._now();value=remaining()
                if (type(tick) is not float or not math.isfinite(tick) or not 0<=tick-started<60
                        or not 0<=now-wall<60 or type(value) not in (int,float) or not math.isfinite(value)
                        or not 0<value<=60):raise ValueError()
                return min(value,60-(tick-started),60-(now-wall))
            def current():
                budget()
                info=_channel_info_snapshot(channel,methods)
                if (info['spki_digest']!=self.authority._verifier.channel
                        or self.peers.is_current(info['peer_digest'],snapshot_public_json(self.challenge['scope']['subject']),self.authority._now()) is not True
                        or SignedNativeUniswapAdmission.authorize_current(self.admission,channel=channel) is not True):raise ValueError()
                if self._root is not None:
                    if completion is None:self._root._current()
                    elif self.authority.revalidate_completed(self._root._operation,result_digest=completion) is not True:raise ValueError()
                if (_channel_info_snapshot(channel,methods)!=info or self.peers.is_current(info['peer_digest'],
                        snapshot_public_json(self.challenge['scope']['subject']),self.authority._now()) is not True):raise ValueError()
                budget()
            def send_public(value):
                current();raw=canonical(value)
                if not 0<len(raw)<=4*1024*1024+1024:raise ValueError()
                wire=struct.pack('!I',len(raw))+raw
                for offset in range(0,len(wire),65536):
                    current();chunk=bytearray(wire[offset:offset+65536]);size=len(chunk)
                    try:
                        if NativeTlsHandoff.write_owned(channel,chunk)!=size:raise ValueError()
                    finally:chunk[:]=b'\0'*len(chunk)
                    current()
            def read_owned_exact(size):
                if type(size) is not int or not 1<=size<=4096:raise ValueError()
                value=bytearray(size);offset=0;success=False
                try:
                    while offset<size:
                        current();chunk=NativeTlsHandoff.read_owned(channel,size-offset)
                        try:
                            if type(chunk) is not bytearray or not 1<=len(chunk)<=size-offset:raise ValueError()
                            value[offset:offset+len(chunk)]=chunk;offset+=len(chunk)
                        finally:
                            if type(chunk) is bytearray:chunk[:]=b'\0'*len(chunk)
                        current()
                    success=True;return value
                finally:
                    if not success:value[:]=b'\0'*len(value)
            current() # Independent admission and peer checks BEFORE root use or input.
            self._root=ProtectedUniswapEnrollmentAuthorization(authority=self.authority,operator_digest=self.actor,
                plan=self.plan,challenge=self.challenge,root_receipt=self.receipt)
            registry=ProtectedUniswapCredentialRegistry(journal=self.registry_journal,records=self.records,
                authority=self._root,reserved_streams=(self.authority.journal.stream,))
            stager=ProtectedUniswapCredentialStager(records=self.records,registry=registry)
            current();issued=self.authority._now()
            token=snapshot_public_json(self.authority._collector.collect(binding=snapshot_public_json(inner),issued_at=issued,now=issued))
            current();verified=self.adapter.verify(token,binding,now=self.authority._now(),issued_at=issued);current()
            if verified['binding_digest']!=binding_hash:raise ValueError()
            send_public(dict(protocol='imortal-uniswap-attestation-response-v1',token=token))
            current();prefix=read_owned_exact(4);size=struct.unpack('!I',prefix)[0]
            if not 0<size<=4096:raise ValueError()
            header=strict_json(read_owned_exact(size))
            if (type(header) is not dict or set(header)!={'protocol','intent_ref','plan_digest','binding_digest','api_key_bytes'}
                    or header['protocol']!='imortal-uniswap-input-v1' or header['intent_ref']!=self.plan['intent_ref']
                    or header['plan_digest']!=digest(self.plan) or header['binding_digest']!=binding_hash
                    or type(header['api_key_bytes']) is not int or not 1<=header['api_key_bytes']<=4096):raise ValueError()
            current();key=read_owned_exact(header['api_key_bytes']);current()
            result=ProtectedUniswapEnrollmentAuthorization.stage_input(self._root,stager=stager,api_key=key)
            if (type(result) is not dict or result.get('protocol')!='imortal-uniswap-input-staged-v1'
                    or result.get('plan_digest')!=digest(self.plan) or result.get('intent_ref')!=self.plan['intent_ref']
                    or result.get('staged') is not True or result.get('activated') is not False):raise ValueError()
            completion=hex_digest(result['completion_digest']);current()
            receipt=dict(protocol='imortal-uniswap-input-received-v1',intent_ref=self.plan['intent_ref'],
                binding_digest=binding_hash,plan_digest=digest(self.plan),completion_digest=completion,staged=True,activated=False)
            send_public(receipt);current();return snapshot_public_json(receipt)
        except Exception:raise CustodyDenied('NATIVE_UNISWAP_INPUT_DENIED_OR_UNCERTAIN') from None
        finally:
            if type(key) is bytearray:key[:]=b'\0'*len(key)
            if owned:
                cleanup_failed=False
                try:self.close()
                except Exception:cleanup_failed=True
                try:NativeTlsHandoff.close(channel)
                except Exception:cleanup_failed=True
                if cleanup_failed:
                    raise CustodyDenied('NATIVE_UNISWAP_INPUT_DENIED_OR_UNCERTAIN') from None

    def close(self):
        if threading.get_ident()!=self._thread:raise CustodyDenied('NATIVE_UNISWAP_WORKER_THREAD_REQUIRED')
        try:
            if self._root is not None:self._root.abort()
        finally:self._closed=True
    def __enter__(self):self._profile();return self
    def __exit__(self,*_):self.close()
