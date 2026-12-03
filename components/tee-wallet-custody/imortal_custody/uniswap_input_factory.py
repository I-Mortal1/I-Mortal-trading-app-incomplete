"""I_Mortal request-owned proof exchange for inactive Uniswap input.

No listener, operator-plan issuer, certificate/key loader or bootstrap. All grant,
actor and storage inputs come from the reviewed deployment controller, never the
network frame. TLS key/context binding still needs native production acceptance.
"""
import hashlib
import ssl
import struct
import threading
from pathlib import PosixPath,WindowsPath
from types import MethodType
from .common import CustodyDenied,canonical,digest,hex_digest,snapshot_public_json
from .journal import AuthorizationJournal
from .private_records import PrivateRecordCodec,RecordScope
from .record_cipher import AttestedRecordCipher
from .anchored_records import AnchoredPrivateRecordRepository
from .registration_tee import RegistrationTeeAuthority
from .google_snp_channel import GoogleSnpChannelVerifier
from .release_status import SignedChannelReleaseAuthority
from .uniswap_enrollment_authority import ProtectedUniswapEnrollmentAuthorization,describe
from .uniswap_credential_registry import ProtectedUniswapCredentialRegistry
from .uniswap_enrollment import ProtectedUniswapCredentialStager
from .uniswap_input_receiver import ProtectedUniswapInputReceiver


class ProtectedUniswapInputFactory:
    def __init__(self, *, context, authority, operator_digest, plan, challenge, root_receipt,
                 records, registry_journal, channel_adapter, peer_authority):
        try:
            if (type(context) is not ssl.SSLContext or type(authority) is not RegistrationTeeAuthority
                    or authority._operation is not None or type(records) is not AnchoredPrivateRecordRepository
                    or type(records.codec) is not PrivateRecordCodec
                    or type(records.codec.cipher) is not AttestedRecordCipher
                    or not callable(getattr(records.codec.authorizer,'authorize',None))
                    or not callable(getattr(records.codec.cipher.release,'release_record_dek',None))
                    or type(channel_adapter) is not GoogleSnpChannelVerifier
                    or type(channel_adapter.release_authority) is not SignedChannelReleaseAuthority
                    or channel_adapter.verifier is not authority._verifier
                    or not callable(getattr(peer_authority,'is_current',None))): raise ValueError()
            self.context,self.authority,self.records=context,authority,records
            self.registry_journal,self.adapter,self.peers=registry_journal,channel_adapter,peer_authority
            self.actor=hex_digest(operator_digest)
            self.plan,self.challenge,self.receipt=(snapshot_public_json(value) for value in (plan,challenge,root_receipt))
            if (self.plan != describe(request=self.plan['request'],scope=RecordScope(**self.plan['scope']),
                    intent_ref=self.plan['intent_ref'],operator_digest=self.actor,root_policy=authority.policy)
                    or digest(self.challenge['scope']['subject'])!=self.actor): raise ValueError()
            self._thread=threading.get_ident();self._attempted=False;self._closed=False
            self._root=self._receiver=None
            self._objects=self._identities();self._methods=self._bound_methods();self._pin=self._values()
            self._profile()
        except Exception: raise CustodyDenied('PROTECTED_UNISWAP_INPUT_FACTORY_REQUIRED') from None

    def _journals(self):return (self.authority.journal,self.records.journal,self.registry_journal)
    def _identities(self):
        return (self.context,self.authority,self.records,self.registry_journal,self.adapter,self.peers,
            self.authority._collector,self.records.codec,self.records.codec.cipher,
            self.records.codec.authorizer,self.records.codec.cipher.release,
            *ProtectedUniswapInputFactory._journals(self),
            *(j.anchor for j in ProtectedUniswapInputFactory._journals(self)))
    def _bound_methods(self):
        return (self.authority._assert_profile,self.authority.consume,self.authority.finish,
            self.authority._collector.collect,self.records.save,self.records.read,self.peers.is_current,
            self.records.codec.authorizer.authorize,self.records.codec.cipher.release.release_record_dek,
            self.adapter.request_binding,self.adapter.verify,self.adapter.release_authority.verify_current,
            self.adapter._profile,self.adapter.release_authority._profile,
            *(m for j in ProtectedUniswapInputFactory._journals(self)
              for m in (j.current,j._append,j.anchor.read,j.anchor.compare_and_swap)))
    def _values(self):
        journals=ProtectedUniswapInputFactory._journals(self)
        if any(type(j) is not AuthorizationJournal or type(j.path) not in (PosixPath,WindowsPath)
               for j in journals): raise ValueError()
        return digest(snapshot_public_json(dict(actor=self.actor,plan=self.plan,challenge=self.challenge,receipt=self.receipt,
            origin=self.adapter.origin,release=self.adapter.release,
            journals=[dict(stream=j.stream,path=str(j.path)) for j in journals])))
    def _profile(self):
        objects,methods,pin=self._objects,self._methods,self._pin
        def same(actual,pinned):
            return actual is pinned or (type(actual) is MethodType and type(pinned) is MethodType
                and actual.__self__ is pinned.__self__ and actual.__func__ is pinned.__func__)
        if (type(objects) is not tuple or len(objects)!=17
                or type(methods) is not tuple or len(methods)!=26
                or type(pin) is not str): raise ValueError()
        def local_profile():
            if (self._closed is not False or type(self._thread) is not int
                    or threading.get_ident()!=self._thread
                    or self._objects is not objects or self._methods is not methods or self._pin is not pin
                    or type(self.context) is not ssl.SSLContext
                    or type(self.authority) is not RegistrationTeeAuthority
                    or type(self.records) is not AnchoredPrivateRecordRepository
                    or type(self.records.codec) is not PrivateRecordCodec
                    or type(self.records.codec.cipher) is not AttestedRecordCipher
                    or type(self.adapter) is not GoogleSnpChannelVerifier
                    or type(self.adapter.release_authority) is not SignedChannelReleaseAuthority): raise ValueError()
            journals=ProtectedUniswapInputFactory._journals(self)
            if (any(type(j) is not AuthorizationJournal or j.db is None for j in journals)
                    or any(a is not b for a,b in zip(ProtectedUniswapInputFactory._identities(self),objects))
                    or not all(same(actual,pinned) for actual,pinned in zip(
                        ProtectedUniswapInputFactory._bound_methods(self),methods))
                    or ProtectedUniswapInputFactory._values(self)!=pin
                    or len({j.stream for j in journals})!=3
                    or len({str(j.path.resolve()) for j in journals})!=3
                    or self.context.protocol!=ssl.PROTOCOL_TLS_SERVER or self.context.verify_mode!=ssl.CERT_REQUIRED
                    or self.context.minimum_version<ssl.TLSVersion.TLSv1_3 or self.context.keylog_filename is not None
                    or self.adapter.verifier is not self.authority._verifier): raise ValueError()
        local_profile()
        # Revalidate after each external check, before invoking the next pinned
        # check or returning to a caller that may perform protected effects.
        for check in (methods[0],methods[12],methods[13]):
            check();local_profile()

    def _peer(self, connection):
        self._profile()
        if (type(connection) is not ssl.SSLSocket or connection.context is not self.context
                or not connection.server_side or connection.version()!='TLSv1.3'): raise ValueError()
        cert=connection.getpeercert(binary_form=True)
        if type(cert) is not bytes or not cert: raise ValueError()
        fingerprint=hashlib.sha256(cert).hexdigest()
        if self.peers.is_current(fingerprint,snapshot_public_json(self.challenge['scope']['subject']),
                self.authority._now()) is not True: raise ValueError()
        self._profile();return fingerprint

    def serve(self, *, connection, binding, remaining):
        owned=type(connection) is ssl.SSLSocket
        try:
            self._profile()
            if self._attempted or not callable(remaining): raise ValueError()
            def budget():
                value=remaining()
                if type(value) not in (int,float) or not 0<value<=60: raise ValueError()
                return value
            budget();peer=self._peer(connection)
            binding=snapshot_public_json(binding);inner=self.adapter.request_binding(binding)
            self._attempted=True
            self._root=ProtectedUniswapEnrollmentAuthorization(authority=self.authority,
                operator_digest=self.actor,plan=self.plan,challenge=self.challenge,root_receipt=self.receipt)
            registry=ProtectedUniswapCredentialRegistry(journal=self.registry_journal,records=self.records,
                authority=self._root,reserved_streams=(self.authority.journal.stream,))
            stager=ProtectedUniswapCredentialStager(records=self.records,registry=registry)
            self._receiver=ProtectedUniswapInputReceiver(context=self.context,authority=self._root,stager=stager,
                peer_authority=self.peers,origin=self.adapter.origin,release_digest=self.adapter.release)
            def current():
                self._profile();budget()
                if self._peer(connection)!=peer: raise ValueError()
                self._root._current();budget()
            current();issued=self.authority._now()
            token=snapshot_public_json(self.authority._collector.collect(binding=snapshot_public_json(inner),issued_at=issued,now=issued))
            current()
            verified=self.adapter.verify(token,binding,now=self.authority._now(),issued_at=issued)
            current()
            if verified['binding_digest']!=digest(binding): raise ValueError()
            data=canonical(dict(protocol='imortal-uniswap-attestation-response-v1',token=token))
            if not 0<len(data)<=4*1024*1024+1024: raise ValueError()
            wire=memoryview(struct.pack('!I',len(data))+data)
            try:
                offset=0
                while offset<len(wire):
                    current();connection.settimeout(budget());n=connection.send(wire[offset:])
                    if type(n) is not int or not 0<n<=len(wire)-offset: raise ValueError()
                    offset+=n;current()
            finally:wire.release()
            current()
            result=self._receiver.receive(connection=connection,binding=binding)
            # Receiver closes the connection; completion is inactive public metadata.
            self._profile();budget()
            return snapshot_public_json(result)
        except Exception:
            raise CustodyDenied('UNISWAP_INPUT_FACTORY_DENIED_OR_UNCERTAIN') from None
        finally:
            if owned:
                cleanup_failed=False
                try:self.close()
                except Exception:cleanup_failed=True
                try:ssl.SSLSocket.close(connection)
                except Exception:cleanup_failed=True
                if cleanup_failed:
                    raise CustodyDenied('UNISWAP_INPUT_FACTORY_DENIED_OR_UNCERTAIN') from None

    def close(self):
        if threading.get_ident()!=self._thread: raise CustodyDenied('UNISWAP_FACTORY_WORKER_THREAD_REQUIRED')
        try:
            if self._receiver is not None:ProtectedUniswapInputReceiver.close(self._receiver)
        finally:
            try:
                if self._root is not None:self._root.abort()
            finally:self._closed=True
    def __enter__(self):self._profile();return self
    def __exit__(self,*_):self.close()
