"""I_Mortal request-owned native mailbox receiver candidate, not a listener.

Only an independently admitted measured controller may construct this object.
No key loader, SSL compatibility shim, issuer or credential-input endpoint.
"""
import math
import struct
import threading
import time
from urllib.parse import urlsplit
from imortal_custody.common import CustodyDenied,canonical,digest,hex_digest,strict_json
from imortal_custody.native_tls_handoff import NativeTlsHandoff
from imortal_custody.titan_authority import ProtectedTitanRootAuthorization
from imortal_custody.titan_inputs import ProtectedTitanMailboxInputs
from imortal_custody.titan_composition import ProtectedTitanMailComposition
from imortal_custody.titan_admission import completion_digest
from .admission import SignedNativeMailboxAdmission


def _binding(value,origin,release,verifier):
    fields={'protocol','origin','policy_digest','workload_digest','release_digest','channel_spki_digest','nonce'}
    if (type(value) is not dict or len(value)!=7 or any(type(k) is not str for k in value)
            or set(value)!=fields or any(type(v) is not str for v in value.values())
            or value['protocol']!='imortal-attested-channel-v1' or value['origin']!=origin
            or value['policy_digest']!=verifier.policy or value['workload_digest']!=verifier.image
            or value['release_digest']!=release or value['channel_spki_digest']!=verifier.channel):raise ValueError()
    for name in fields-{'protocol','origin'}:hex_digest(value[name])
    return dict(value)


def _header(raw,intent,binding_hash):
    # Public header only. Never accept a combined header/password stream here.
    if type(raw) is not bytearray or not 1<=len(raw)<=65536:raise ValueError()
    value=strict_json(raw.decode('utf-8'))
    if (type(value) is not dict or set(value)!={'protocol','intent_ref','binding_digest','password_bytes'}
            or value['protocol']!='imortal-mailbox-input-v1' or value['intent_ref']!=intent
            or value['binding_digest']!=binding_hash or type(value['password_bytes']) is not int
            or not 1<=value['password_bytes']<=512):raise ValueError()
    return value['password_bytes']


class ProtectedNativeMailboxReceiver:
    def __init__(self,*,authority,inputs,admission,peer_authority,origin,release_digest,deadline_check=None):
        try:
            if (type(authority) is not ProtectedTitanRootAuthorization
                    or type(inputs) is not ProtectedTitanMailboxInputs
                    or type(admission) is not SignedNativeMailboxAdmission
                    or not callable(getattr(peer_authority,'is_current',None))
                    or deadline_check is not None and not callable(deadline_check)
                    or type(origin) is not str or len(origin)>2048 or any(ord(c)<33 for c in origin)):raise ValueError()
            u=urlsplit(origin)
            if (u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment
                    or u.path not in ('','/') or u.port is not None and not 1<=u.port<=65535):raise ValueError()
            self.authority,self.inputs,self.admission,self.peers=authority,inputs,admission,peer_authority
            self.origin,self.release=origin,hex_digest(release_digest)
            self._deadline_check=deadline_check
            self._monotonic=time.monotonic;self._thread=threading.get_ident()
            self._attempted=False;self._completed=False;self._closed=False
            self._reference=None;self._completion=None;self._channel=None;self._info=None
            self._native_methods=None;self._started=None;self._wall=None
            self._objects=(authority,inputs,admission,peer_authority,self._monotonic,deadline_check)
            self._methods=(authority.authorize_mailbox,authority.abort,inputs.stage,inputs.discard,
                           peer_authority.is_current,admission.authorize_current)
            self._pin=(origin,self.release,authority._plan_hash,digest(admission.scope))
            self._profile();ProtectedTitanMailboxInputs._authorize(authority)
        except Exception:
            # Match the existing receiver: an owned root cannot be silently retried.
            if type(authority) is ProtectedTitanRootAuthorization:
                try:authority.abort()
                except Exception:pass
            raise CustodyDenied('NATIVE_MAILBOX_RECEIVER_COMPOSITION_REQUIRED') from None

    def _profile(self):
        if (self._closed or threading.get_ident()!=self._thread
                or any(a is not b for a,b in zip((self.authority,self.inputs,self.admission,self.peers,self._monotonic,self._deadline_check),self._objects))
                or (self.authority.authorize_mailbox,self.authority.abort,self.inputs.stage,self.inputs.discard,
                    self.peers.is_current,self.admission.authorize_current)!=self._methods
                or (self.origin,self.release,self.authority._plan_hash,digest(self.admission.scope))!=self._pin):raise ValueError()
        self.authority._profile();self.admission._profile()
        scope=self.admission.scope
        if (scope['plan_digest']!=self.authority._plan_hash
                or scope['root_request_digest']!=digest(self.authority._authority._challenge)
                or scope['operator_digest']!=digest(self.authority._operation['scope']['subject'])
                or self.authority._plan['action']!='enroll' or self.authority._plan['admission_digest'] is not None):raise ValueError()
        if self._channel is not None and (type(self._channel) is not NativeTlsHandoff
                or (self._channel.channel_info,self._channel.read_owned,self._channel.write_owned,self._channel.close)!=self._native_methods):raise ValueError()

    def _budget(self):
        self._profile()
        if self._deadline_check is not None and self._deadline_check() is not True:raise ValueError()
        tick=self._monotonic();now=self.authority._authority._now()
        if (type(tick) is not float or not math.isfinite(tick) or self._started is None
                or type(now) is not int or not 0<=tick-self._started<60 or not 0<=now-self._wall<60):raise ValueError()

    def _peer_current(self):
        self._budget()
        info=NativeTlsHandoff.channel_info(self._channel)
        if (info!=self._info or info['spki_digest']!=self.authority._authority._verifier.channel
                or SignedNativeMailboxAdmission.authorize_current(self.admission,channel=self._channel) is not True
                or self.peers.is_current(info['peer_digest'],dict(self.authority._operation['scope']['subject']),self.authority._authority._now()) is not True
                or NativeTlsHandoff.channel_info(self._channel)!=info):raise ValueError()
        self._budget()

    def _current(self):
        self._peer_current()
        if self._completion is None:ProtectedTitanMailboxInputs._authorize(self.authority)
        elif self.authority._authority.revalidate_completed(self.authority._operation,result_digest=self._completion) is not True:raise ValueError()
        self._peer_current()

    def _discard(self):
        reference=self._reference;self._reference=None
        if reference is not None:
            try:self._methods[3](authority=self._objects[0],reference=reference)
            except Exception:pass

    def _read(self,size):
        if type(size) is not int or not 1<=size<=65536:raise ValueError()
        value=bytearray(size);offset=0;success=False
        try:
            while offset<size:
                self._current();chunk=NativeTlsHandoff.read_owned(self._channel,size-offset)
                try:
                    if type(chunk) is not bytearray or not 1<=len(chunk)<=size-offset:raise ValueError()
                    value[offset:offset+len(chunk)]=chunk;offset+=len(chunk)
                finally:
                    if type(chunk) is bytearray:chunk[:]=b'\0'*len(chunk)
                self._current()
            success=True;return value
        finally:
            if not success:value[:]=b'\0'*len(value)

    def receive(self,*,channel,binding):
        if threading.get_ident()!=self._thread:raise CustodyDenied('NATIVE_MAILBOX_OWNING_WORKER_REQUIRED')
        password=header=prefix=None
        try:
            self._profile()
            if self._attempted:raise ValueError()
            self._attempted=True
            if type(channel) is not NativeTlsHandoff:raise ValueError()
            self._channel=channel;self._native_methods=(channel.channel_info,channel.read_owned,channel.write_owned,channel.close)
            self._started=self._monotonic();self._wall=self.authority._authority._now()
            self._info=NativeTlsHandoff.channel_info(channel)
            expected=_binding(binding,self.origin,self.release,self.authority._authority._verifier)
            binding_hash=digest(expected)
            self._current() # Root, signed native admission and peer BEFORE any input.
            prefix=self._read(4);size=struct.unpack('!I',prefix)[0]
            if not 1<=size<=65536:raise ValueError()
            header=self._read(size);count=_header(header,self.authority._plan['intent_ref'],binding_hash)
            self._current();password=self._read(count);self._current()
            self._reference=ProtectedTitanMailboxInputs.stage(self.inputs,authority=self.authority,password=password)
            self._current()
            receipt=dict(protocol='imortal-mailbox-input-received-v1',intent_ref=self.authority._plan['intent_ref'],binding_digest=binding_hash)
            data=canonical(receipt);wire=bytearray(struct.pack('!I',len(data))+data)
            try:
                self._current()
                if NativeTlsHandoff.write_owned(channel,wire)!=len(wire):raise ValueError()
                self._current()
            finally:wire[:]=b'\0'*len(wire)
            return dict(receipt) # Public staging acknowledgement, not completion.
        except Exception:
            self._discard()
            try:self.authority.abort()
            except Exception:pass
            try:self.close()
            except Exception:pass
            raise CustodyDenied('NATIVE_MAILBOX_INPUT_DENIED_OR_UNCERTAIN') from None
        finally:
            for value in (password,header,prefix):
                if type(value) is bytearray:value[:]=b'\0'*len(value)

    def complete(self,*,composition):
        if threading.get_ident()!=self._thread:raise CustodyDenied('NATIVE_MAILBOX_OWNING_WORKER_REQUIRED')
        try:
            self._current()
            if (not self._attempted or self._completed or self._reference is None
                    or type(composition) is not ProtectedTitanMailComposition
                    or composition._authority is not self.authority):raise ValueError()
            self._completed=True
            result=ProtectedTitanMailComposition.enroll_input(composition,inputs=self.inputs,reference=self._reference,authorize=self._current)
            self._reference=None
            if type(result) is not dict or result.get('enrollment_admitted') is not True or type(self.authority._completion) is not dict:raise ValueError()
            self._completion=completion_digest(self.authority._completion);self._current()
            return result
        except Exception:
            self._discard()
            try:self.authority.abort()
            except Exception:pass
            try:self.close()
            except Exception:pass
            raise CustodyDenied('NATIVE_MAILBOX_COMPLETION_DENIED_OR_UNCERTAIN') from None

    def close(self):
        if threading.get_ident()!=self._thread:raise CustodyDenied('NATIVE_MAILBOX_OWNING_WORKER_REQUIRED')
        if self._closed:return
        self._discard()
        if self._completion is None:
            try:self._methods[1]()
            except Exception:pass
        channel=self._channel;self._closed=True
        if type(channel) is NativeTlsHandoff:
            try:NativeTlsHandoff.close(channel)
            except Exception:pass

    def __enter__(self):self._profile();return self
    def __exit__(self,*_):self.close()
