"""I_Mortal native mailbox factory candidate; no listener or activation."""
from copy import deepcopy
import math,struct,threading,time
from imortal_custody.common import CustodyDenied,canonical,digest
from imortal_custody.mailbox_factory import ProtectedMailboxRequestFactory
from imortal_custody.journal import AuthorizationJournal
from imortal_custody.registration_tee import RegistrationTeeAuthority
from imortal_custody.google_snp_channel import GoogleSnpChannelVerifier
from imortal_custody.release_status import SignedChannelReleaseAuthority
from imortal_custody.titan_admission import ProtectedTitanMailboxAdmission
from imortal_custody.titan_inputs import ProtectedTitanMailboxInputs
from imortal_custody.titan_email import TitanMailRoute
from imortal_custody.titan_composition import ProtectedTitanMailComposition
from imortal_custody.native_tls_handoff import NativeTlsHandoff
from .plans import ProtectedNativeMailboxOperatorPlans
from .admission import SignedNativeMailboxAdmission
from .receiver import ProtectedNativeMailboxReceiver,_binding
from .request import decode_request_frame,read_public_frame


class ProtectedNativeMailboxFactory(ProtectedMailboxRequestFactory):
    def __init__(self,*,plans,authority,admission,inputs,channel_adapter,native_admission,
                 route,quota_journal,private_egress,clock,daily_application_budget,max_parallel_sends):
        try:
            if (type(plans) is not ProtectedNativeMailboxOperatorPlans
                    or type(authority) is not RegistrationTeeAuthority or authority._operation is not None
                    or type(admission) is not ProtectedTitanMailboxAdmission
                    or type(inputs) is not ProtectedTitanMailboxInputs
                    or type(channel_adapter) is not GoogleSnpChannelVerifier
                    or type(channel_adapter.release_authority) is not SignedChannelReleaseAuthority
                    or type(native_admission) is not SignedNativeMailboxAdmission
                    or type(route) is not TitanMailRoute or not callable(clock)
                    or not callable(getattr(private_egress,'authorize_mail',None))
                    or type(daily_application_budget) is not int or not 1<=daily_application_budget<=500
                    or type(max_parallel_sends) is not int or not 1<=max_parallel_sends<=4):raise ValueError()
            self.plans,self.authority,self.admission=plans,authority,admission
            self.inputs,self.adapter,self.native=inputs,channel_adapter,native_admission
            self.route,self.quota,self.egress,self.clock=route,quota_journal,private_egress,clock
            self.budget,self.parallel=daily_application_budget,max_parallel_sends
            self._thread=threading.get_ident();self._attempted=False;self._closed=False;self._active=None
            self._stream_attempted=False
            self._monotonic=time.monotonic
            self._objects=self._identities();self._methods=self._bound_methods();self._pin=self._values()
            self._profile()
        except Exception:raise CustodyDenied('NATIVE_MAILBOX_FACTORY_REQUIRED') from None

    def _identities(self):
        return (self.plans,self.authority,self.admission,self.inputs,self.adapter,self.native,self.route,
            self.quota,self.egress,self.clock,self.plans.peers,self.admission.records,self.authority._collector,self._monotonic,
            *self._journals(),*(j.anchor for j in self._journals()))

    def _bound_methods(self):
        return (*super()._bound_methods(),self.native.authorize_current,self.native._profile,self.authority._collector.collect)

    def _values(self):return digest(dict(base=super()._values(),native_scope=self.native.scope))

    def _profile(self):
        journals=self._journals()
        if (self._closed or threading.get_ident()!=self._thread
                or any(type(j) is not AuthorizationJournal or j.db is None for j in journals)
                or len({j.stream for j in journals})!=6 or len({str(j.path.resolve()) for j in journals})!=6
                or any(a is not b for a,b in zip(self._identities(),self._objects))
                or self._bound_methods()!=self._methods or self._values()!=self._pin
                or self.plans.root is not self.authority.journal or self.admission.root is not self.authority.journal
                or self.adapter.verifier is not self.authority._verifier
                or self.plans.binding!=dict(protocol='imortal-attested-channel-v1',origin=self.adapter.origin,
                    policy_digest=self.adapter.verifier.policy,workload_digest=self.adapter.verifier.image,
                    release_digest=self.adapter.release,channel_spki_digest=self.adapter.verifier.channel)):raise ValueError()
        self.plans._profile();self.authority._assert_profile();self.admission._profile()
        self.adapter._profile();self.adapter.release_authority._profile();self.native._profile()
        with self.inputs._lock:self.inputs._now()

    def __call__(self,**_):raise CustodyDenied('NATIVE_MAILBOX_SERVE_ONLY')
    def _peer(self,*_):raise CustodyDenied('NATIVE_MAILBOX_NO_SSL_PATH')

    def serve_stream(self,*,channel,remaining):
        if threading.get_ident()!=self._thread:raise CustodyDenied('NATIVE_MAILBOX_FACTORY_WORKER_REQUIRED')
        owned=False;frame=None
        try:
            self._profile()
            if self._attempted or self._stream_attempted or type(channel) is not NativeTlsHandoff or not callable(remaining):raise ValueError()
            self._stream_attempted=True;owned=True
            started=self._monotonic();wall=self.authority._now()
            info=NativeTlsHandoff.channel_info(channel)
            methods=(channel.channel_info,channel.read_owned,channel.write_owned,channel.close)
            def bounded_remaining():
                self._profile();tick=self._monotonic();now=self.authority._now();left=remaining()
                if (type(tick) is not float or not math.isfinite(tick) or not 0<=tick-started<60
                        or type(now) is not int or not 0<=now-wall<60
                        or type(left) not in (int,float) or not math.isfinite(left) or not 0<left<=60):raise ValueError()
                end=self._monotonic();now=self.authority._now()
                if type(end) is not float or not math.isfinite(end) or not 0<=end-started<60 or not 0<=now-wall<60:raise ValueError()
                return min(left,60-(end-started),60-(now-wall))
            def current():
                bounded_remaining()
                if ((channel.channel_info,channel.read_owned,channel.write_owned,channel.close)!=methods
                        or NativeTlsHandoff.channel_info(channel)!=info
                        or info['spki_digest']!=self.authority._verifier.channel
                        or SignedNativeMailboxAdmission.authorize_current(self.native,channel=channel) is not True
                        or NativeTlsHandoff.channel_info(channel)!=info):raise ValueError()
                bounded_remaining();return True
            current()
            frame=read_public_frame(read_owned=channel.read_owned,current=current)
            current()
            return self.serve_request(channel=channel,request_frame=frame,remaining=bounded_remaining)
        except Exception:raise CustodyDenied('NATIVE_MAILBOX_STREAM_DENIED_OR_UNCERTAIN') from None
        finally:
            if type(frame) is bytearray:frame[:]=b'\0'*len(frame)
            if owned:
                try:self.close()
                finally:
                    try:NativeTlsHandoff.close(channel)
                    except Exception:pass

    def serve_request(self,*,channel,request_frame,remaining):
        # No stream read or authority is performed by the public decoder.
        owned=False
        try:
            self._profile()
            if self._attempted or type(channel) is not NativeTlsHandoff or not callable(remaining):raise ValueError()
            owned=True
            binding=decode_request_frame(request_frame,origin=self.adapter.origin,
                release=self.adapter.release,verifier=self.authority._verifier)
        except Exception:
            if owned:
                self._attempted=True
                try:self.close()
                except Exception:pass
                try:NativeTlsHandoff.close(channel)
                except Exception:pass
            raise CustodyDenied('NATIVE_MAILBOX_PUBLIC_REQUEST_REJECTED') from None
        return self.serve(channel=channel,binding=binding,remaining=remaining)

    def serve(self,*,channel,binding,remaining):
        if threading.get_ident()!=self._thread:raise CustodyDenied('NATIVE_MAILBOX_FACTORY_WORKER_REQUIRED')
        owned=False
        try:
            self._profile()
            if self._attempted or type(channel) is not NativeTlsHandoff or not callable(remaining):raise ValueError()
            self._attempted=True;owned=True
            started=self._monotonic();wall=self.authority._now()
            binding=_binding(binding,self.adapter.origin,self.adapter.release,self.authority._verifier)
            inner=self.adapter.request_binding(binding)
            info=NativeTlsHandoff.channel_info(channel)
            methods=(channel.channel_info,channel.read_owned,channel.write_owned,channel.close)
            def budget():
                self._profile();tick=self._monotonic();now=self.authority._now();left=remaining()
                if (type(tick) is not float or not math.isfinite(tick) or not 0<=tick-started<60
                        or type(now) is not int or not 0<=now-wall<60
                        or type(left) not in (int,float) or not math.isfinite(left) or not 0<left<=60):raise ValueError()
                end=self._monotonic();now=self.authority._now()
                if type(end) is not float or not math.isfinite(end) or not 0<=end-started<60 or not 0<=now-wall<60:raise ValueError()
                return True
            def current():
                budget()
                if ((channel.channel_info,channel.read_owned,channel.write_owned,channel.close)!=methods
                        or NativeTlsHandoff.channel_info(channel)!=info
                        or info['spki_digest']!=self.authority._verifier.channel
                        or SignedNativeMailboxAdmission.authorize_current(self.native,channel=channel) is not True):raise ValueError()
                if self._active is not None:
                    root,receiver=self._active
                    if self.plans.peers.is_current(info['peer_digest'],dict(root._operation['scope']['subject']),self.authority._now()) is not True:raise ValueError()
                    if receiver is None or not receiver._attempted:root._current()
                    else:receiver._current()
                if NativeTlsHandoff.channel_info(channel)!=info:raise ValueError()
                budget()
            current()
            root=self.plans.claim(connection=channel,binding=binding,authority=self.authority,
                admission=self.admission,native_admission=self.native)
            self._active=(root,None);current()
            if root._plan['request']['credential_ref']!=self.route.credential_ref:raise ValueError()
            composition=ProtectedTitanMailComposition(route=self.route,records=self.admission.records,
                registry_journal=self.admission.registry,quota_journal=self.quota,authority=root,
                private_egress=self.egress,clock=self.clock,daily_application_budget=self.budget,max_parallel_sends=self.parallel)
            receiver=ProtectedNativeMailboxReceiver(authority=root,inputs=self.inputs,admission=self.native,
                peer_authority=self.plans.peers,origin=self.adapter.origin,release_digest=self.adapter.release,deadline_check=budget)
            self._active=(root,receiver);current();issued=self.authority._now()
            token=deepcopy(self.authority._collector.collect(binding=deepcopy(inner),issued_at=issued,now=issued))
            current();verified=self.adapter.verify(token,binding,now=self.authority._now(),issued_at=issued);current()
            if verified['binding_digest']!=digest(binding):raise ValueError()
            data=canonical(dict(protocol='imortal-mailbox-attestation-response-v1',token=token))
            if not 0<len(data)<=4*1024*1024+1024:raise ValueError()
            wire=struct.pack('!I',len(data))+data
            for offset in range(0,len(wire),65536):
                current();chunk=bytearray(wire[offset:offset+65536]);size=len(chunk)
                try:
                    if NativeTlsHandoff.write_owned(channel,chunk)!=size:raise ValueError()
                finally:chunk[:]=b'\0'*len(chunk)
                current()
            receiver.receive(channel=channel,binding=binding);current()
            result=receiver.complete(composition=composition);current()
            return result  # Internal result only, never a new wire response.
        except Exception:raise CustodyDenied('NATIVE_MAILBOX_FACTORY_DENIED_OR_UNCERTAIN') from None
        finally:
            if owned:
                try:self.close()
                finally:
                    try:NativeTlsHandoff.close(channel)
                    except Exception:pass

    def close(self):
        if threading.get_ident()!=self._thread:raise CustodyDenied('NATIVE_MAILBOX_FACTORY_WORKER_REQUIRED')
        if self._closed:return
        active=self._active;self._active=None;self._closed=True
        if active is not None:
            root,receiver=active
            failed=False
            try:
                if receiver is not None:ProtectedNativeMailboxReceiver.close(receiver)
            except Exception:failed=True
            try:root.abort()
            except Exception:failed=True
            if failed:raise CustodyDenied('NATIVE_MAILBOX_FACTORY_CLEANUP_UNCERTAIN') from None
