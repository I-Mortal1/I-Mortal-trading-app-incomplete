"""One-request protected mailbox assembly; no bootstrap, login or deployment.

Construct on the owning worker from independently approved dependencies. Client
fields cannot create an operator plan, choose a scope or replace an authority.
Caller retains journal/service lifetimes. This factory owns only its claimed
root and receiver; both are closed even when downstream construction fails.
"""
from contextlib import contextmanager
from pathlib import PosixPath,WindowsPath
from types import MethodType
import hashlib
import ssl
import threading
from .common import CustodyDenied, digest, hex_digest, snapshot_public_json
from .journal import AuthorizationJournal
from .anchored_records import AnchoredPrivateRecordRepository
from .registration_tee import RegistrationTeeAuthority
from .google_snp_channel import GoogleSnpChannelVerifier
from .release_status import SignedChannelReleaseAuthority
from .titan_admission import ProtectedTitanMailboxAdmission
from .titan_composition import ProtectedTitanMailComposition
from .titan_email import TitanMailRoute
from .titan_inputs import ProtectedTitanMailboxInputs
from .mailbox_plans import ProtectedMailboxOperatorPlans
from .mailbox_receiver import ProtectedMailboxInputReceiver
from .mailbox_listener import ProtectedMailboxListenerRequest


def _mailbox_tls_context(context):
    if(type(context) is not ssl.SSLContext or context.protocol!=ssl.PROTOCOL_TLS_SERVER
            or context.verify_mode!=ssl.CERT_REQUIRED or context.minimum_version<ssl.TLSVersion.TLSv1_3
            or context.keylog_filename is not None):raise ValueError()


class ProtectedMailboxRequestFactory:
    def __init__(self, *, context, plans, authority, admission, inputs, channel_adapter,
                 route, quota_journal, private_egress, clock, daily_application_budget, max_parallel_sends):
        try:
            _mailbox_tls_context(context)
            if (type(context) is not ssl.SSLContext or context.protocol != ssl.PROTOCOL_TLS_SERVER
                    or context.verify_mode != ssl.CERT_REQUIRED or context.minimum_version < ssl.TLSVersion.TLSv1_3
                    or type(plans) is not ProtectedMailboxOperatorPlans
                    or type(authority) is not RegistrationTeeAuthority or authority._operation is not None
                    or type(admission) is not ProtectedTitanMailboxAdmission
                    or type(inputs) is not ProtectedTitanMailboxInputs
                    or type(channel_adapter) is not GoogleSnpChannelVerifier
                    or type(channel_adapter.release_authority) is not SignedChannelReleaseAuthority
                    or type(route) is not TitanMailRoute or not callable(clock)
                    or not callable(getattr(private_egress,'authorize_mail',None))
                    or type(daily_application_budget) is not int or not 1 <= daily_application_budget <= 500
                    or type(max_parallel_sends) is not int or not 1 <= max_parallel_sends <= 4):raise ValueError()
            self.context,self.plans,self.authority,self.admission = context,plans,authority,admission
            self.inputs,self.adapter,self.route = inputs,channel_adapter,route
            self.quota,self.egress,self.clock = quota_journal,private_egress,clock
            self.budget,self.parallel = daily_application_budget,max_parallel_sends
            self._thread,self._attempted = threading.get_ident(),False
            self._active = None
            self._objects = self._identities();self._methods = self._bound_methods()
            self._pin = self._values()
            self._profile()
        except Exception:raise CustodyDenied('PROTECTED_MAIL_REQUEST_FACTORY_REQUIRED') from None

    def _journals(self):
        a = self.admission
        return (self.plans.journal,self.authority.journal,a.records.journal,a.registry,a.journal,self.quota)

    def _identities(self):
        return (self.context,self.plans,self.authority,self.admission,self.inputs,self.adapter,
            self.route,self.quota,self.egress,self.clock,self.plans.peers,self.admission.records,
            self.inputs._lock,*ProtectedMailboxRequestFactory._journals(self),
            *(j.anchor for j in ProtectedMailboxRequestFactory._journals(self)))

    def _bound_methods(self):
        return (self.plans.claim,self.authority._assert_profile,self.admission._profile,
            self.adapter.request_binding,self.adapter.verify,self.adapter.release_authority.verify_current,
            self.inputs.stage,self.inputs.consume,self.inputs.discard,self.egress.authorize_mail,
            self.plans._profile,self.adapter._profile,self.adapter.release_authority._profile,self.inputs._now,
            *(m for j in ProtectedMailboxRequestFactory._journals(self)
              for m in (j.current,j._current,j._append,j.anchor.read,j.anchor.compare_and_swap)))

    def _values(self):
        journals=ProtectedMailboxRequestFactory._journals(self)
        if(type(self.route) is not TitanMailRoute or any(type(j) is not AuthorizationJournal
                or type(j.path) not in (PosixPath,WindowsPath)for j in journals)):raise ValueError()
        route={name:getattr(self.route,name)for name in ('sender','peer_ip','certificate_sha256','policy_digest','credential_ref')}
        return digest(snapshot_public_json(dict(route=route,budget=self.budget,parallel=self.parallel,
            plan_profile=self.plans._pin,origin=self.adapter.origin,release=self.adapter.release,
            journals=[dict(stream=j.stream,path=str(j.path)) for j in journals])))

    def _profile(self):
        _mailbox_tls_context(self.context)
        objects,methods,pin=self._objects,self._methods,self._pin
        def same(a,b):
            return a is b or(type(a) is MethodType and type(b) is MethodType
                and a.__self__ is b.__self__ and a.__func__ is b.__func__)
        if(type(objects) is not tuple or len(objects)!=25 or type(methods) is not tuple
                or len(methods)!=44 or type(pin) is not str):raise ValueError()
        def local():
            _mailbox_tls_context(self.context)
            if(type(self._thread) is not int or threading.get_ident()!=self._thread
                    or self._objects is not objects or self._methods is not methods or self._pin is not pin
                    or type(self.plans) is not ProtectedMailboxOperatorPlans
                    or type(self.authority) is not RegistrationTeeAuthority
                    or type(self.admission) is not ProtectedTitanMailboxAdmission
                    or type(self.admission.records) is not AnchoredPrivateRecordRepository
                    or type(self.inputs) is not ProtectedTitanMailboxInputs
                    or type(self.adapter) is not GoogleSnpChannelVerifier
                    or type(self.adapter.release_authority) is not SignedChannelReleaseAuthority):raise ValueError()
            journals=ProtectedMailboxRequestFactory._journals(self)
            if(any(type(j) is not AuthorizationJournal or j.db is None for j in journals)
                    or any(a is not b for a,b in zip(ProtectedMailboxRequestFactory._identities(self),objects))
                    or not all(same(a,b)for a,b in zip(ProtectedMailboxRequestFactory._bound_methods(self),methods))
                    or ProtectedMailboxRequestFactory._values(self)!=pin
                    or len({j.stream for j in journals})!=6 or len({str(j.path.resolve())for j in journals})!=6
                    or self.plans.root is not self.authority.journal or self.admission.root is not self.authority.journal
                    or self.adapter.verifier is not self.authority._verifier
                    or snapshot_public_json(self.plans.binding)!=snapshot_public_json(dict(
                        protocol='imortal-attested-channel-v1',origin=self.adapter.origin,policy_digest=self.adapter.verifier.policy,
                        workload_digest=self.adapter.verifier.image,release_digest=self.adapter.release,
                        channel_spki_digest=self.adapter.verifier.channel))):raise ValueError()
        local()
        for check in (methods[10],methods[1],methods[2],methods[11],methods[12]):
            check();local()
        with self.inputs._lock:
            local();methods[13]();local()

    def _peer(self, connection, supplied):
        self._profile();hex_digest(supplied)
        if (type(connection) is not ssl.SSLSocket or connection.context is not self.context
                or not connection.server_side or connection.version() != 'TLSv1.3'):raise ValueError()
        cert = connection.getpeercert(binary_form=True)
        if type(cert) is not bytes or not cert or hashlib.sha256(cert).hexdigest() != supplied:raise ValueError()

    @contextmanager
    def __call__(self, *, connection, peer_certificate_sha256, binding):
        root = receiver = None
        owned = False
        try:
            self._profile()
            if self._attempted:raise ValueError()
            self._attempted = True
            owned = True
            binding = snapshot_public_json(binding)
            self._peer(connection,peer_certificate_sha256)
            self.adapter.request_binding(binding)  # Structural/pin checks before any durable claim.
            root = self.plans.claim(connection=connection,binding=binding,authority=self.authority,admission=self.admission)
            self._active = (root,None)
            self._profile();self._peer(connection,peer_certificate_sha256)
            if root._plan['request']['credential_ref'] != self.route.credential_ref:raise ValueError()
            composition = ProtectedTitanMailComposition(route=self.route,records=self.admission.records,
                registry_journal=self.admission.registry,quota_journal=self.quota,authority=root,
                private_egress=self.egress,clock=self.clock,daily_application_budget=self.budget,max_parallel_sends=self.parallel)
            receiver = ProtectedMailboxInputReceiver(context=self.context,authority=root,inputs=self.inputs,
                peer_authority=self.plans.peers,origin=self.adapter.origin,release_digest=self.adapter.release)
            self._active = (root,receiver)
            receiver._peer = peer_certificate_sha256
            receiver._current();self._profile();self._peer(connection,peer_certificate_sha256)
            request = ProtectedMailboxListenerRequest(receiver=receiver,composition=composition,channel_adapter=self.adapter)
            yield request
        except Exception:
            raise CustodyDenied('PROTECTED_MAIL_REQUEST_ASSEMBLY_DENIED_OR_UNCERTAIN') from None
        finally:
            # No owned root/input survives failed construction or caller failure.
            # Caller-owned journals, shared input store and trust services stay open.
            if owned:self.close()

    def close(self):
        if threading.get_ident() != self._thread:
            raise CustodyDenied('MAIL_FACTORY_WORKER_THREAD_REQUIRED')
        active = self._active
        self._active = None
        if active is not None:
            root,receiver = active
            try:
                if receiver is not None:ProtectedMailboxInputReceiver.close(receiver)
            finally:root.abort()
