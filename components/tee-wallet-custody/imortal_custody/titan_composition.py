"""Explicit mail-service assembly inside an approved measured host only.

No credentials, listeners, accepting policy defaults or deployment are supplied.
"""
import threading
from .common import CustodyDenied
from .journal import AuthorizationJournal
from .private_records import PrivateRecordCodec
from .record_cipher import AttestedRecordCipher
from .anchored_records import AnchoredPrivateRecordRepository
from .titan_enrollment import ProtectedTitanMailboxRegistry
from .titan_credentials import ProtectedTitanCredentials
from .titan_quota import ProtectedTitanSendQuota
from .titan_email import TitanMailRoute, ProtectedTitanVerificationDelivery
from .titan_authority import ProtectedTitanRootAuthorization
from .titan_inputs import ProtectedTitanMailboxInputs


class ProtectedTitanMailSendAttempt:
    """Request-owned one-attempt wrapper; SMTP acceptance is not inbox delivery."""
    def __init__(self,*,provider,authority):
        if type(provider) is not ProtectedTitanVerificationDelivery or type(authority) is not ProtectedTitanRootAuthorization:
            raise CustodyDenied('PROTECTED_MAIL_SEND_CONTEXT_REQUIRED')
        self._provider,self._authority=provider,authority
        self._pins=(provider,provider.send,authority,authority._current,authority.finish,authority.abort)
        self._lock=threading.Lock();self._attempted=False

    def send(self,**request):
        with self._lock:
            if self._attempted:raise CustodyDenied('MAIL_SEND_ALREADY_ATTEMPTED_DO_NOT_RETRY')
            self._attempted=True
        try:
            parent=request.get('authorize')
            def current():
                if (self._provider is not self._pins[0] or self._provider.send!=self._pins[1]
                        or self._authority is not self._pins[2]
                        or (self._authority._current,self._authority.finish,self._authority.abort)!=self._pins[3:]
                        or self._authority._plan['action']!='release' or not callable(parent)):raise ValueError()
                self._authority._current()
                if parent() is False:raise ValueError()
                self._authority._current()
                return True
            current()
            if self._provider.send(**{**request,'authorize':current}) is not True:raise ValueError()
            # Completion can fail after SMTP acceptance. Such an outcome must
            # remain uncertain and never produce a success or automatic retry.
            self._pins[4]()
            return True
        except Exception:
            try:self._pins[5]()
            except Exception:pass
            raise CustodyDenied('MAIL_SEND_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None


class ProtectedTitanMailComposition:
    def __init__(self, *, route, records, registry_journal, quota_journal, authority,
                 private_egress, clock, daily_application_budget, max_parallel_sends):
        try:
            if (type(route) is not TitanMailRoute or type(authority) is not ProtectedTitanRootAuthorization
                    or type(records) is not AnchoredPrivateRecordRepository
                    or type(records.codec) is not PrivateRecordCodec
                    or type(records.codec.cipher) is not AttestedRecordCipher
                    or records.codec.authorizer is None or records.codec.cipher.release is None):
                raise ValueError()
            admission=authority._admission
            admission._profile()
            if (admission.records is not records or admission.registry is not registry_journal
                    or admission.root is not authority._authority.journal):raise ValueError()
            journals = (records.journal, registry_journal, quota_journal, authority._authority.journal, admission.journal)
            if (any(type(j) is not AuthorizationJournal or j.db is None for j in journals)
                    or len({j.stream for j in journals}) != 5
                    or len({str(j.path.resolve()) for j in journals}) != 5): raise ValueError()
            registry = ProtectedTitanMailboxRegistry(journal=registry_journal,
                                                    records=records, authority=authority)
            credentials = ProtectedTitanCredentials(records=records, registry=registry)
            quota = ProtectedTitanSendQuota(journal=quota_journal, credential_ref=route.credential_ref,
                                           daily_application_budget=daily_application_budget, clock=clock)
            delivery = ProtectedTitanVerificationDelivery(route=route, credentials=credentials,
                private_egress=private_egress, quota=quota, clock=clock,
                max_parallel_sends=max_parallel_sends)
            self.registry, self.delivery = registry, ProtectedTitanMailSendAttempt(provider=delivery,authority=authority)
            self._authority=authority
        except Exception:
            raise CustodyDenied('PROTECTED_TITAN_MAIL_COMPOSITION_REQUIRED') from None

    def enroll(self,*,credential_ref,scope,password,authorize):
        """Return success only after completed-root admission, never raw binding."""
        try:
            result=self.registry.enroll(credential_ref=credential_ref,scope=scope,
                                        password=password,authorize=authorize)
            self._authority.finish()
            return {**result,'enrollment_admitted':True}
        except Exception:
            self._authority.abort()
            raise CustodyDenied('MAIL_ENROLLMENT_DENIED_OR_UNCERTAIN') from None
        finally:
            if type(password) is bytearray:password[:]=b'\0'*len(password)

    def reconcile(self,commit):
        return self._authority.reconcile(commit)

    def enroll_input(self,*,inputs,reference,authorize):
        """Consume an internal input handle; never accept a public app handle."""
        password=None
        try:
            if type(inputs) is not ProtectedTitanMailboxInputs:raise ValueError()
            password=inputs.consume(authority=self._authority,reference=reference)
            return self.enroll(credential_ref=self._authority._plan['request']['credential_ref'],
                scope=self._authority._scope,password=password,authorize=authorize)
        except Exception:
            self._authority.abort()
            raise CustodyDenied('PROTECTED_MAIL_INPUT_ENROLLMENT_DENIED_OR_UNCERTAIN') from None
        finally:
            if type(password) is bytearray:password[:]=b'\0'*len(password)
