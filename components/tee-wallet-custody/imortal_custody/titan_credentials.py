"""Mailbox-only release from independently anchored encrypted DATA records.

Not an enrollment endpoint. The registry must independently authorize the current
credential revision and attested workload. Never construct from browser settings.
"""
import base64
from copy import deepcopy
from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, hex_digest
from .private_records import RecordScope
from .titan_email import HOST, PORT, NO_REPLY


class ProtectedTitanCredentials:
    def __init__(self, *, records, registry):
        try:
            if (not isinstance(records, AnchoredPrivateRecordRepository)
                    or not callable(getattr(registry, 'binding_for_mailbox', None))
                    or not callable(getattr(registry, 'mailbox_is_current', None))):
                raise ValueError()
            self.records, self.registry = records, registry
            self._objects = (records, registry)
            self._methods = (records.read, registry.binding_for_mailbox, registry.mailbox_is_current)
        except Exception:
            raise CustodyDenied('PROTECTED_MAILBOX_CREDENTIAL_PROVIDER_REQUIRED') from None

    def _profile(self):
        if (self.records is not self._objects[0] or self.registry is not self._objects[1]
                or (self.records.read, self.registry.binding_for_mailbox,
                    self.registry.mailbox_is_current) != self._methods):
            raise ValueError()

    def release_smtp_password(self, *, credential_ref, host, port, sender, purpose, authorize):
        password = None
        try:
            hex_digest(credential_ref)
            if (host != HOST or type(port) is not int or port != PORT or sender != NO_REPLY
                    or purpose != 'verification-mailbox' or not callable(authorize)):
                raise ValueError()
            request = dict(credential_ref=credential_ref, host=host, port=port,
                           sender=sender, purpose=purpose)
            def current():
                self._profile()
                if authorize() is False: raise ValueError()
                self._profile()
                if self.registry.mailbox_is_current(deepcopy(request)) is not True: raise ValueError()
                self._profile()
                if authorize() is False: raise ValueError()
                self._profile()
            current()
            scope = self.registry.binding_for_mailbox(deepcopy(request))
            if type(scope) is not RecordScope or type(scope.purpose) is not str or scope.purpose != 'connection': raise ValueError()
            scope.validate(); current()
            value = self.records.read(scope); current()
            if (type(value) is not dict or set(value) != {'protocol', 'credential_ref', 'host',
                    'port', 'sender', 'purpose', 'password_b64'}
                    or value['protocol'] != 'imortal-titan-mailbox-credential-v1'
                    or any(value[k] != v for k, v in request.items())
                    or type(value['port']) is not int
                    or type(value['password_b64']) is not str
                    or not 4 <= len(value['password_b64']) <= 684):
                raise ValueError()
            password = bytearray(base64.b64decode(value['password_b64'], validate=True))
            if not 1 <= len(password) <= 512 or b'\0' in password: raise ValueError()
            current()
            # Re-resolve the exact revision after decrypt/authorization callbacks.
            if self.registry.binding_for_mailbox(deepcopy(request)) != scope: raise ValueError()
            current()
            result = password; password = None
            return result
        except Exception:
            raise CustodyDenied('PROTECTED_MAILBOX_CREDENTIAL_RELEASE_DENIED') from None
        finally:
            if password is not None: password[:] = b'\0' * len(password)

