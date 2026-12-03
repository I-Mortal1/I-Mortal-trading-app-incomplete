"""Quote-only API credential release inside the approved protected workload.

No enrollment, network or wallet signing. No browser-visible credential API.
A production registry must independently verify current measured workload/policy.
"""
import base64
from copy import deepcopy
from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, hex_digest
from .private_records import RecordScope

ORIGIN = 'https://trade-api.gateway.uniswap.org'
PURPOSE = 'uniswap-indicative-quotes'


class ProtectedUniswapQuoteCredentials:
    def __init__(self, *, records, registry):
        try:
            if (not isinstance(records, AnchoredPrivateRecordRepository)
                    or not callable(getattr(registry, 'binding_for_quote_credential', None))
                    or not callable(getattr(registry, 'quote_credential_is_current', None))):
                raise ValueError()
            self.records, self.registry = records, registry
            self._objects = (records, registry)
            self._methods = (records.read, registry.binding_for_quote_credential,
                             registry.quote_credential_is_current)
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_CREDENTIAL_PROVIDER_REQUIRED') from None

    def _profile(self):
        if (self.records is not self._objects[0] or self.registry is not self._objects[1]
                or (self.records.read, self.registry.binding_for_quote_credential,
                    self.registry.quote_credential_is_current) != self._methods):
            raise ValueError()

    def release_quote_api_key(self, *, credential_ref, origin, purpose, authorize):
        key = None
        try:
            hex_digest(credential_ref)
            if origin != ORIGIN or purpose != PURPOSE or not callable(authorize):
                raise ValueError()
            request = dict(credential_ref=credential_ref, origin=origin, purpose=purpose)

            def current():
                self._profile()
                if authorize() is not True:
                    raise ValueError()
                self._profile()
                if self.registry.quote_credential_is_current(deepcopy(request)) is not True:
                    raise ValueError()
                self._profile()
                if authorize() is not True:
                    raise ValueError()
                self._profile()

            current()
            scope = self.registry.binding_for_quote_credential(deepcopy(request))
            if type(scope) is not RecordScope or type(scope.purpose) is not str or scope.purpose != 'connection':
                raise ValueError()
            scope.validate()
            current()
            value = self.records.read(scope)
            current()
            if (type(value) is not dict or set(value) != {
                    'protocol', 'credential_ref', 'origin', 'purpose', 'api_key_b64'}
                    or value['protocol'] != 'imortal-uniswap-quote-credential-v1'
                    or any(value[k] != v for k, v in request.items())
                    or type(value['api_key_b64']) is not str
                    or not 4 <= len(value['api_key_b64']) <= 5464):
                raise ValueError()
            key = bytearray(base64.b64decode(value['api_key_b64'], validate=True))
            if not 1 <= len(key) <= 4096 or any(c < 33 or c > 126 for c in key):
                raise ValueError()
            current()
            if self.registry.binding_for_quote_credential(deepcopy(request)) != scope:
                raise ValueError()
            current()
            result = key
            key = None
            return result
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_CREDENTIAL_RELEASE_DENIED') from None
        finally:
            if key is not None:
                key[:] = b'\0' * len(key)
