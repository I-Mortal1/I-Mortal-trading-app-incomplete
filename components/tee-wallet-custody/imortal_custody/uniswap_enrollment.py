"""Stage API-only credentials inside the protected workload; never activate them.

No HTTP/CLI/environment input or accepting authority defaults. A separately
approved input service must authenticate the operator and attest this workload.
The registry must reserve a tenant-scoped, inactive revision independently;
publication for quote use is a separate authority decision after durable storage.
Python/codec immutable copies cannot be reliably zeroized.
"""
import base64
from .anchored_records import AnchoredPrivateRecordRepository
from .common import CustodyDenied, hex_digest, snapshot_public_json
from .private_records import RecordScope, snapshot_record_scope
from .uniswap_credentials import ORIGIN, PURPOSE


def _binding_snapshot(value):
    if (type(value) is not dict or any(type(k) is not str for k in value)
            or set(value)!={'scope','previous_revision','inactive'}
            or type(value['previous_revision']) is not int or value['inactive'] is not True):
        raise CustodyDenied('PLAIN_QUOTE_ENROLLMENT_BINDING_REQUIRED')
    return dict(scope=snapshot_record_scope(value['scope']),previous_revision=value['previous_revision'],inactive=True)


class ProtectedUniswapCredentialStager:
    def __init__(self, *, records, registry):
        try:
            if (not isinstance(records, AnchoredPrivateRecordRepository)
                    or not all(callable(getattr(registry, name, None)) for name in
                               ('quote_enrollment_binding', 'quote_enrollment_is_current'))):
                raise ValueError()
            self.records, self.registry = records, registry
            self._pins = (records, registry, records.save,
                          registry.quote_enrollment_binding, registry.quote_enrollment_is_current)
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_ENROLLMENT_PROVIDERS_REQUIRED') from None

    def stage_quote_api_key(self, *, enrollment_ref, credential_ref, api_key, authorize):
        """Consume/wipe the caller's bytearray, return public storage status only.

        Failure after a write may leave an inactive encrypted revision. Reconcile
        that enrollment through the independent authority; never blindly retry.
        No API in this class publishes or enables the credential.
        """
        owned = None
        try:
            if type(api_key) is not bytearray or not 1 <= len(api_key) <= 4096:
                raise ValueError()
            owned = bytearray(api_key)
            api_key[:] = b'\0' * len(api_key)
            if any(c < 33 or c > 126 for c in owned):
                raise ValueError()
            # Reject recognizable private scalars; API input is never a wallet-key API.
            offset = 2 if owned[:2] == b'0x' else 0
            if len(owned) - offset == 64 and all(owned[i] in b'0123456789abcdefABCDEF'
                                               for i in range(offset, len(owned))):
                raise ValueError()
            hex_digest(enrollment_ref); hex_digest(credential_ref)
            if not callable(authorize):
                raise ValueError()
            request = dict(enrollment_ref=enrollment_ref, credential_ref=credential_ref,
                           origin=ORIGIN, purpose=PURPOSE)

            def current():
                if ((self.records, self.registry, self.records.save,
                     self.registry.quote_enrollment_binding,
                     self.registry.quote_enrollment_is_current) != self._pins):
                    raise ValueError()
                if authorize() is not True:
                    raise ValueError()
                if self.registry.quote_enrollment_is_current(snapshot_public_json(request)) is not True:
                    raise ValueError()
                if authorize() is not True:
                    raise ValueError()
                if ((self.records, self.registry, self.records.save,
                     self.registry.quote_enrollment_binding,
                     self.registry.quote_enrollment_is_current) != self._pins):
                    raise ValueError()

            current()
            binding = _binding_snapshot(self.registry.quote_enrollment_binding(snapshot_public_json(request)))
            if type(binding) is not dict or set(binding) != {'scope', 'previous_revision', 'inactive'}:
                raise ValueError()
            scope, previous = binding['scope'], binding['previous_revision']
            if (type(scope) is not RecordScope or scope.purpose != 'connection'
                    or binding['inactive'] is not True or type(previous) is not int
                    or previous < 0 or scope.revision != previous + 1):
                raise ValueError()
            scope.validate()

            def bound():
                current()
                if _binding_snapshot(self.registry.quote_enrollment_binding(snapshot_public_json(request))) != binding:
                    raise ValueError()
                current()

            bound()
            value = dict(protocol='imortal-uniswap-quote-credential-v1',
                         credential_ref=credential_ref, origin=ORIGIN, purpose=PURPOSE,
                         api_key_b64=base64.b64encode(owned).decode('ascii'))
            bound()
            result = self.records.save(scope, value, previous_revision=previous)
            bound()
            if (type(result) is not dict or set(result) != {'record_ref', 'revision'}
                    or result['record_ref'] != scope.record_ref
                    or type(result['revision']) is not int or result['revision'] != scope.revision):
                raise ValueError()
            return dict(enrollment_ref=enrollment_ref, credential_ref=credential_ref,
                        record_ref=scope.record_ref, revision=scope.revision,
                        staged=True, activated=False)
        except Exception:
            raise CustodyDenied('PROTECTED_QUOTE_ENROLLMENT_DENIED_OR_UNCERTAIN') from None
        finally:
            if type(api_key) is bytearray:
                api_key[:] = b'\0' * len(api_key)
            if owned is not None:
                owned[:] = b'\0' * len(owned)
