"""Synthetic quote credentials only; no provider or hardware acceptance."""
import base64
import unittest
from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.common import CustodyDenied
from imortal_custody.private_records import RecordScope
from imortal_custody.uniswap_credentials import ProtectedUniswapQuoteCredentials, ORIGIN, PURPOSE


class Records(AnchoredPrivateRecordRepository):
    def __init__(self, value): self.value = value; self.reads = 0
    def read(self, scope): self.reads += 1; return dict(self.value)


class Registry:
    def __init__(self):
        self.allowed = True
        self.scope = RecordScope('1' * 8 + '-1111-4111-8111-' + '1' * 12,
                                '2' * 8 + '-2222-4222-8222-' + '2' * 12,
                                '3' * 8 + '-3333-4333-8333-' + '3' * 12, 1, 'connection')
    def binding_for_quote_credential(self, request): return self.scope
    def quote_credential_is_current(self, request): return self.allowed


class Tests(unittest.TestCase):
    def setUp(self):
        self.args = dict(credential_ref='a' * 64, origin=ORIGIN, purpose=PURPOSE, authorize=lambda: True)
        value = {k: v for k, v in self.args.items() if k != 'authorize'}
        value.update(protocol='imortal-uniswap-quote-credential-v1',
                     api_key_b64=base64.b64encode(b'synthetic-api-only').decode())
        self.records = Records(value); self.registry = Registry()
        self.provider = ProtectedUniswapQuoteCredentials(records=self.records, registry=self.registry)
    def release(self): return self.provider.release_quote_api_key(**self.args)
    def denied(self):
        with self.assertRaises(CustodyDenied) as caught: self.release()
        self.assertEqual(str(caught.exception), 'PROTECTED_QUOTE_CREDENTIAL_RELEASE_DENIED')
    def test_owned_buffer(self):
        result = self.release()
        self.assertIs(type(result), bytearray)
        self.assertEqual(result, b'synthetic-api-only')
        result[:] = b'\0' * len(result)
    def test_wrong_binding_never_reads(self):
        for field, value in [('credential_ref', 'x'), ('origin', 'https://other.invalid'),
                             ('purpose', 'wallet-signing')]:
            original = self.args[field]; self.args[field] = value
            self.denied(); self.args[field] = original
        self.assertEqual(self.records.reads, 0)
    def test_revoked_before_release(self):
        self.registry.allowed = False; self.denied()
        self.assertEqual(self.records.reads, 0)
    def test_explicit_parent_denial(self):
        self.args['authorize'] = lambda: False; self.denied()
        self.assertEqual(self.records.reads, 0)
    def test_missing_or_truthy_non_boolean_parent_authority_denied(self):
        for result in (None, 0, 1, 'true', [], {}):
            self.args['authorize'] = lambda: result
            self.denied()
        self.assertEqual(self.records.reads, 0)

    def test_record_mismatch_and_extra_material(self):
        self.records.value['origin'] = 'https://other.invalid'; self.denied()
        self.records.value['origin'] = ORIGIN
        self.records.value['private_key'] = 'forbidden'; self.denied()
    def test_invalid_secrets(self):
        for value in ('!!!!', base64.b64encode(b'a\0b').decode(),
                      base64.b64encode(b'a' * 4097).decode()):
            self.records.value['api_key_b64'] = value; self.denied()
    def test_revocation_during_read(self):
        original = self.records.read
        def read(scope):
            result = original(scope); self.registry.allowed = False; return result
        self.records.read = read
        self.provider = ProtectedUniswapQuoteCredentials(records=self.records, registry=self.registry)
        self.denied()
    def test_method_rebinding(self):
        self.registry.quote_credential_is_current = lambda request: True
        self.denied(); self.assertEqual(self.records.reads, 0)
    def test_revision_changed_during_release(self):
        original = self.registry.binding_for_quote_credential
        calls = [0]
        def binding(request):
            calls[0] += 1
            scope = original(request)
            return scope if calls[0] == 1 else RecordScope(scope.tenant_ref, scope.record_ref,
                                                        scope.key_ref, 2, scope.purpose)
        self.registry.binding_for_quote_credential = binding
        self.provider = ProtectedUniswapQuoteCredentials(records=self.records, registry=self.registry)
        self.denied()

    def test_missing_protected_dependencies(self):
        with self.assertRaises(CustodyDenied):
            ProtectedUniswapQuoteCredentials(records=object(), registry=self.registry)
        with self.assertRaises(CustodyDenied):
            ProtectedUniswapQuoteCredentials(records=self.records, registry=object())

    def test_unrelated_record_purpose_denied_without_read(self):
        scope = self.registry.scope
        self.registry.scope = RecordScope(scope.tenant_ref, scope.record_ref,
                                          scope.key_ref, scope.revision, 'wallet')
        self.denied()
        self.assertEqual(self.records.reads, 0)

    def test_provider_exception_traceback_hides_credential_diagnostic(self):
        import traceback
        def broken_read(scope):
            raise RuntimeError('synthetic-credential-diagnostic-sentinel')
        self.records.read = broken_read
        self.provider = ProtectedUniswapQuoteCredentials(records=self.records, registry=self.registry)
        try:
            self.release()
            self.fail('Provider failure accepted')
        except CustodyDenied as error:
            text = ''.join(traceback.format_exception(error))
            self.assertNotIn('synthetic-credential-diagnostic-sentinel', text)
            self.assertEqual(str(error), 'PROTECTED_QUOTE_CREDENTIAL_RELEASE_DENIED')


if __name__ == '__main__': unittest.main()
