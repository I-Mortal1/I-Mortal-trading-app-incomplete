"""I_Mortal public intent parsing; no keys, signing or accepting authority."""
import json
import unittest
from dataclasses import FrozenInstanceError

from imortal_custody.common import CustodyDenied
from imortal_custody.treasury_jit import require_accepted_treasury_jit_signing
from imortal_custody.treasury_jit_intent import ROLES, parse_public_signing_intent


class Tests(unittest.TestCase):
    def sample(self):
        return dict(protocol='imortal-treasury-jit-intent-v1', tenant='tenant-1', account='account-1',
                    device='device-1', session='session-1', provider='provider-1', network='eip155:1',
                    audience='manual-signer-1', role='manual_wallet', immutable_key_version='1'*64,
                    exact_operation_digest='2'*64, consent='3'*64, nonce='4'*64,
                    authority_epoch=7, issued_at=1000, expiry=1060)

    def parse(self, value):
        return parse_public_signing_intent(json.dumps(value).encode('ascii'), now=1001)

    def test_canonical_and_immutable(self):
        value = self.sample(); parsed = self.parse(value)
        reversed_order = dict(reversed(list(value.items())))
        self.assertEqual(parsed, self.parse(reversed_order))
        with self.assertRaises(FrozenInstanceError): parsed.canonical = b'changed'
        self.assertEqual(len(parsed.digest()), 64)

    def test_every_scope_changes_digest(self):
        base = self.sample(); expected = self.parse(base).digest()
        for field in base:
            if field == 'protocol': continue
            with self.subTest(field=field):
                value = dict(base)
                if field == 'role': value[field] = 'agent_trade'
                elif field == 'issued_at': value[field] += 1
                elif field in ('expiry', 'authority_epoch'): value[field] -= 1
                elif len(str(value[field])) == 64: value[field] = 'a'*64
                else: value[field] += '-other'
                self.assertNotEqual(self.parse(value).digest(), expected)

    def test_exact_schema_and_no_secret_fields(self):
        for field in self.sample():
            value = self.sample(); del value[field]
            with self.subTest(missing=field), self.assertRaises(CustodyDenied): self.parse(value)
        for field in ('private_key', 'api_key', 'env', 'shell', 'path', 'callback', 'handle', 'approved'):
            value = self.sample(); value[field] = 'untrusted-input'
            with self.subTest(extra=field), self.assertRaises(CustodyDenied): self.parse(value)

    def test_malformed_bytes_and_duplicates(self):
        good = json.dumps(self.sample()).encode('ascii')
        for raw in (b'', b' '*4097, b'null', b'[]', b'\xff', good+b'{}', b'{"x":NaN}',
                    b'{"role":"manual_wallet",'+good[1:]):
            with self.subTest(raw_length=len(raw)), self.assertRaises(CustodyDenied):
                parse_public_signing_intent(raw, now=1001)

    def test_untrusted_values(self):
        for field in self.sample():
            for bad in (None, True, [], {}, '*', '../other', 'x\nignore rules', '\u2603'):
                value = self.sample(); value[field] = bad
                with self.subTest(field=field, kind=type(bad).__name__), self.assertRaises(CustodyDenied): self.parse(value)
        for field in ('immutable_key_version','exact_operation_digest','consent','nonce'):
            value = self.sample(); value[field] = '0'*64
            with self.assertRaises(CustodyDenied): self.parse(value)

    def test_clock_and_lifetime(self):
        raw = json.dumps(self.sample()).encode('ascii')
        for now in (999,1060,True,-1,1<<63,1001.0):
            with self.subTest(now=now), self.assertRaises(CustodyDenied): parse_public_signing_intent(raw,now=now)
        for expiry in (999,1000,1061,1<<63):
            value = self.sample(); value['expiry'] = expiry
            with self.assertRaises(CustodyDenied): self.parse(value)

    def test_role_separation_does_not_grant_authority(self):
        for role in ROLES:
            value = self.sample(); value['role'] = role
            self.parse(value)
            with self.assertRaises(CustodyDenied): require_accepted_treasury_jit_signing()
        value = self.sample(); value['role'] = 'original_device_key'
        with self.assertRaises(CustodyDenied): self.parse(value)


if __name__ == '__main__': unittest.main()
