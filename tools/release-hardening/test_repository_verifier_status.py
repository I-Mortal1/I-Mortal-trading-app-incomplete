"""I_Mortal public status parsing only; no signature verification or authority."""
from dataclasses import FrozenInstanceError
from pathlib import Path
import unittest

from repository_verifier_status import decode_untrusted_signature_statement as decode


FPR = 'A' * 40
PRIMARY = 'B' * 40
VALID = (f'[GNUPG:] NEWSIG\n[GNUPG:] KEY_CONSIDERED {PRIMARY} 0\n'
         '[GNUPG:] SIG_ID QQ== 2023-11-14 1700000000\n'
         f'[GNUPG:] GOODSIG {FPR[-16:]} Public fixture\n'
         f'[GNUPG:] VALIDSIG {FPR} 2023-11-14 1700000000 0 4 0 1 10 01 {PRIMARY}\n'
         '[GNUPG:] PLAINTEXT 62 0 public.txt\n').encode('ascii')


class StatusTests(unittest.TestCase):
    def denied(self, raw):
        with self.assertRaisesRegex(ValueError, '^REPOSITORY_STATUS_DECODE_DENIED$'):
            decode(raw)

    def test_exact_untrusted_immutable_statement(self):
        result = decode(VALID)
        self.assertEqual(result.signing_fingerprint, FPR)
        self.assertEqual(result.primary_fingerprint, PRIMARY)
        self.assertEqual((result.created_at, result.hash_algorithm), (1700000000, 10))
        self.assertFalse(hasattr(result, 'verified'))
        with self.assertRaises(FrozenInstanceError):
            result.created_at = 0

    def test_three_preserved_public_transcripts(self):
        for index in range(3):
            raw = Path(__file__).with_name(f'public-status-{index}.txt').read_bytes()
            result = decode(raw)
            self.assertEqual((result.public_key_algorithm, result.hash_algorithm, result.signature_class), (1, 10, '01'))

    def test_plaintext_prefix_is_permitted(self):
        lines = VALID.splitlines(keepends=True)
        result = decode(b''.join(lines[-1:] + lines[:-1]))
        self.assertEqual((result.signing_fingerprint, result.created_at), (FPR, 1700000000))

    def test_unrelated_prefix_is_rejected(self):
        self.denied(('[GNUPG:] KEY_CONSIDERED ' + PRIMARY + ' 0\n').encode() + VALID)

    def test_failure_expiry_and_revocation_statuses(self):
        for status in ('BADSIG', 'ERRSIG', 'EXPSIG', 'EXPKEYSIG', 'REVKEYSIG',
                       'NO_PUBKEY', 'FAILURE', 'ERROR', 'KEYEXPIRED', 'SIGEXPIRED'):
            self.denied(VALID + f'[GNUPG:] {status} public\n'.encode('ascii'))

    def test_duplicate_signature_records(self):
        for line in VALID.splitlines(keepends=True):
            if any(line.startswith(b'[GNUPG:] ' + name + b' ') or line == b'[GNUPG:] ' + name + b'\n'
                   for name in (b'NEWSIG', b'GOODSIG', b'VALIDSIG', b'SIG_ID', b'PLAINTEXT')):
                self.denied(VALID + line)

    def test_unknown_and_unframed_records(self):
        for extra in (b'[GNUPG:] UNKNOWN public\n', b'VALIDSIG fake\n', b'\n'):
            self.denied(VALID + extra)

    def test_good_signature_keyid_mismatch(self):
        self.denied(VALID.replace(('GOODSIG ' + FPR[-16:]).encode(), b'GOODSIG CCCCCCCCCCCCCCCC'))

    def test_considered_unrelated_key(self):
        self.denied(VALID.replace(('KEY_CONSIDERED ' + PRIMARY).encode(), ('KEY_CONSIDERED ' + 'C' * 40).encode()))

    def test_date_and_time_structure(self):
        for replacement in (b'01700000000', b'-1', b'9999999999999'):
            self.denied(VALID.replace(b'1700000000', replacement))
        self.denied(VALID.replace(b'2023-11-14', b'2023-11-15'))
        self.denied(VALID.replace(b'1700000000 0 4', b'1700000000 1699999999 4'))

    def test_unsupported_profile_and_reserved_fields(self):
        for old, new in ((b' 0 4 0 1 10 ', b' 0 6 0 1 10 '),
                         (b' 0 4 0 1 10 ', b' 0 4 1 1 10 '),
                         (b' 1 10 01 ', b' 1 10 10 ')):
            self.denied(VALID.replace(old, new))

    def test_complete_and_bounded_transcript(self):
        for raw in (VALID[:-1], b'', b'x' * 32769, VALID + b'\x00\n', VALID.replace(b'Public fixture', b'X' * 2049)):
            self.denied(raw)

    def test_active_inputs_rejected(self):
        class Active(bytes):
            def __len__(self):
                raise AssertionError('hostile hook')
        for raw in (Active(VALID), bytearray(VALID), memoryview(VALID)):
            self.denied(raw)

    def test_signature_order_and_missing_fields(self):
        lines = VALID.splitlines(keepends=True)
        self.denied(b''.join(lines[1:] + lines[:1]))
        self.denied(VALID.replace(lines[3], b''))
        lines[3], lines[4] = lines[4], lines[3]
        self.denied(b''.join(lines))


if __name__ == '__main__':
    unittest.main()
