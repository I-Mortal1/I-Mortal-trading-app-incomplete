"""Verify public admission bindings with synthetic native and issuer ports."""

import unittest
from unittest.mock import patch

from imortal_custody.common import CustodyDenied
from imortal_custody.native_tls_handoff import NativeTlsHandoff
from imortal_custody.root_receipt import RootReceiptVerifier
from imortal_custody.zksync_v3_native_admission import ZksyncV3NativeReviewAdmission
from imortal_custody.zksync_v3_quote_authority_protocol import (
    ZksyncV3NativeReceiptTransport, encode_review_authority_frame,
)
from imortal_custody.common import canonical, strict_json


class NativeAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.channel = object.__new__(NativeTlsHandoff)
        self.info = {'info_digest': '1' * 64}
        self.now = 100
        self.tick = 20.0
        self.lookups = []
        self.verifier = RootReceiptVerifier(
            bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),
            is_current=lambda *_: self.fail('currentness called for invalid signature'),
        )
        self.enterContext(patch.object(NativeTlsHandoff, 'channel_info', side_effect=lambda _: dict(self.info)))
        self.enterContext(patch('imortal_custody.zksync_v3_native_admission.monotonic', side_effect=lambda: self.tick))

    def admission(self, fetch):
        return ZksyncV3NativeReviewAdmission(
            channel=self.channel, channel_binding='2' * 64, verifier=self.verifier,
            fetch_receipt=fetch, clock=lambda: self.now, minimum_revision=4,
        )

    def fetch(self, expected, *, deadline=35.0):
        self.assertEqual(deadline, 35.0)
        self.lookups.append(dict(expected))
        return {'payload': {**expected, 'committed_at': self.now, 'expires_at': self.now + 10,
                            'grant_revision': 4}, 'signature': 'A' * 86}

    def verified_payload(self, receipt, expected, **_):
        self.assertEqual(receipt['payload']['nonce'], expected['nonce'])
        self.assertEqual(expected['channel_info_digest'], self.info['info_digest'])
        self.assertEqual(expected['channel_binding'], '2' * 64)
        self.assertEqual(expected['access_digest'], '3' * 64)
        return receipt['payload']

    def test_exact_receipt_scope_changes_nonce_on_every_check(self):
        with patch.object(self.verifier, 'verify', side_effect=self.verified_payload):
            admission = self.admission(self.fetch)
            self.assertTrue(admission.authorize(self.channel, '3' * 64))
            self.assertTrue(admission.authorize(self.channel, '3' * 64))
        self.assertNotEqual(self.lookups[0]['nonce'], self.lookups[1]['nonce'])

    def test_wrong_channel_denies_before_issuer_and_invalid_signature_denies(self):
        admission = self.admission(self.fetch)
        with self.assertRaises(CustodyDenied):
            admission.authorize(object(), '3' * 64)
        self.assertEqual(self.lookups, [])
        with self.assertRaises(CustodyDenied):
            admission.authorize(self.channel, '3' * 64)
        self.assertEqual(len(self.lookups), 1)

    def test_rejects_stale_scope_revision_expiry_and_access_digest(self):
        for field, value in (('nonce', '4' * 64), ('access_digest', '4' * 64),
                             ('grant_revision', 3), ('expires_at', 116), ('expires_at', 100)):
            with self.subTest(field=field, value=value):
                with patch.object(self.verifier, 'verify', side_effect=lambda receipt, *_args, **_kw: {
                    **receipt['payload'], field: value,
                }):
                    with self.assertRaises(CustodyDenied):
                        self.admission(self.fetch).authorize(self.channel, '3' * 64)

    def test_rejects_channel_metadata_change_during_verification(self):
        def verify(receipt, *_args, **_kw):
            self.info['info_digest'] = '8' * 64
            return receipt['payload']

        with patch.object(self.verifier, 'verify', side_effect=verify):
            with self.assertRaises(CustodyDenied):
                self.admission(self.fetch).authorize(self.channel, '3' * 64)

    def test_bad_issuer_envelopes_deny_before_signature_verification(self):
        for change in (
            lambda reply: {**reply, 'extra': None},
            lambda reply: {**reply, 'signature': 'A' * 4096},
            lambda reply: {**reply, 'payload': {**reply['payload'], 'extra': None}},
            lambda reply: {**reply, 'payload': {**reply['payload'], 'committed_at': False}},
            lambda reply: {**reply, 'payload': {**reply['payload'], 'expires_at': 116}},
        ):
            with patch.object(self.verifier, 'verify') as verify:
                with self.assertRaises(CustodyDenied):
                    self.admission(lambda expected, **kw: change(self.fetch(expected, **kw))).authorize(
                        self.channel, '3' * 64,
                    )
                verify.assert_not_called()

    def test_old_issuer_reply_is_rejected_before_signature_verification(self):
        saved = []

        def replay(expected, **kw):
            if not saved:
                saved.append(self.fetch(expected, **kw))
            return saved[0]

        with patch.object(self.verifier, 'verify', side_effect=self.verified_payload) as verify:
            admission = self.admission(replay)
            self.assertTrue(admission.authorize(self.channel, '3' * 64))
            with self.assertRaises(CustodyDenied):
                admission.authorize(self.channel, '3' * 64)
            verify.assert_called_once()

    def test_elapsed_timeout_and_rollback_deny_before_signature_with_fixed_wall_clock(self):
        for tick in (35.0, 19.0, float('nan')):
            self.tick = 20.0

            def late_fetch(expected, **kw):
                reply = self.fetch(expected, **kw)
                self.tick = tick
                return reply

            with patch.object(self.verifier, 'verify') as verify:
                with self.assertRaises(CustodyDenied):
                    self.admission(late_fetch).authorize(self.channel, '3' * 64)
                verify.assert_not_called()

    def test_successful_signature_after_elapsed_timeout_does_not_authorize(self):
        def late_verify(receipt, *_args, **_kw):
            self.tick = 35.0
            return receipt['payload']

        with patch.object(self.verifier, 'verify', side_effect=late_verify) as verify:
            with self.assertRaises(CustodyDenied):
                self.admission(self.fetch).authorize(self.channel, '3' * 64)
            verify.assert_called_once()

    def test_receipt_transport_uses_same_deadline_for_write_and_fragmented_reads(self):
        issuer = object.__new__(NativeTlsHandoff)
        transport = ZksyncV3NativeReceiptTransport(channel=issuer, info_digest='9' * 64)
        queued = bytearray()

        def write(peer, frame, *, deadline):
            self.assertIs(peer, issuer)
            self.assertEqual(deadline, 35.0)
            self.assertEqual(int.from_bytes(frame[:4], 'big'), len(frame) - 4)
            queued.extend(encode_review_authority_frame(canonical(self.fetch(strict_json(frame[4:])))))
            frame[:] = b'\0' * len(frame)
            return len(frame)

        def read(peer, size, *, deadline):
            self.assertIs(peer, issuer)
            self.assertEqual(deadline, 35.0)
            chunk = queued[:min(size, 17)]
            del queued[:len(chunk)]
            return chunk

        with (patch.object(NativeTlsHandoff, 'channel_info', side_effect=lambda peer: {
                  'info_digest': '9' * 64 if peer is issuer else self.info['info_digest'],
              }),
              patch.object(NativeTlsHandoff, 'read_owned', side_effect=read),
              patch.object(NativeTlsHandoff, 'write_owned', side_effect=write),
              patch.object(self.verifier, 'verify', side_effect=self.verified_payload)):
            self.assertTrue(self.admission(transport.fetch_receipt).authorize(self.channel, '3' * 64))
        self.assertEqual(queued, b'')
