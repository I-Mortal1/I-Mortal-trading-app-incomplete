"""Disposable SQLite tests with public root and anchor doubles."""

from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import socket
import struct
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic
import unittest
from unittest.mock import patch

from imortal_custody.common import CustodyDenied, canonical, digest, strict_json
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.native_tls_handoff import HEADER, NativeTlsHandoff
from imortal_custody.operation_authority import UserOperationAuthority
from imortal_custody.root_receipt import RootReceiptVerifier
from imortal_custody.zksync_v3_native_admission import ZksyncV3NativeReviewAdmission
from imortal_custody.zksync_v3_quote_authority import ZksyncV3QuoteReviewAuthority, describe_review_resource
from imortal_custody.zksync_v3_quote_authority_protocol import (
    ZksyncV3NativeReceiptTransport, ZksyncV3QuoteAuthorityProtocol,
    describe_native_review_access, describe_native_review_channel,
    encode_review_authority_frame, read_review_authority_frame,
)


class Anchor:
    def __init__(self):
        self.value = {'sequence': 0, 'head': GENESIS}
        self.lose_reply = False
        self.after_commit = None

    def read(self, stream):
        return dict(self.value)

    def compare_and_swap(self, stream, old, new):
        if old != self.value:
            return False
        self.value = dict(new)
        if self.after_commit is not None:
            self.after_commit()
        if self.lose_reply:
            self.lose_reply = False
            raise RuntimeError('fixture acknowledgement lost')
        return True


class FixtureRoot:
    def __init__(self):
        self.calls = 0
        self.active = True
        self.allow_calls = None

    def verify(self, receipt, expected, *, now, issued_at):
        self.calls += 1
        if (not self.active or self.allow_calls is not None and self.calls > self.allow_calls
                or receipt != {'fixture': True} or expected['protocol'] != 'imortal-root-operation-commit-v1'):
            raise CustodyDenied('FIXTURE_REVOKED')
        return {'grant_revision': 1, 'expires_at': 110}


class QuoteReviewAuthorityTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory(prefix='imortal-quote-review-'))
        self.path = Path(folder) / 'review.sqlite'
        self.anchor = Anchor()
        self.root = FixtureRoot()
        self.now = 100
        self.scope = {'operationId': '1' * 64, 'peerIds': ['2' * 64, '3' * 64],
                      'planSha256': '1e781b2872957ba62263a490b0cd8525a90520cf39560bc69e6ae4632f591f2d'}
        self.authority = self.open_authority(bootstrap=True)
        self.challenge = self.authority.issue(subject={f'{name}_ref': '4' * 64 for name in ('account', 'device', 'session', 'grant')},
                                              operation='egress.request', resource_digest=describe_review_resource(self.scope),
                                              workload_digest='5' * 64, policy_revision=1, grant_revision=1)

    def open_authority(self, *, bootstrap=False):
        journal = AuthorizationJournal(self.path, stream='6' * 64, anchor=self.anchor, bootstrap=bootstrap)
        self.addCleanup(journal.close)
        return UserOperationAuthority(journal=journal, root_verifier=self.root, policy_digest='7' * 64, clock=lambda: self.now)

    def adapter(self, authority=None):
        return ZksyncV3QuoteReviewAuthority(authority=authority or self.authority, scope=self.scope,
                                            challenge=self.challenge, root_receipt={'fixture': True})

    def state(self):
        return self.authority.journal.current(self.challenge['request_id'])['state']

    def test_consumes_exact_scope_and_preserves_claim_on_duplicate(self):
        adapter = self.adapter()
        claim = adapter.consume_review(self.scope)
        self.assertEqual(self.state(), 'signing')
        self.assertEqual({key: claim[key] for key in self.scope}, self.scope)
        self.assertTrue(adapter.is_review_current(claim))
        claim['peerIds'].reverse()
        with self.assertRaises(CustodyDenied):
            adapter.is_review_current(claim)
        with self.assertRaises(CustodyDenied):
            adapter.consume_review(self.scope)
        self.assertEqual(self.state(), 'signing')

    def test_reopened_journal_denies_a_second_claim(self):
        self.adapter().consume_review(self.scope)
        self.authority.journal.close()
        self.authority = self.open_authority()
        with self.assertRaises(CustodyDenied):
            self.adapter().consume_review(self.scope)
        self.assertEqual(self.state(), 'signing')

    def test_wrong_scope_denies_before_verification_or_consumption(self):
        adapter = self.adapter()
        changed = {**self.scope, 'peerIds': list(reversed(self.scope['peerIds']))}
        with self.assertRaises(CustodyDenied):
            adapter.consume_review(changed)
        with self.assertRaises(CustodyDenied):
            ZksyncV3QuoteReviewAuthority(authority=self.authority, scope=changed, challenge=self.challenge,
                                         root_receipt={'fixture': True})
        self.assertEqual(self.root.calls, 0)
        self.assertEqual(self.state(), 'issued')

    def test_lost_anchor_acknowledgement_never_reissues_claim(self):
        adapter = self.adapter()
        self.anchor.lose_reply = True
        with self.assertRaises(CustodyDenied):
            adapter.consume_review(self.scope)
        self.assertEqual(self.state(), 'uncertain')
        self.authority.journal.close()
        self.authority = self.open_authority()
        with self.assertRaises(CustodyDenied):
            self.adapter().consume_review(self.scope)
        self.assertEqual(self.state(), 'uncertain')

    def test_root_revocation_and_expiry_deny_currentness(self):
        adapter = self.adapter()
        claim = adapter.consume_review(self.scope)
        self.root.active = False
        with self.assertRaises(CustodyDenied):
            adapter.is_review_current(claim)
        self.root.active = True
        self.now = 110
        with self.assertRaises(CustodyDenied):
            adapter.is_review_current(claim)

    def test_consumed_claim_is_retired_if_final_root_check_fails(self):
        adapter = self.adapter()
        self.root.allow_calls = 2
        with self.assertRaises(CustodyDenied):
            adapter.consume_review(self.scope)
        self.assertEqual(self.root.calls, 3)
        self.assertEqual(self.state(), 'uncertain')

    def test_callback_replacement_is_never_invoked(self):
        adapter = self.adapter()
        calls = []
        self.authority.consume = lambda *args, **kwargs: calls.append('replacement')
        with self.assertRaises(CustodyDenied):
            adapter.consume_review(self.scope)
        self.assertEqual(calls, [])
        self.assertEqual(self.state(), 'issued')

    def frame(self, action='consume', scope=None):
        return {'protocol': 'imortal-zksync-v3-review-authority-v1', 'action': action,
                'nonce': '11111111-1111-4111-8111-111111111111', 'scope': self.scope if scope is None else scope}

    def test_exact_retirement_closes_the_claim_durably_and_cannot_replay(self):
        adapter = self.adapter()
        channel = object()
        protocol = ZksyncV3QuoteAuthorityProtocol(
            authority=adapter, channel=channel, authorize_channel=lambda peer, _: peer is channel,
        )
        claim = protocol.handle(self.frame(), channel=channel)['result']
        for request, peer in (
            (self.frame('retire', {**claim, 'claimId': '9' * 64}), channel),
            (self.frame('retire', claim), object()),
        ):
            with self.assertRaises(CustodyDenied):
                protocol.handle(request, channel=peer)
            self.assertTrue(adapter.is_review_current(claim))
        request = self.frame('retire', claim)
        reply = protocol.handle(request, channel=channel)
        self.assertIs(reply['result'], True)
        self.assertEqual(reply['requestDigest'], digest(request))
        with self.assertRaises(CustodyDenied):
            protocol.handle(request, channel=channel)
        with self.assertRaises(CustodyDenied):
            adapter.is_review_current(claim)
        self.authority.journal.close()
        self.authority = self.open_authority()
        self.assertEqual(self.state(), 'uncertain')
        with self.assertRaises(CustodyDenied):
            self.adapter().consume_review(self.scope)

    def test_revoked_claim_retires_without_a_positive_acknowledgement(self):
        adapter = self.adapter()
        claim = adapter.consume_review(self.scope)
        self.root.active = False
        self.assertIs(adapter.retire_review(claim), False)
        self.assertEqual(self.state(), 'uncertain')

    def test_completion_persists_exact_digest_and_cannot_replay(self):
        adapter = self.adapter()
        channel = object()
        protocol = ZksyncV3QuoteAuthorityProtocol(authority=adapter, channel=channel, authorize_channel=lambda *_: True)
        claim = protocol.handle(self.frame(), channel=channel)['result']
        with self.assertRaises(CustodyDenied):
            protocol.handle(self.frame('complete', {**claim, 'resultDigest': '0' * 64}), channel=channel)
        self.assertTrue(adapter.is_review_current(claim))
        request = self.frame('complete', {**claim, 'resultDigest': '9' * 64})
        reply = protocol.handle(request, channel=channel)
        self.assertIs(reply['result'], True)
        self.assertEqual(reply['requestDigest'], digest(request))
        with self.assertRaises(CustodyDenied):
            protocol.handle(request, channel=channel)
        with self.assertRaises(CustodyDenied):
            adapter.is_review_current(claim)
        self.authority.journal.close()
        self.authority = self.open_authority()
        row = self.authority.journal.current(self.challenge['request_id'])
        self.assertEqual((row['state'], row['signature_digest']), ('signed', '9' * 64))

    def test_revocation_during_completion_commit_denies_acknowledgement(self):
        adapter = self.adapter()
        claim = adapter.consume_review(self.scope)
        self.anchor.after_commit = lambda: setattr(self.root, 'active', False)
        with self.assertRaises(CustodyDenied):
            adapter.complete_review({**claim, 'resultDigest': '9' * 64})
        self.assertEqual(self.state(), 'signed')
        with self.assertRaises(CustodyDenied):
            adapter.is_review_current(claim)

    def test_completion_denied_before_commit_retires_still_open_claim(self):
        adapter = self.adapter()
        claim = adapter.consume_review(self.scope)
        self.root.active = False
        with self.assertRaises(CustodyDenied):
            adapter.complete_review({**claim, 'resultDigest': '9' * 64})
        self.authority.journal.close()
        self.authority = self.open_authority()
        self.assertEqual(self.state(), 'uncertain')
        with self.assertRaises(CustodyDenied):
            self.adapter().consume_review(self.scope)

    def test_lost_completion_acknowledgement_preserves_prior_commit(self):
        adapter = self.adapter()
        claim = adapter.consume_review(self.scope)
        before = self.anchor.value['sequence']
        self.anchor.lose_reply = True
        with self.assertRaises(CustodyDenied):
            adapter.complete_review({**claim, 'resultDigest': '9' * 64})
        self.assertEqual(self.anchor.value['sequence'], before + 1)
        row = self.authority.journal.current(self.challenge['request_id'])
        self.assertEqual((row['state'], row['signature_digest']), ('signed', '9' * 64))
        with self.assertRaises(CustodyDenied):
            adapter.retire_review(claim)

    def test_channel_protocol_consumes_and_revalidates_exact_claim(self):
        channel = object()
        checks = []

        def admitted(peer, request_digest):
            checks.append(request_digest)
            return peer is channel

        protocol = ZksyncV3QuoteAuthorityProtocol(authority=self.adapter(), channel=channel, authorize_channel=admitted)
        request = self.frame()
        reply = protocol.handle(request, channel=channel)
        self.assertEqual(reply['requestDigest'], digest(request))
        self.assertEqual(reply['requestDigest'], '33ce6c5c18998cffc05f01eb0568d82bea9aeb99aca5d58bdf2934efcd2fa3db')
        self.assertEqual(reply['nonce'], request['nonce'])
        self.assertEqual(reply['protocol'], 'imortal-zksync-v3-review-authority-reply-v1')
        current = self.frame('current', reply['result'])
        self.assertIs(protocol.handle(current, channel=channel)['result'], True)
        self.assertEqual(checks, [digest(request)] * 2 + [digest(current)] * 2)
        with self.assertRaises(CustodyDenied):
            protocol.handle(request, channel=channel)

    def test_protocol_rejects_bad_frame_and_unauthenticated_channel_before_burn(self):
        channel = object()
        checked = []

        def admitted(peer, request_digest):
            checked.append(request_digest)
            return peer is channel

        protocol = ZksyncV3QuoteAuthorityProtocol(authority=self.adapter(), channel=channel, authorize_channel=admitted)
        request = self.frame()
        for malformed in ({**request, 'channel': 'pretend'}, {**request, 'nonce': 'bad'},
                          {**request, 'action': 'sign'}, {**request, 'scope': {**self.scope, 'extra': []}}):
            with self.assertRaises(CustodyDenied):
                protocol.handle(malformed, channel=channel)
        self.assertEqual(checked, [])
        with self.assertRaises(CustodyDenied):
            protocol.handle(request, channel=object())
        self.assertEqual(checked, [])
        self.assertEqual(self.root.calls, 0)
        self.assertEqual(self.state(), 'issued')

    def test_protocol_denies_release_after_channel_revocation_and_burn_stays_closed(self):
        checks = []
        channel = object()

        def admitted(peer, request_digest):
            checks.append(request_digest)
            return len(checks) != 2

        protocol = ZksyncV3QuoteAuthorityProtocol(authority=self.adapter(), channel=channel, authorize_channel=admitted)
        with self.assertRaises(CustodyDenied):
            protocol.handle(self.frame(), channel=channel)
        self.assertEqual(self.state(), 'uncertain')
        with self.assertRaises(CustodyDenied):
            protocol.handle(self.frame(), channel=channel)
        self.authority.journal.close()
        self.authority = self.open_authority()
        self.assertEqual(self.state(), 'uncertain')

    def test_protocol_rejects_admission_callback_replacement(self):
        channel = object()
        protocol = ZksyncV3QuoteAuthorityProtocol(
            authority=self.adapter(), channel=channel, authorize_channel=lambda *_: True,
        )
        replacement_calls = []
        protocol._authorize = lambda *_: replacement_calls.append('called') or True
        with self.assertRaises(CustodyDenied):
            protocol.handle(self.frame(), channel=channel)
        self.assertEqual(replacement_calls, [])
        self.assertEqual(self.state(), 'issued')

    def test_claim_cannot_move_to_another_channel_even_if_its_policy_would_allow_it(self):
        authority = self.adapter()
        original, other = object(), object()
        checked = []

        def admitted(peer, _):
            checked.append(peer)
            return True

        protocol = ZksyncV3QuoteAuthorityProtocol(authority=authority, channel=original, authorize_channel=admitted)
        claim = protocol.handle(self.frame(), channel=original)['result']
        with self.assertRaises(CustodyDenied):
            ZksyncV3QuoteAuthorityProtocol(authority=authority, channel=other, authorize_channel=admitted)
        completion = self.frame('complete', {**claim, 'resultDigest': '9' * 64})
        for request in (self.frame('current', claim), self.frame('retire', claim), completion):
            with self.assertRaises(CustodyDenied):
                protocol.handle(request, channel=other)
        self.assertEqual(checked, [original, original])
        self.assertTrue(protocol.handle(completion, channel=original)['result'])

    def test_wire_lifecycle_uses_canonical_frames_and_exact_transcript(self):
        channel = object()
        protocol = ZksyncV3QuoteAuthorityProtocol(
            authority=self.adapter(), channel=channel, authorize_channel=lambda *_: True,
        )
        request = self.frame()
        reply_wire = protocol.handle_wire(canonical(request), channel=channel)
        reply = strict_json(reply_wire)
        self.assertEqual(reply_wire, canonical(reply))
        self.assertEqual(reply['requestDigest'], digest(request))
        completion = self.frame('complete', {**reply['result'], 'resultDigest': '9' * 64})
        result_wire = protocol.handle_wire(canonical(completion), channel=channel)
        result = strict_json(result_wire)
        self.assertEqual(result_wire, canonical(result))
        self.assertEqual(result['requestDigest'], digest(completion))
        self.assertIs(result['result'], True)

    def test_bad_wire_frames_never_reach_channel_or_journal(self):
        channel = object()
        calls = []

        def admitted(*_):
            calls.append('channel')
            return True

        protocol = ZksyncV3QuoteAuthorityProtocol(
            authority=self.adapter(), channel=channel, authorize_channel=admitted,
        )
        valid = canonical(self.frame())
        duplicate = valid.replace(b'"action":"consume"', b'"action":"consume","action":"consume"')
        nested_duplicate = valid.replace(b'"scope":{', b'"scope":{"planSha256":"ignored",')
        for wire in (b'', valid.decode('ascii'), bytearray(valid), b' ' + valid, valid + b'\n',
                     b'\xef\xbb\xbf' + valid, b'\xff', valid[:-1], valid + b'{}',
                     duplicate, nested_duplicate, b'[' * 1025, canonical({**self.frame(), 'extra': None})):
            with self.assertRaisesRegex(CustodyDenied, '^ZKSYNC_V3_REVIEW_AUTHORITY_CHANNEL_REQUIRED$'):
                protocol.handle_wire(wire, channel=channel)
        self.assertEqual(calls, [])
        self.assertEqual(self.root.calls, 0)
        self.assertEqual(self.state(), 'issued')

    def native_admission(self, channel, binding, decision, *, dedicated=True, issuer_channel=None):
        verifier = RootReceiptVerifier(
            bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),
            is_current=lambda *_: False,
        )
        self.enterContext(patch.object(verifier, 'verify', side_effect=lambda receipt, *_a, **_kw: receipt['payload']))

        def fetch(expected, *, deadline):
            self.assertIs(type(deadline), float)
            if decision(expected) is not True:
                raise CustodyDenied('FIXTURE_ADMISSION_DENIED')
            return {'payload': {**expected, 'grant_revision': 1, 'committed_at': self.now,
                                'expires_at': self.now + 10}, 'signature': 'A' * 86}

        if dedicated:
            issuer = ZksyncV3NativeReceiptTransport(
                channel=issuer_channel if issuer_channel is not None else object.__new__(NativeTlsHandoff),
                info_digest='f' * 64,
            )

            def fixture_fetch(transport, expected, *, deadline):
                self.assertIs(transport, issuer)
                return fetch(expected, deadline=deadline)

            self.enterContext(patch.object(ZksyncV3NativeReceiptTransport, 'fetch_receipt', new=fixture_fetch))
            receipt_port = issuer.fetch_receipt
        else:
            receipt_port = fetch
        return ZksyncV3NativeReviewAdmission(
            channel=channel, channel_binding=binding, verifier=verifier, fetch_receipt=receipt_port,
            clock=lambda: self.now, minimum_revision=1,
        )

    def native_exchange(self, *, write_lost=False, exhaust=False, reenter=False):
        channel = object.__new__(NativeTlsHandoff)
        expected = describe_native_review_channel(self.scope, '8' * 64)
        requests = [self.frame()]
        checks = []

        def admitted(receipt_request):
            access_digest = receipt_request['access_digest']
            self.assertEqual(receipt_request['channel_binding'], expected)
            index, step = divmod(len(checks), 3)
            request_digest = digest(requests[index]) if step else None
            self.assertEqual(access_digest, describe_native_review_access(expected, request_digest))
            checks.append(access_digest)
            return True

        admission = self.native_admission(channel, expected, admitted)
        protocol = ZksyncV3QuoteAuthorityProtocol(
            authority=self.adapter(), channel=channel, authorize_channel=admission.authorize,
        )
        incoming = bytearray(encode_review_authority_frame(canonical(requests[0])))
        outputs, closed = [], []
        reentry_attempts = []

        def channel_info(peer):
            self.assertIs(peer, channel)
            if reenter and not reentry_attempts:
                reentry_attempts.append(True)
                with self.assertRaises(CustodyDenied):
                    protocol.serve_native(channel=channel, expected_channel_binding=expected)
            return {'info_digest': '8' * 64}

        def read_owned(peer, size):
            self.assertIs(peer, channel)
            chunk = incoming[:min(size, 17)]
            del incoming[:len(chunk)]
            return chunk

        def write_owned(peer, frame):
            self.assertIs(peer, channel)
            body = bytes(frame[4:])
            self.assertEqual(len(body), int.from_bytes(frame[:4], 'big'))
            if write_lost:
                raise CustodyDenied('FIXTURE_WRITE_LOST')
            reply = strict_json(body)
            outputs.append(reply)
            if reply['action'] == 'consume':
                if exhaust:
                    current = self.frame('current', reply['result'])
                    requests.extend([current] * 32)
                    check = encode_review_authority_frame(canonical(current))
                    incoming.extend(check * 32)
                else:
                    completion = self.frame('complete', {**reply['result'], 'resultDigest': '9' * 64})
                    requests.append(completion)
                    incoming.extend(encode_review_authority_frame(canonical(completion)))
            frame[:] = b'\0' * len(frame)
            return len(frame)

        with (patch.object(NativeTlsHandoff, 'channel_info', side_effect=channel_info),
              patch.object(NativeTlsHandoff, 'read_owned', autospec=True, side_effect=read_owned),
              patch.object(NativeTlsHandoff, 'write_owned', autospec=True, side_effect=write_owned),
              patch.object(NativeTlsHandoff, 'close', autospec=True, side_effect=closed.append)):
            if write_lost or exhaust:
                with self.assertRaisesRegex(CustodyDenied, '^ZKSYNC_V3_REVIEW_AUTHORITY_CHANNEL_REQUIRED$'):
                    protocol.serve_native(channel=channel, expected_channel_binding=expected)
            else:
                self.assertIs(protocol.serve_native(channel=channel, expected_channel_binding=expected), True)
            with self.assertRaises(CustodyDenied):
                protocol.serve_native(channel=channel, expected_channel_binding=expected)
        self.assertEqual(closed, [channel])
        self.assertEqual(len(reentry_attempts), int(reenter))
        self.assertEqual(len(checks), 3 * (1 if write_lost else len(outputs)))
        return outputs

    def test_native_dispatch_handles_frames_and_closes_after_completion(self):
        outputs = self.native_exchange()
        self.assertEqual([reply['action'] for reply in outputs], ['consume', 'complete'])
        self.assertEqual(self.state(), 'signed')

    def test_native_dispatch_retires_claim_if_consume_reply_write_fails(self):
        self.assertEqual(self.native_exchange(write_lost=True), [])
        self.assertEqual(self.state(), 'uncertain')

    def test_native_dispatch_does_not_reenter_or_reuse_owned_channel(self):
        self.assertEqual([reply['action'] for reply in self.native_exchange(reenter=True)],
                         ['consume', 'complete'])
        self.assertEqual(self.state(), 'signed')

    def test_native_dispatch_frame_limit_retires_open_claim(self):
        outputs = self.native_exchange(exhaust=True)
        self.assertEqual([reply['action'] for reply in outputs], ['consume'] + ['current'] * 31)
        self.assertEqual(self.state(), 'uncertain')

    def test_native_dispatch_rejects_host_binding_for_another_scope_or_channel(self):
        wrong_scope = {**self.scope, 'peerIds': list(reversed(self.scope['peerIds']))}
        for expected in (describe_native_review_channel(wrong_scope, '8' * 64),
                         describe_native_review_channel(self.scope, '9' * 64), None):
            channel = object.__new__(NativeTlsHandoff)
            protocol = ZksyncV3QuoteAuthorityProtocol(
                authority=self.adapter(), channel=channel, authorize_channel=lambda *_: True,
            )
            with (patch.object(NativeTlsHandoff, 'channel_info', return_value={'info_digest': '8' * 64}),
                  patch.object(NativeTlsHandoff, 'read_owned') as read,
                  patch.object(NativeTlsHandoff, 'close', autospec=True) as close):
                with self.assertRaises(CustodyDenied):
                    protocol.serve_native(channel=channel, expected_channel_binding=expected)
                read.assert_not_called()
                close.assert_called_once_with(channel)
        self.assertEqual(self.state(), 'issued')

    def test_native_admission_denial_precedes_frame_reads_and_direct_entry_is_blocked(self):
        channel = object.__new__(NativeTlsHandoff)
        expected = describe_native_review_channel(self.scope, '8' * 64)
        checks = []

        def denied(receipt_request):
            checks.append(receipt_request['access_digest'])
            return False

        admission = self.native_admission(channel, expected, denied)
        protocol = ZksyncV3QuoteAuthorityProtocol(
            authority=self.adapter(), channel=channel, authorize_channel=admission.authorize,
        )
        for dispatch, value in ((protocol.handle, self.frame()), (protocol.handle_wire, canonical(self.frame()))):
            with self.assertRaises(CustodyDenied):
                dispatch(value, channel=channel)
        self.assertEqual(checks, [])
        with (patch.object(NativeTlsHandoff, 'channel_info', return_value={'info_digest': '8' * 64}),
              patch.object(NativeTlsHandoff, 'read_owned') as read,
              patch.object(NativeTlsHandoff, 'close', autospec=True) as close):
            with self.assertRaises(CustodyDenied):
                protocol.serve_native(channel=channel, expected_channel_binding=expected)
            read.assert_not_called()
            close.assert_called_once_with(channel)
        self.assertEqual(checks, [describe_native_review_access(expected)])
        self.assertEqual(self.state(), 'issued')

    def test_native_dispatch_rejects_a_bare_authorization_callback(self):
        channel = object.__new__(NativeTlsHandoff)
        expected = describe_native_review_channel(self.scope, '8' * 64)
        protocol = ZksyncV3QuoteAuthorityProtocol(
            authority=self.adapter(), channel=channel, authorize_channel=lambda *_: True,
        )
        with (patch.object(NativeTlsHandoff, 'channel_info', return_value={'info_digest': '8' * 64}),
              patch.object(NativeTlsHandoff, 'read_owned') as read,
              patch.object(NativeTlsHandoff, 'close', autospec=True) as close):
            with self.assertRaises(CustodyDenied):
                protocol.serve_native(channel=channel, expected_channel_binding=expected)
            read.assert_not_called()
            close.assert_called_once_with(channel)
        self.assertEqual(self.state(), 'issued')

    def test_native_dispatch_rejects_untyped_or_shared_issuer_before_any_read(self):
        for dedicated in (False, True):
            with self.subTest(dedicated=dedicated):
                channel = object.__new__(NativeTlsHandoff)
                expected = describe_native_review_channel(self.scope, '8' * 64)
                admission = self.native_admission(
                    channel, expected, lambda _: self.fail('issuer called before binding'),
                    dedicated=dedicated, issuer_channel=channel,
                )
                protocol = ZksyncV3QuoteAuthorityProtocol(
                    authority=self.adapter(), channel=channel, authorize_channel=admission.authorize,
                )
                with (patch.object(NativeTlsHandoff, 'channel_info', return_value={'info_digest': '8' * 64}),
                      patch.object(NativeTlsHandoff, 'read_owned') as read,
                      patch.object(NativeTlsHandoff, 'close', autospec=True) as close):
                    with self.assertRaises(CustodyDenied):
                        protocol.serve_native(channel=channel, expected_channel_binding=expected)
                    read.assert_not_called()
                    close.assert_called_once_with(channel)
        self.assertEqual(self.state(), 'issued')

    def test_channel_policy_cannot_reenter_frame_dispatch(self):
        channel = object()
        calls = []

        def admitted(*_):
            calls.append(True)
            with self.assertRaises(CustodyDenied):
                protocol.handle(self.frame(), channel=channel)
            return True

        protocol = ZksyncV3QuoteAuthorityProtocol(
            authority=self.adapter(), channel=channel, authorize_channel=admitted,
        )
        self.assertIn('claimId', protocol.handle(self.frame(), channel=channel)['result'])
        self.assertEqual(calls, [True, True])

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() != 0, 'nonroot Linux handoff required')
    def test_native_dispatch_over_credential_bearing_socket_completes_and_closes(self):
        self.assertEqual(self.native_socket_exchange(), ['consume', 'complete', 'close'])
        self.assertEqual(self.state(), 'signed')

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() != 0, 'nonroot Linux handoff required')
    def test_native_dispatch_over_credential_bearing_socket_retires_after_short_ack(self):
        self.assertEqual(self.native_socket_exchange(short_ack=True), ['consume'])
        self.assertEqual(self.state(), 'uncertain')

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() != 0, 'nonroot Linux handoff required')
    def test_native_dispatch_completes_over_separate_review_and_issuer_sockets(self):
        requests = []
        with self.issuer_socket(requests) as issuer:
            self.assertEqual(self.native_socket_exchange(issuer=issuer), ['consume', 'complete', 'close'])
        self.assertEqual(self.state(), 'signed')
        self.assertEqual(len(requests), 6)
        self.assertEqual(len({request['nonce'] for request in requests}), 6)
        self.assertEqual(len({request['channel_info_digest'] for request in requests}), 1)
        self.assertEqual(len({request['access_digest'] for request in requests}), 3)

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() != 0, 'nonroot Linux handoff required')
    def test_bad_issuer_frame_closes_handoffs_and_retires_consumed_claim(self):
        requests = []
        with self.issuer_socket(requests, corrupt_at=4) as issuer:
            self.assertEqual(self.native_socket_exchange(issuer=issuer, expect_denial=True), ['consume', 'close'])
            self.assertTrue(issuer[0]._closed)
        self.assertEqual(len(requests), 4)
        self.authority.journal.close()
        self.authority = self.open_authority()
        self.assertEqual(self.state(), 'uncertain')

    @contextmanager
    def issuer_socket(self, requests, *, corrupt_at=None):
        info = bytearray(234)
        struct.pack_into('!H', info, 0, 0x0304)
        info[2] = 2
        info[202:234] = b'i' * 32
        info_digest = sha256(info).hexdigest()
        queued = bytearray()
        errors = []
        transport, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with transport, peer:
            transport.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            peer.settimeout(3)

            def serve_peer():
                try:
                    while True:
                        raw = peer.recv(HEADER.size + 1028)
                        if not raw and corrupt_at == len(requests):
                            return
                        magic, version, command, status, reserved, sequence, size, grant = HEADER.unpack_from(raw)
                        self.assertEqual(len(raw), HEADER.size + size)
                        if command == 1:
                            body = bytes(info)
                        elif command == 2:
                            limit = struct.unpack_from('!I', raw, HEADER.size)[0]
                            body = bytes(queued[:min(limit, 31)])
                            del queued[:len(body)]
                        elif command == 3:
                            frame = raw[HEADER.size:]
                            self.assertEqual(int.from_bytes(frame[:4], 'big'), len(frame) - 4)
                            request = strict_json(frame[4:])
                            self.assertNotEqual(request['channel_info_digest'], info_digest)
                            requests.append(request)
                            receipt = {'payload': {**request, 'committed_at': self.now, 'expires_at': self.now + 10,
                                                   'grant_revision': 1}, 'signature': 'A' * 86}
                            self.assertFalse(queued)
                            body_wire = b'{' if len(requests) == corrupt_at else canonical(receipt)
                            queued.extend(encode_review_authority_frame(body_wire))
                            body = struct.pack('!I', size)
                        else:
                            self.assertEqual(command, 4)
                            body = b''
                        peer.sendall(HEADER.pack(magic, version, command, status, reserved, sequence, len(body), grant)
                                     + body)
                        if command == 4:
                            return
                except Exception as error:
                    errors.append(error)
                    peer.close()

            worker = Thread(target=serve_peer)
            worker.start()
            channel = None
            try:
                channel = NativeTlsHandoff(
                    descriptor=transport.detach(), peer_pid=os.getpid(), peer_uid=os.geteuid(),
                    creator_pid=os.getpid(), creator_uid=os.geteuid(), grant_ref='8' * 64,
                    info_digest=info_digest, authorize=lambda: True,
                )
                yield channel, info_digest
            finally:
                if channel is not None:
                    channel.close()
                worker.join(timeout=4)
                self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertFalse(queued)

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() != 0, 'nonroot Linux handoff required')
    def test_native_read_honors_short_deadline_while_peer_has_not_replied(self):
        info = bytearray(234)
        struct.pack_into('!H', info, 0, 0x0304)
        info[2] = 2
        info[202:234] = b's' * 32
        transport, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        requested, stop = Event(), Event()
        with transport, peer:
            transport.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            peer.settimeout(3)

            def serve_peer():
                raw = peer.recv(HEADER.size)
                magic, version, command, status, reserved, sequence, _, grant = HEADER.unpack(raw)
                peer.sendall(HEADER.pack(magic, version, command, status, reserved, sequence, len(info), grant) + info)
                if peer.recv(HEADER.size + 4):
                    requested.set()
                    stop.wait(timeout=3)

            worker = Thread(target=serve_peer)
            worker.start()
            channel = None
            try:
                channel = NativeTlsHandoff(
                    descriptor=transport.detach(), peer_pid=os.getpid(), peer_uid=os.geteuid(),
                    creator_pid=os.getpid(), creator_uid=os.geteuid(), grant_ref='3' * 64,
                    info_digest=sha256(info).hexdigest(), authorize=lambda: True,
                )
                deadline = monotonic() + 0.5
                with self.assertRaises(CustodyDenied):
                    channel.read_owned(4, deadline=deadline)
                self.assertTrue(requested.is_set())
                self.assertTrue(channel._closed)
                self.assertLess(monotonic(), deadline + 1.0)
            finally:
                stop.set()
                if channel is not None:
                    channel.close()
                worker.join(timeout=4)
                self.assertFalse(worker.is_alive())

    def native_socket_exchange(self, *, short_ack=False, issuer=None, expect_denial=False):
        info = bytearray(234)
        struct.pack_into('!H', info, 0, 0x0304)
        info[2] = 2
        info[202:234] = b's' * 32
        incoming = bytearray(encode_review_authority_frame(canonical(self.frame())))
        actions, errors = [], []

        transport, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with transport, peer:
            transport.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            peer.settimeout(3)

            def serve_peer():
                try:
                    while True:
                        raw = peer.recv(HEADER.size + 1028)
                        magic, version, command, status, reserved, sequence, size, grant = HEADER.unpack_from(raw)
                        self.assertEqual(len(raw), HEADER.size + size)
                        if command == 1:
                            body = bytes(info)
                        elif command == 2:
                            limit = struct.unpack_from('!I', raw, HEADER.size)[0]
                            body = bytes(incoming[:min(limit, 17)])
                            del incoming[:len(body)]
                        elif command == 3:
                            frame = raw[HEADER.size:]
                            self.assertEqual(int.from_bytes(frame[:4], 'big'), len(frame) - 4)
                            reply = strict_json(frame[4:])
                            action = reply['action']
                            actions.append(action)
                            if action == 'consume' and not short_ack:
                                completion = self.frame('complete', {**reply['result'], 'resultDigest': '9' * 64})
                                incoming.extend(encode_review_authority_frame(canonical(completion)))
                            body = struct.pack('!I', size - 1 if short_ack else size)
                        elif command == 4:
                            actions.append('close')
                            body = b''
                        else:
                            raise AssertionError('Unexpected native handoff command')
                        peer.sendall(HEADER.pack(magic, version, command, status, reserved, sequence, len(body), grant)
                                     + body)
                        if command == 4 or command == 3 and short_ack:
                            return
                except Exception as error:
                    errors.append(error)
                    peer.close()

            worker = Thread(target=serve_peer)
            worker.start()
            channel = None
            try:
                channel = NativeTlsHandoff(
                    descriptor=transport.detach(), peer_pid=os.getpid(), peer_uid=os.geteuid(),
                    creator_pid=os.getpid(), creator_uid=os.geteuid(), grant_ref='3' * 64,
                    info_digest=sha256(info).hexdigest(), authorize=lambda: True,
                )
                expected = describe_native_review_channel(self.scope, sha256(info).hexdigest())
                if issuer is None:
                    admission = self.native_admission(channel, expected, lambda _: True)
                else:
                    issuer_channel, issuer_digest = issuer
                    receipt_transport = ZksyncV3NativeReceiptTransport(channel=issuer_channel, info_digest=issuer_digest)
                    verifier = RootReceiptVerifier(
                        bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),
                        is_current=lambda *_: False,
                    )
                    self.enterContext(patch.object(verifier, 'verify', side_effect=lambda receipt, *_a, **_kw: receipt['payload']))
                    admission = ZksyncV3NativeReviewAdmission(
                        channel=channel, channel_binding=expected, verifier=verifier, minimum_revision=1,
                        fetch_receipt=receipt_transport.fetch_receipt, clock=lambda: self.now,
                    )
                protocol = ZksyncV3QuoteAuthorityProtocol(
                    authority=self.adapter(), channel=channel, authorize_channel=admission.authorize,
                )
                if short_ack or expect_denial:
                    with self.assertRaisesRegex(CustodyDenied, '^ZKSYNC_V3_REVIEW_AUTHORITY_CHANNEL_REQUIRED$'):
                        protocol.serve_native(channel=channel, expected_channel_binding=expected)
                else:
                    self.assertIs(protocol.serve_native(channel=channel, expected_channel_binding=expected), True)
                self.assertTrue(channel._closed)
            finally:
                if channel is not None:
                    channel.close()
                worker.join(timeout=4)
                self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        return actions


class AuthorityFramingTests(unittest.TestCase):
    def test_fragmented_header_and_body_are_assembled_and_owned_chunks_cleared(self):
        body = b'x' * 1024
        frame = encode_review_authority_frame(body)
        chunks = [bytearray(frame[:1]), bytearray(frame[1:4]),
                  bytearray(frame[4:29]), bytearray(frame[29:])]
        remaining = iter(chunks)
        self.assertEqual(read_review_authority_frame(lambda _: next(remaining)), body)
        self.assertTrue(all(not any(chunk) for chunk in chunks))

    def test_bad_lengths_and_truncated_streams_fail_closed(self):
        for header in (b'\0' * 4, (1025).to_bytes(4, 'big')):
            reads = []
            with self.assertRaises(CustodyDenied):
                read_review_authority_frame(lambda size: reads.append(size) or header)
            self.assertEqual(reads, [4])
        for chunks in ((b'',), (b'\0\0', b''), (b'\0\0\0\x02', b'x', b''),
                       (b'\0' * 5,), (b'\0\0\0\x01', b'xy')):
            remaining = iter(chunks)
            with self.assertRaises(CustodyDenied):
                read_review_authority_frame(lambda _: next(remaining))
        for body in (b'', b'x' * 1025, bytearray(b'x')):
            with self.assertRaises(CustodyDenied):
                encode_review_authority_frame(body)


if __name__ == '__main__':
    unittest.main()
