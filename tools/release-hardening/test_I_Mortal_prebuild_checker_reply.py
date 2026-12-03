"""Public checker response fixtures. No checker or build execution."""
import json
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import I_Mortal_diagnostic_pipe_pump as pump
import I_Mortal_prebuild_checker_reply as reply
from I_Mortal_prebuild_checker_reply import decode_pending_checker_reply


class PendingCheckerReplyTests(unittest.TestCase):
    def setUp(self):
        self.row = dict(
            title='I_Mortal mandatory pre-build security check',
            build_allowed=False, production_ready=False,
            live_signing_enabled=False,
            blockers=['harness-isolation:linux:runtime-denied'],
            errors=['PUBLIC_INPUT_UNAVAILABLE'],
        )

    def encode(self):
        return json.dumps(self.row).encode('utf-8')

    def denied(self, payload):
        with self.assertRaisesRegex(ValueError, '^I_Mortal_PREBUILD_CHECKER_REPLY_DENIED$'):
            decode_pending_checker_reply(payload)

    def test_denial_returns_counts_only(self):
        result = decode_pending_checker_reply(self.encode())
        self.assertEqual((result.blocker_count, result.error_count), (1, 1))
        with self.assertRaises(AttributeError):
            result.blocker_count = 0

    def test_empty_lists_still_return_only_pending_counts(self):
        self.row.update(blockers=[], errors=[])
        self.assertEqual(decode_pending_checker_reply(self.encode()), (0, 0))

    def test_authorizing_or_boolean_like_flags_are_denied(self):
        for flag in ('build_allowed', 'production_ready', 'live_signing_enabled'):
            for value in (True, 0, None, 'false'):
                with self.subTest(flag=flag, value=value):
                    self.row[flag] = value
                    self.denied(self.encode())
            self.row[flag] = False

    def test_missing_and_additional_fields_are_denied(self):
        self.row.pop('errors')
        self.denied(self.encode())
        self.row.update(errors=[], unrelated=False)
        self.denied(self.encode())

    def test_duplicate_fields_are_denied_even_when_values_match(self):
        self.denied(b'{"build_allowed": false,' + self.encode()[1:])

    def test_wrong_title_is_denied(self):
        self.row['title'] = 'Synthetic other checker'
        self.denied(self.encode())

    def test_invalid_lists_and_codes_are_denied(self):
        for value in (None, {}, [False], [[]], [''], ['A B'], ['А'], ['A' * 257]):
            with self.subTest(value=value):
                self.row['errors'] = value
                self.denied(self.encode())

    def test_malformed_or_non_utf8_bytes_are_denied(self):
        for raw in (b'', b'[]', b'{}{}', b'\xff', b'[' * 5000):
            with self.subTest(prefix=raw[:12]):
                self.denied(raw)

    def test_exact_byte_budget(self):
        raw = self.encode().ljust(65536)
        self.assertEqual(decode_pending_checker_reply(raw), (1, 1))
        self.denied(raw + b' ')

    def test_bytes_subclass_hooks_are_not_called(self):
        class FixtureBytes(bytes):
            def __len__(self):
                raise AssertionError('UNEXPECTED_HOOK')

        self.denied(FixtureBytes(self.encode()))


class PendingCheckerCollectionTests(unittest.TestCase):
    def setUp(self):
        payload = json.dumps(dict(
            title='I_Mortal mandatory pre-build security check',
            build_allowed=False, production_ready=False,
            live_signing_enabled=False, blockers=['synthetic-pending'],
            errors=[],
        )).encode('utf-8')
        self.reads = {10: [payload, b''], 11: [b'']}
        self.clock = SimpleNamespace(monotonic=Mock(return_value=1.0))
        self.owner = SimpleNamespace(
            validate_pipes=Mock(return_value=True), poll=Mock(return_value=0),
            retire_and_reap=Mock(return_value=True),
        )
        fake_os = SimpleNamespace(
            fstat=lambda _: SimpleNamespace(st_mode=stat.S_IFIFO),
            set_blocking=Mock(), get_blocking=lambda _: False,
            read=lambda fd, _: self.reads[fd].pop(0),
        )
        patch_os = patch.object(pump, 'os', fake_os)
        patch_time = patch.object(pump, 'time', self.clock)
        patch_os.start()
        self.addCleanup(patch_os.stop)
        patch_time.start()
        self.addCleanup(patch_time.stop)

    def collect(self):
        return reply.collect_pending_checker_result(self.owner, 10, 11, deadline=1.5)

    def test_collection_decodes_after_retirement(self):
        def verify_order(raw):
            self.owner.retire_and_reap.assert_called_once()
            return decode_pending_checker_reply(raw)

        with patch.object(reply, 'decode_pending_checker_reply', side_effect=verify_order):
            self.assertEqual(self.collect(), (1, 0))

    def test_cleanup_uncertainty_never_reaches_decoder(self):
        self.owner.retire_and_reap.return_value = False
        with patch.object(reply, 'decode_pending_checker_reply') as decode:
            with self.assertRaisesRegex(pump.DiagnosticPipeDenied, '^DIAGNOSTIC_PIPE_DENIED$'):
                self.collect()
            decode.assert_not_called()

    def test_cleanup_crossing_watchdog_deadline_never_reaches_decoder(self):
        def retire(_):
            self.clock.monotonic.return_value = 1.5
            return True

        self.owner.retire_and_reap.side_effect = retire
        with patch.object(reply, 'decode_pending_checker_reply') as decode:
            with self.assertRaisesRegex(pump.DiagnosticPipeDenied, '^DIAGNOSTIC_PIPE_DENIED$'):
                self.collect()
            decode.assert_not_called()

    def test_malformed_collected_reply_denies_after_retirement(self):
        self.reads[10] = [b'not-json', b'']
        with self.assertRaisesRegex(ValueError, '^I_Mortal_PREBUILD_CHECKER_REPLY_DENIED$'):
            self.collect()
        self.owner.retire_and_reap.assert_called_once()


if __name__ == '__main__':
    unittest.main()
