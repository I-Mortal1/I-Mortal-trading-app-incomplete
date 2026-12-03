import asyncio
import hashlib
import json
import os
import unittest
from contextlib import ExitStack
from dataclasses import FrozenInstanceError, replace
from threading import Thread
from unittest.mock import patch

from analysis_conversation_frame import (
    AnalysisConversationFrameBuffer,
    AnalysisConversationReply,
    OutstandingAnalysisExchange,
    analysis_inspection_subject,
    require_analysis_inspection_acceptance,
    encode_analysis_completed_frame,
    encode_analysis_request_frame,
    encode_analysis_unavailable_frame,
    parse_analysis_response_frame,
    parse_bound_analysis_request_frame,
    prepare_analysis_request_frame,
    prepare_analysis_exchange,
)


def run_sender(sender, endpoint, binding, registry, exchange, require_current, *, budget=2):
    async def run():
        await sender(endpoint, binding, registry, exchange,
                     require_current=require_current,
                     deadline=asyncio.get_running_loop().time() + budget)

    asyncio.run(run())


class AnalysisConversationFrameTests(unittest.TestCase):
    request_id = 'a' * 32

    def test_inspection_acceptance_requires_exact_live_decision(self):
        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public request')
        message = 'Public reply — café\n"quoted"'
        decision = dict(protocol='imortal-analysis-inspection-decision-v1',
                        subject=analysis_inspection_subject(exchange, message=message),
                        accepted=True, expires_ms=950)

        def check(record, text=message, now=900):
            return require_analysis_inspection_acceptance(
                json.dumps(record).encode(), exchange=exchange, message=text, now_ms=now)

        self.assertEqual(check(decision), 950)
        for changes in ({'accepted': 1}, {'accepted': False}, {'expires_ms': 900},
                        {'expires_ms': 1001}, {'expires_ms': True},
                        {'subject': '0' * 64}, {'extra': 'unexpected'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                check(decision | changes)
        with self.assertRaises(ValueError):
            check(decision, text='Substituted reply')
        with self.assertRaises(ValueError):
            check(decision, now=950)

        registry = OutstandingAnalysisExchange(exchange)
        self.addCleanup(registry.retire)
        registry.claim(exchange, now_ms=900)
        registry.take_request_frame(exchange, now_ms=901)
        registry.confirm_request_delivery(exchange, now_ms=902)
        registry.feed_reply(exchange, encode_analysis_completed_frame(
            request_id=self.request_id, message=message), now_ms=903)
        registry.finish_reply_at_eof(exchange, now_ms=904)
        fields = registry.prepare_reply_inspection(exchange, now_ms=904)
        self.assertEqual(dict(fields), {
            'account_id': exchange.account_id, 'session_id': exchange.session_id,
            'subject': decision['subject'], 'message': message,
            'exchange_expiry': exchange.expires_ms,
        })
        with self.assertRaises(TypeError):
            fields['message'] = 'Substituted reply'
        wire = registry.prepare_reply_inspection_wire(exchange, now_ms=904)
        self.assertEqual(json.loads(wire), dict(fields))
        self.assertIn(b'caf\xc3\xa9\\n\\"quoted\\"', wire)
        with self.assertRaises(ValueError):
            registry.prepare_reply_inspection(replace(exchange), now_ms=904)
        registry.check_reply_inspection(
            exchange, json.dumps(decision).encode(), now_ms=905)
        registry.require_inspected_reply_current(exchange, now_ms=905)
        substituted = decision | {'subject': analysis_inspection_subject(
            exchange, message='Different reply')}
        with self.assertRaises(ValueError):
            registry.check_reply_inspection(
                exchange, json.dumps(substituted).encode(), now_ms=906)
        with self.assertRaises(ValueError):
            registry.require_reply_current(exchange, now_ms=907)

        second = OutstandingAnalysisExchange(exchange)
        self.addCleanup(second.retire)
        second.claim(exchange, now_ms=900)
        second.take_request_frame(exchange, now_ms=901)
        second.confirm_request_delivery(exchange, now_ms=902)
        second.feed_reply(exchange, encode_analysis_completed_frame(
            request_id=self.request_id, message=message), now_ms=903)
        second.finish_reply_at_eof(exchange, now_ms=904)
        second.check_reply_inspection(exchange, json.dumps(decision).encode(), now_ms=905)
        second.check_reply_inspection(
            exchange, json.dumps(decision | {'expires_ms': 975}).encode(), now_ms=906)
        second.require_inspected_reply_current(exchange, now_ms=949)
        with self.assertRaises(ValueError):
            second.check_reply_inspection(
                exchange, json.dumps(decision | {'expires_ms': 975}).encode(), now_ms=950)
        with self.assertRaises(ValueError):
            second.prepare_reply_inspection(exchange, now_ms=951)
        with self.assertRaises(ValueError):
            second.require_reply_current(exchange, now_ms=951)

    def test_inspection_subject_binds_text_request_and_scope(self):
        scope = dict(account_id='account-fixture', session_id='session:fixture',
                     epoch_id='epoch-fixture', request_id=self.request_id,
                     expires_ms=1000, message='Public request')
        exchange = prepare_analysis_exchange(**scope)
        subject = analysis_inspection_subject(exchange, message='Public reply')
        self.assertRegex(subject, r'^[0-9a-f]{64}$')
        self.assertEqual(subject, analysis_inspection_subject(
            prepare_analysis_exchange(**scope), message='Public reply'))
        self.assertNotEqual(subject, analysis_inspection_subject(
            exchange, message='Public reply!'))
        changes = dict(account_id='account-other', session_id='session:other',
                       epoch_id='epoch-other', request_id='b' * 32,
                       expires_ms=1001, message='Different request')
        for field, value in changes.items():
            with self.subTest(field=field):
                alternate = prepare_analysis_exchange(**(scope | {field: value}))
                self.assertNotEqual(subject, analysis_inspection_subject(
                    alternate, message='Public reply'))

    @unittest.skipUnless(os.sys.platform == 'linux', 'Owned endpoint requires Linux')
    def test_sender_retries_real_pipe_backpressure(self):
        import fcntl
        from supervisor_public_request_sender import send_owned_conversation_request
        from supervisor_request_endpoint import OwnedPublicRequestEndpoint

        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public fixture')
        registry = OutstandingAnalysisExchange(exchange)
        self.addCleanup(registry.retire)
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, reader)
        endpoint = OwnedPublicRequestEndpoint(writer)
        self.addCleanup(endpoint.close)
        capacity = fcntl.fcntl(writer, fcntl.F_SETPIPE_SZ, 4096)
        filler = b'x' * capacity
        self.assertEqual(os.write(writer, filler), capacity)
        binding = object()
        endpoint._attach(binding, writer)
        registry.claim(exchange, now_ms=900)
        calls = 0

        async def require_current(candidate):
            nonlocal calls
            self.assertIs(candidate, exchange)
            calls += 1
            if calls == 3:
                self.assertEqual(os.read(reader, capacity), filler)
            return 900 + calls

        run_sender(send_owned_conversation_request, endpoint, binding, registry,
                   exchange, require_current)
        self.assertEqual(calls, 5)
        self.assertEqual(os.read(reader, 4096), exchange.frame)
        self.assertEqual(os.read(reader, 1), b'')
        self.assertEqual(registry.next_reply_read_size(exchange, now_ms=906), 4)

    @unittest.skipUnless(os.sys.platform == 'linux', 'Owned endpoint requires Linux')
    def test_sender_cancellation_after_handoff_closes_writer(self):
        self.check_sender_interruption_after_handoff(asyncio.CancelledError)

    @unittest.skipUnless(os.sys.platform == 'linux', 'Owned endpoint requires Linux')
    def test_sender_deadline_after_handoff_closes_writer(self):
        self.check_sender_interruption_after_handoff(TimeoutError)

    def check_sender_interruption_after_handoff(self, expected_error):
        from supervisor_public_request_sender import send_owned_conversation_request
        from supervisor_request_endpoint import OwnedPublicRequestEndpoint

        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public fixture')
        registry = OutstandingAnalysisExchange(exchange)
        self.addCleanup(registry.retire)
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, reader)
        endpoint = OwnedPublicRequestEndpoint(writer)
        self.addCleanup(endpoint.close)
        binding = object()
        endpoint._attach(binding, writer)
        registry.claim(exchange, now_ms=900)
        calls = 0

        async def require_current(candidate):
            nonlocal calls
            self.assertIs(candidate, exchange)
            calls += 1
            if calls == 2:
                if expected_error is TimeoutError:
                    await asyncio.Future()
                raise asyncio.CancelledError
            return 901

        with self.assertRaises(expected_error):
            run_sender(send_owned_conversation_request, endpoint, binding, registry,
                       exchange, require_current, budget=0.2 if expected_error is TimeoutError else 2)
        self.assertEqual(calls, 2)
        self.assertEqual(os.read(reader, 1), b'')
        with self.assertRaises(ValueError):
            registry.require_claimed(exchange, now_ms=902)

    def test_expiry_or_revocation_after_handoff_blocks_first_write(self):
        if os.sys.platform != 'linux':
            self.skipTest('Owned request endpoint requires Linux')
        from supervisor_request_endpoint import OwnedPublicRequestEndpoint

        for revoked in (False, True):
            with self.subTest(revoked=revoked), ExitStack() as stack:
                exchange = prepare_analysis_exchange(
                    account_id='account-fixture', session_id='session:fixture',
                    epoch_id='epoch-fixture', request_id=self.request_id,
                    expires_ms=1000, message='Public fixture')
                registry = OutstandingAnalysisExchange(exchange)
                stack.callback(registry.retire)
                reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
                stack.callback(os.close, reader)
                endpoint = OwnedPublicRequestEndpoint(writer)
                stack.callback(endpoint.close)
                binding = object()
                endpoint._attach(binding, writer)
                registry.claim(exchange, now_ms=900)
                endpoint._begin_conversation(binding, registry, exchange, now_ms=901)
                if revoked:
                    registry.revoke(exchange)
                with self.assertRaises(ValueError):
                    endpoint._write_next(binding, exchange,
                                         now_ms=902 if revoked else 1000)
                self.assertEqual(os.read(reader, 1), b'')
                with self.assertRaises(ValueError):
                    registry.require_claimed(exchange, now_ms=902)

    def test_uncertain_writer_close_retires_exchange(self):
        if os.sys.platform != 'linux':
            self.skipTest('Owned request endpoint requires Linux')
        from supervisor_request_endpoint import OwnedPublicRequestEndpoint

        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public fixture')
        registry = OutstandingAnalysisExchange(exchange)
        self.addCleanup(registry.retire)
        read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, read_fd)
        endpoint = OwnedPublicRequestEndpoint(write_fd)
        self.addCleanup(endpoint.close)
        binding = object()
        endpoint._attach(binding, write_fd)
        registry.claim(exchange, now_ms=900)
        endpoint._begin_conversation(binding, registry, exchange, now_ms=901)
        self.assertTrue(endpoint._write_next(binding, exchange, now_ms=901))

        real_close = os.close

        def close_then_fail(fd):
            self.assertEqual(fd, write_fd)
            real_close(fd)
            raise OSError('Fixture lost close acknowledgement')

        with patch('supervisor_request_endpoint.os.close', side_effect=close_then_fail) as close:
            with self.assertRaises(OSError):
                endpoint._finish(binding, exchange, now_ms=901)
            endpoint.close()
            close.assert_called_once_with(write_fd)
        with self.assertRaises(ValueError):
            endpoint._confirm_conversation_delivery(binding, registry, exchange, now_ms=902)
        with self.assertRaises(ValueError):
            registry.require_claimed(exchange, now_ms=902)

    def test_owned_pipes_confirm_delivery_and_reply_eof(self):
        if not os.sys.platform.startswith('linux'):
            self.skipTest('Owned request endpoint requires Linux')
        from supervisor_request_endpoint import OwnedPublicRequestEndpoint
        from supervisor_public_response_reader import (
            exchange_owned_conversation, inspect_owned_conversation_reply,
        )
        from supervisor_pipe_binding import SupervisorPipeBinding
        from supervisor_child_lifecycle import SupervisorChildLifecycle

        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public fixture')
        registry = OutstandingAnalysisExchange(exchange)
        self.addCleanup(registry.retire)

        def pipe(stack):
            read_fd, write_fd = os.pipe()
            reader = stack.enter_context(os.fdopen(read_fd, 'rb', buffering=0))
            writer = stack.enter_context(os.fdopen(write_fd, 'wb', buffering=0))
            return reader, writer

        with ExitStack() as stack:
            request_reader, request_writer = pipe(stack)
            reply_reader, reply_writer = pipe(stack)
            outcome_reader, _ = pipe(stack)
            owned_fd = os.dup(request_writer.fileno())
            request_writer.close()
            os.set_blocking(owned_fd, False)
            endpoint = OwnedPublicRequestEndpoint(owned_fd)
            stack.callback(endpoint.close)
            os.set_blocking(reply_reader.fileno(), False)
            os.set_blocking(outcome_reader.fileno(), False)
            lifecycle = object.__new__(SupervisorChildLifecycle)
            stack.enter_context(patch.object(SupervisorChildLifecycle, 'current', return_value=True))
            stack.enter_context(patch.object(SupervisorChildLifecycle, 'close', return_value=None))

            async def unused_market_authority(*args):
                self.fail('Conversation called the market authority')

            binding = SupervisorPipeBinding(
                lifecycle=lifecycle,
                parent_fds=(owned_fd, reply_reader.fileno(), outcome_reader.fileno()),
                account_id=exchange.account_id, epoch_id=exchange.epoch_id,
                authorize_current=unused_market_authority, request_endpoint=endpoint)
            stack.callback(binding.close)
            async def require_current(candidate):
                self.assertIs(candidate, exchange)
                return 902

            frame = encode_analysis_completed_frame(
                request_id=self.request_id, message='Public reply')
            self.assertEqual(reply_writer.write(frame), len(frame))
            reply_writer.close()
            async def receive():
                return await exchange_owned_conversation(
                    binding, registry, exchange, require_current=require_current,
                    deadline=asyncio.get_running_loop().time() + 2)

            async def expire_during_validation():
                loop = asyncio.get_running_loop()
                tick = loop.time()

                def validate():
                    nonlocal tick
                    tick += 3
                    return True

                with (patch.object(loop, 'time', side_effect=lambda: tick),
                      patch.object(SupervisorPipeBinding, '_valid', side_effect=validate)):
                    with self.assertRaises(ValueError):
                        await receive()

            asyncio.run(expire_during_validation())
            self.assertFalse(binding._public_response_claimed)
            with self.assertRaises(BlockingIOError):
                os.set_blocking(request_reader.fileno(), False)
                os.read(request_reader.fileno(), 1)
            binding._epoch = 'epoch-other'
            with self.assertRaisesRegex(ValueError, '^SUPERVISED_PUBLIC_RESPONSE_REQUIRED$'):
                asyncio.run(receive())
            self.assertFalse(binding._public_response_claimed)
            with self.assertRaises(ValueError):
                registry.require_claimed(exchange, now_ms=900)
            binding._epoch = exchange.epoch_id
            record = asyncio.run(receive())
            self.assertTrue(binding._public_response_claimed)
            self.assertEqual(request_reader.read(), exchange.frame)
            self.assertEqual(record['message'], 'Public reply')
            async def inspect_reply(fields):
                self.assertEqual(fields['message'], 'Public reply')
                self.assertEqual(fields['subject'], analysis_inspection_subject(
                    exchange, message=fields['message']))
                return json.dumps({
                    'protocol': 'imortal-analysis-inspection-decision-v1',
                    'subject': fields['subject'], 'accepted': True, 'expires_ms': 950,
                }).encode()

            async def inspect(port=inspect_reply, *, wire=False):
                await inspect_owned_conversation_reply(
                    binding, registry, exchange, require_current=require_current,
                    inspect_reply=port, wire=wire,
                    deadline=asyncio.get_running_loop().time() + 2)

            async def inspect_with_duplicate(fields):
                async def unexpected_port(_):
                    self.fail('Duplicate inspection reached the bridge')

                with self.assertRaisesRegex(ValueError, '^ANALYSIS_CONVERSATION_FRAME_INVALID$'):
                    await inspect(unexpected_port)
                self.assertFalse(binding._closed)
                return await inspect_reply(fields)

            asyncio.run(inspect(inspect_with_duplicate))
            registry.require_inspected_reply_current(exchange, now_ms=902)

            async def inspect_wire_reply(wire):
                self.assertIs(type(wire), bytes)
                fields = json.loads(wire)
                self.assertEqual(tuple(fields), (
                    'account_id', 'session_id', 'subject', 'message', 'exchange_expiry',
                ))
                self.assertEqual(wire, json.dumps(
                    fields, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
                return await inspect_reply(fields)

            asyncio.run(inspect(inspect_wire_reply, wire=True))
            registry.require_inspected_reply_current(exchange, now_ms=902)

            async def inspect_different_reply(wire):
                fields = json.loads(wire)
                decision = json.loads(await inspect_reply(fields))
                decision['subject'] = analysis_inspection_subject(
                    exchange, message='Different public reply')
                return json.dumps(decision).encode()

            # The fixture's trusted clock stays at 902 during the broker call.
            # Avoid advancing the registry's clock ahead of that call.
            with self.assertRaisesRegex(ValueError, '^ANALYSIS_CONVERSATION_FRAME_INVALID$'):
                asyncio.run(inspect(inspect_different_reply, wire=True))
            self.assertTrue(binding._closed)
            with self.assertRaises(ValueError):
                registry.require_reply_current(exchange, now_ms=904)

    def test_revocation_is_bound_to_exact_exchange(self):
        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public fixture')
        registry = OutstandingAnalysisExchange(exchange)
        registry.claim(exchange, now_ms=900)
        registry.take_request_frame(exchange, now_ms=900)
        registry.confirm_request_delivery(exchange, now_ms=900)
        registry.feed_reply(exchange, encode_analysis_completed_frame(
            request_id=self.request_id, message='Public reply'), now_ms=900)
        with self.assertRaises(ValueError):
            registry.revoke(replace(exchange))
        self.assertEqual(registry.next_reply_read_size(exchange, now_ms=900), 1)
        registry.revoke(exchange)
        with self.assertRaises(ValueError):
            registry.finish_reply_at_eof(exchange, now_ms=900)
        with self.assertRaises(ValueError):
            registry.claim(exchange, now_ms=900)

    def test_clock_rollback_permanently_retires_exchange(self):
        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public fixture')
        registry = OutstandingAnalysisExchange(exchange)
        registry.claim(exchange, now_ms=900)
        registry.require_claimed(exchange, now_ms=950)
        with self.assertRaises(ValueError):
            registry.require_claimed(exchange, now_ms=949)
        with self.assertRaises(ValueError):
            registry.require_claimed(exchange, now_ms=951)

    def test_foreign_thread_cannot_claim_check_or_retire(self):
        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public fixture')
        registry = OutstandingAnalysisExchange(exchange)
        errors = []

        def attempt_operations(operations):
            for operation in operations:
                try:
                    operation()
                except ValueError as error:
                    errors.append(str(error))

        def run_on_foreign_thread(*operations):
            thread = Thread(target=attempt_operations, args=(operations,), daemon=True)
            thread.start()
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())

        run_on_foreign_thread(
            lambda: registry.claim(exchange, now_ms=999),
            lambda: registry.require_claimed(exchange, now_ms=1000),
            registry.retire,
        )
        self.assertEqual(errors, ['ANALYSIS_CONVERSATION_FRAME_INVALID'] * 3)
        registry.claim(exchange, now_ms=999)
        registry.require_claimed(exchange, now_ms=999)
        frame = encode_analysis_completed_frame(
            request_id=self.request_id, message='Public reply')
        registry.take_request_frame(exchange, now_ms=999)
        registry.confirm_request_delivery(exchange, now_ms=999)
        registry.feed_reply(exchange, frame, now_ms=999)
        reply = AnalysisConversationReply(exchange)
        reply.feed(frame)
        errors.clear()
        run_on_foreign_thread(reply.next_read_size, lambda: reply.feed(b'x'),
                              reply.finish_at_eof, reply.close)
        self.assertEqual(errors, ['ANALYSIS_CONVERSATION_FRAME_INVALID'] * 4)
        self.assertEqual(reply.next_read_size(), 1)
        self.assertEqual(registry.finish_reply_at_eof(
            exchange, now_ms=999)['message'], 'Public reply')
        registry.require_reply_current(exchange, now_ms=999)
        with self.assertRaises(ValueError):
            registry.next_reply_read_size(exchange, now_ms=999)
        with self.assertRaises(ValueError):
            registry.finish_reply_at_eof(exchange, now_ms=999)
        with self.assertRaises(ValueError):
            registry.require_reply_current(exchange, now_ms=1000)
        registry.retire()

    def setUp(self):
        self.frame, self.digest = prepare_analysis_request_frame(
            request_id=self.request_id, message='Public fixture')

    def test_exact_request_commitment(self):
        self.assertEqual(self.digest, hashlib.sha256(self.frame).hexdigest())
        record = parse_bound_analysis_request_frame(
            self.frame, expected_request_id=self.request_id,
            expected_frame_sha256=self.digest)
        self.assertEqual(record['message'], 'Public fixture')
        altered_frame = encode_analysis_request_frame(
            request_id=self.request_id, message='Different public fixture')
        with self.assertRaisesRegex(ValueError, '^ANALYSIS_CONVERSATION_FRAME_INVALID$'):
            parse_bound_analysis_request_frame(
                altered_frame, expected_request_id=self.request_id,
                expected_frame_sha256=self.digest)

    def test_exchange_preserves_exact_immutable_binding(self):
        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public fixture')
        self.assertEqual(exchange.frame, self.frame)
        self.assertEqual(exchange.frame_sha256, self.digest)
        with self.assertRaises(FrozenInstanceError):
            exchange.expires_ms = 2000
        for changes in ({'request_id': 'b' * 32}, {'frame_sha256': '0' * 64},
                        {'expires_ms': True}, {'session_id': ''},
                        {'account_id': 'account:fixture'}, {'epoch_id': 'EPOCH-FIXTURE'},
                        {'epoch_id': 'a' * 65}):
            with self.subTest(fields=tuple(changes)), self.assertRaises(ValueError):
                replace(exchange, **changes)

    def test_fragmented_frame_requires_eof(self):
        collector = AnalysisConversationFrameBuffer()
        self.assertEqual(collector.next_read_size(), 4)
        self.assertIsNone(collector.feed(self.frame[:2]))
        self.assertEqual(collector.next_read_size(), 2)
        self.assertIsNone(collector.feed(self.frame[2:]))
        self.assertEqual(collector.next_read_size(), 1)
        self.assertEqual(collector.finish_at_eof(), self.frame)

    def test_trailing_byte_permanently_closes_buffer(self):
        collector = AnalysisConversationFrameBuffer()
        collector.feed(self.frame)
        with self.assertRaises(ValueError):
            collector.feed(b'x')
        with self.assertRaises(ValueError):
            collector.finish_at_eof()

    def test_truncated_frame_denied_at_eof(self):
        collector = AnalysisConversationFrameBuffer()
        collector.feed(self.frame[:-1])
        with self.assertRaises(ValueError):
            collector.finish_at_eof()

    def test_completed_response_requires_outstanding_request_id(self):
        frame = encode_analysis_completed_frame(
            request_id=self.request_id, message='Public reply')
        record = parse_analysis_response_frame(frame, expected_request_id=self.request_id)
        self.assertEqual(record['message'], 'Public reply')
        with self.assertRaises(ValueError):
            parse_analysis_response_frame(frame, expected_request_id='b' * 32)

    def test_reply_collector_binds_exchange_and_finishes_once(self):
        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public fixture')
        for request_id in (self.request_id, 'b' * 32):
            with self.subTest(request_id=request_id):
                reply = AnalysisConversationReply(exchange)
                frame = encode_analysis_completed_frame(
                    request_id=request_id, message='Public reply')
                self.assertIsNone(reply.feed(frame[:4]))
                self.assertIsNone(reply.feed(frame[4:]))
                if request_id == self.request_id:
                    self.assertEqual(reply.finish_at_eof()['message'], 'Public reply')
                else:
                    with self.assertRaises(ValueError):
                        reply.finish_at_eof()
                with self.assertRaises(ValueError):
                    reply.finish_at_eof()

    def test_unavailable_response_requires_fixed_reason(self):
        frame = encode_analysis_unavailable_frame(
            request_id=self.request_id, reason='revoked')
        record = parse_analysis_response_frame(frame, expected_request_id=self.request_id)
        self.assertEqual(record['reason'], 'revoked')
        with self.assertRaises(ValueError):
            encode_analysis_unavailable_frame(
                request_id=self.request_id, reason='Arbitrary provider error')

    def test_registry_claims_exact_exchange_and_retires_at_expiry(self):
        exchange = prepare_analysis_exchange(
            account_id='account-fixture', session_id='session:fixture',
            epoch_id='epoch-fixture', request_id=self.request_id,
            expires_ms=1000, message='Public fixture')
        registry = OutstandingAnalysisExchange(exchange)
        with self.assertRaises(ValueError):
            registry.claim(replace(exchange), now_ms=999)
        self.assertIsNone(registry.claim(exchange, now_ms=999))
        with self.assertRaises(ValueError):
            registry.claim(exchange, now_ms=999)
        registry.require_claimed(exchange, now_ms=999)
        with self.assertRaises(ValueError):
            registry.next_reply_read_size(exchange, now_ms=999)
        self.assertEqual(registry.take_request_frame(exchange, now_ms=999), exchange.frame)
        with self.assertRaises(ValueError):
            registry.take_request_frame(exchange, now_ms=999)
        with self.assertRaises(ValueError):
            registry.next_reply_read_size(exchange, now_ms=999)
        registry.confirm_request_delivery(exchange, now_ms=999)
        with self.assertRaises(ValueError):
            registry.confirm_request_delivery(exchange, now_ms=999)
        registry.feed_reply(exchange, encode_analysis_completed_frame(
            request_id=self.request_id, message='Public reply'), now_ms=999)
        with self.assertRaises(ValueError):
            registry.finish_reply_at_eof(exchange, now_ms=1000)
        with self.assertRaises(ValueError):
            registry.next_reply_read_size(exchange, now_ms=999)
        with self.assertRaises(ValueError):
            registry.claim(exchange, now_ms=999)
