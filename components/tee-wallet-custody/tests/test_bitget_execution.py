"""Offline regression for Bitget order reconciliation."""
import unittest
import ssl
from pathlib import Path
from tempfile import TemporaryDirectory

from imortal_custody.anchored_records import AnchoredPrivateRecordRepository
from imortal_custody.bitget_execution import (
    CANCEL_PATH, CANCEL_ROUTE, ORDER_PATH, ORDER_ROUTE, ORIGIN, STATUS_PATH, STATUS_ROUTE,
    BitgetCredentialRouter, BitgetExecutionCredentials, BitgetExecutionTransportBinding,
    _reservation_is_current,
    bind_cancel_response_validator, bind_order_response_validator, bind_status_response_validator,
    cancel_recorded_order, commit_order_acknowledgement, commit_order_reconciliation,
    project_order_status, public_execution_result, recover_recorded_order,
    reserve_order_record, submit_recorded_order,
)
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.bitget_permission_evidence import (
    BitgetPermissionCredentials, snapshot_bitget_authentication_headers,
)
from imortal_custody.journal import AuthorizationJournal, GENESIS
from imortal_custody.private_records import RecordScope
from imortal_custody.trading_operations import public_result


class BitgetOrderStatusTests(unittest.TestCase):
    def test_authentication_headers_match_signed_timestamp_and_are_detached(self):
        headers = {'access-key': 'fixture-key-label', 'access-sign': 'fixture-signature-label',
                   'access-passphrase': 'fixture-passphrase-label', 'access-timestamp': '1000'}
        for value in ('999', '01000', '1000 ', 1000):
            with self.subTest(value=value), self.assertRaises(ValueError):
                snapshot_bitget_authentication_headers(
                    {**headers, 'access-timestamp': value}, timestamp_ms=1000,
                )
        for candidate in ({**headers, 'authorization': 'extra'},
                          {**headers, 'access-sign': 'invalid\nvalue'},
                          {name: value for name, value in headers.items() if name != 'access-key'}):
            with self.assertRaises(ValueError):
                snapshot_bitget_authentication_headers(candidate, timestamp_ms=1000)
        accepted = snapshot_bitget_authentication_headers(headers, timestamp_ms=1000)
        self.assertEqual(accepted, headers)
        headers['access-timestamp'] = '999'
        self.assertEqual(accepted['access-timestamp'], '1000')

    def test_verified_bitget_results_match_the_shared_gateway_wire(self):
        client = '00000000-0000-0000-0000-000000000004'
        acknowledgement = {'orderId': '42', 'clientOid': client}
        for action in ('exchange.order', 'exchange.cancel'):
            self.assertEqual(public_result(action, 'bitget', public_execution_result(action, acknowledgement)),
                             {'id': '42'})
        status = dict(acknowledgement, status='partially_filled', size='1', baseVolume='0.25')
        mapped = public_execution_result('exchange.status', status, market='BTC/USDT', owned_symbol='BTCUSDT')
        self.assertEqual(public_result('exchange.status', 'bitget', mapped),
                         {'id': '42', 'symbol': 'BTC/USDT', 'status': 'open',
                          'filled': 0.25, 'remaining': 0.75})
        with self.assertRaises(CustodyDenied):
            public_execution_result('exchange.status', status, market='ETH/USDT', owned_symbol='BTCUSDT')
        for state, fill in (('cancelled', '1.00'), ('filled', '0.99'), ('live', '0.25')):
            with self.subTest(state=state, fill=fill), self.assertRaises(CustodyDenied):
                public_execution_result('exchange.status', dict(status, status=state, baseVolume=fill),
                                        market='BTC/USDT', owned_symbol='BTCUSDT')

    def test_execution_signer_is_separate_from_permission_credential(self):
        def forbidden(*args, **kwargs):
            self.fail('execution credential callback ran before acceptance')

        refs = [f'00000000-0000-0000-0000-{n:012d}' for n in range(1, 6)]
        main = RecordScope(refs[0], refs[1], refs[2], 1, 'connection')
        trading = RecordScope(refs[0], refs[3], refs[4], 1, 'connection')
        arguments = dict(main_scope=main, subject_digest='a' * 64,
                         binding_for_egress=forbidden, clock_ms=forbidden, sign_headers=forbidden)
        with self.assertRaisesRegex(CustodyDenied, 'EXECUTION_CREDENTIAL_BINDING_REQUIRED'):
            BitgetExecutionCredentials(trading_scope=main, **arguments)
        credentials = BitgetExecutionCredentials(trading_scope=trading, **arguments)
        permission_args = dict(subaccount_uid='123', binding_for_egress=forbidden,
                               clock_ms=forbidden, sign_headers=forbidden,
                               main_scope=main, trading_scope=trading)
        for invalid in (main, RecordScope(refs[1], refs[3], refs[4], 1, 'connection'),
                        RecordScope(refs[0], refs[3], refs[2], 1, 'connection')):
            with self.subTest(invalid=invalid), self.assertRaises(CustodyDenied):
                BitgetPermissionCredentials(subject_digest='a' * 64,
                                            **dict(permission_args, trading_scope=invalid))
        wrong = BitgetPermissionCredentials(subject_digest='b' * 64, **permission_args)
        with self.assertRaisesRegex(CustodyDenied, '^BITGET_CREDENTIAL_ROUTER_REQUIRED$'):
            BitgetCredentialRouter(permission=wrong, execution=credentials)
        permission = BitgetPermissionCredentials(subject_digest='a' * 64, **permission_args)
        rotated = RecordScope(main.tenant_ref, main.record_ref, main.key_ref, 2, 'connection')
        stale = BitgetPermissionCredentials(subject_digest='a' * 64,
                                           **dict(permission_args, main_scope=rotated))
        with self.assertRaisesRegex(CustodyDenied, '^BITGET_CREDENTIAL_ROUTER_REQUIRED$'):
            BitgetCredentialRouter(permission=stale, execution=credentials)
        router = BitgetCredentialRouter(permission=permission, execution=credentials)
        payload = dict(symbol='BTCUSDT', side='buy', orderType='limit', force='ioc',
                       size='1', price='10', clientOid=refs[3], requestTime='1000',
                       receiveWindow='5000')
        request = dict(protocol='imortal-egress-request-v1', route=ORDER_ROUTE, origin=ORIGIN,
                       method='POST', path=ORDER_PATH, classification='private-user',
                       payload_digest=digest(payload), subject_digest='a' * 64, policy_digest='b' * 64)
        pins = dict(peer_ip='8.8.8.8', certificate_sha256='c' * 64, policy_digest='b' * 64)
        binding = BitgetExecutionTransportBinding(
            credentials=router, request=request, payload=payload, pins=pins, now_ms=1000,
        )
        self.assertEqual(set(binding.routes), {ORDER_ROUTE})
        self.assertTrue(binding.validate_request(request, payload))
        self.assertFalse(binding.validate_request(request, dict(payload, size='2')))
        query = {'clientOid': payload['clientOid']}
        status_request = dict(request, route=STATUS_ROUTE, method='GET', path=STATUS_PATH,
                              payload_digest=digest(query))
        record = dict(request=request, payload=payload, market='BTC/USDT', provider_order_id=None,
                      status=None, base_volume='0')
        status_binding = BitgetExecutionTransportBinding(
            credentials=router, request=status_request, payload=query, pins=pins,
            now_ms=1000, record=record,
        )
        order = dict(orderId='42', clientOid=payload['clientOid'], symbol='BTCUSDT',
                     orderType='limit', side='buy', size='1', price='10',
                     baseVolume='1', status='filled')
        for user_id in (None, '124', 123):
            with self.subTest(user_id=user_id), self.assertRaisesRegex(
                CustodyDenied, '^BITGET_ORDER_STATUS_BINDING_REQUIRED$',
            ):
                status_binding.validate_response(
                    status_request, {'code': '00000', 'data': [dict(order, userId=user_id)]},
                )
        self.assertEqual(status_binding.validate_response(
            status_request, {'code': '00000', 'data': [dict(order, userId='123')]},
        ), {'code': '00000', 'data': [order]})
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        ports = dict(authority=object(), context=context, route_authority=forbidden,
                     disclosure=object(), inspection=object())
        broker = binding.build_broker(**ports)
        self.assertEqual(set(broker.routes), {ORDER_ROUTE})
        self.assertIs(broker.transport.credentials, router)
        self.assertEqual(broker.describe(route=ORDER_ROUTE, method='POST', path=ORDER_PATH,
                                         payload=payload, classification='private-user',
                                         subject_digest='a' * 64), request)
        with self.assertRaisesRegex(CustodyDenied, '^BITGET_EXECUTION_TRANSPORT_BINDING_REQUIRED$'):
            binding.build_broker(**dict(ports, disclosure=None))
        for changed in (dict(request, policy_digest='d' * 64), dict(request, subject_digest='d' * 64)):
            with self.assertRaisesRegex(CustodyDenied, '^BITGET_EXECUTION_TRANSPORT_BINDING_REQUIRED$'):
                BitgetExecutionTransportBinding(
                    credentials=router, request=changed, payload=payload, pins=pins, now_ms=1000,
                )
        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            router.headers_for({'route': ORDER_ROUTE}, authorize=forbidden)
        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            credentials.headers_for({'route': ORDER_ROUTE, 'subject_digest': 'a' * 64},
                                    authorize=forbidden)

    def test_cancel_response_requires_the_exact_current_order_and_request(self):
        client = '00000000-0000-0000-0000-000000000004'
        payload = {'symbol': 'BTCUSDT', 'orderId': '42', 'tpslType': 'normal'}
        request = dict(protocol='imortal-egress-request-v1', route=CANCEL_ROUTE, origin=ORIGIN,
                       method='POST', path=CANCEL_PATH, classification='private-user',
                       payload_digest=digest(payload), subject_digest='b' * 64, policy_digest='c' * 64)
        order = dict(symbol='BTCUSDT', side='buy', orderType='limit', force='ioc',
                     size='1', price='10', clientOid=client, requestTime='1000', receiveWindow='5000')
        original = dict(request, route=ORDER_ROUTE, path=ORDER_PATH, payload_digest=digest(order))
        record = dict(request=original, payload=order, market='BTC/USDT',
                      provider_order_id='42', status='live', base_volume='0')
        validate = bind_cancel_response_validator(request, payload, record=record)
        reply = {'code': '00000', 'data': {'orderId': '42', 'clientOid': client}}
        self.assertEqual(validate(request, reply), reply['data'])
        partial = dict(record, status='partially_filled', base_volume='0.5')
        self.assertEqual(bind_cancel_response_validator(request, payload, record=partial)(request, reply),
                         reply['data'])
        with self.assertRaisesRegex(CustodyDenied, '^BITGET_CANCEL_RESPONSE_BINDING_REQUIRED$'):
            validate(dict(request, policy_digest='d' * 64), reply)
        denied_records = (
            dict(record, status='filled'),
            dict(record, status='cancelled'),
            dict(record, base_volume='0.5'),
            dict(record, status='partially_filled'),
            dict(record, status='partially_filled', base_volume='1'),
            dict(record, provider_order_id='43'),
            dict(record, request=dict(original, subject_digest='d' * 64)),
            dict(record, payload=dict(order, price='11')),
            dict(record, request=dict(original, route=CANCEL_ROUTE)),
        )
        for denied_record in denied_records:
            with self.subTest(record=denied_record), self.assertRaisesRegex(
                CustodyDenied, '^BITGET_CANCEL_RESPONSE_BINDING_REQUIRED$',
            ):
                bind_cancel_response_validator(request, payload, record=denied_record)
        with self.assertRaisesRegex(CustodyDenied, '^BITGET_CANCEL_ACKNOWLEDGEMENT_UNCERTAIN_DO_NOT_RETRY$'):
            validate(request, {'code': '00000', 'data': dict(reply['data'], orderId='43')})

    def test_cancel_requires_signing_acceptance_before_callbacks(self):
        def forbidden(*args, **kwargs):
            self.fail('cancellation callback executed before signing acceptance')

        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            cancel_recorded_order(
                outbound=None, egress=None, records=None, scope=None, credential_ref=None,
                request=None, payload=None, prepare_egress=forbidden, authorize=forbidden,
            )

    def test_recovery_requires_signing_acceptance_before_callbacks(self):
        def forbidden(*args, **kwargs):
            self.fail('recovery callback executed before signing acceptance')

        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            recover_recorded_order(
                egress=None, records=None, scope=None, request=None, payload=None, market=None,
                prepare_egress=forbidden, authorize=forbidden,
            )

    def test_placement_response_is_bound_to_the_exact_egress_request(self):
        client = '00000000-0000-0000-0000-000000000004'
        payload = dict(symbol='BTCUSDT', side='buy', orderType='limit', force='ioc',
                       size='1', price='10', clientOid=client, requestTime='1000', receiveWindow='5000')
        request = dict(protocol='imortal-egress-request-v1', route=ORDER_ROUTE, origin=ORIGIN,
                       method='POST', path=ORDER_PATH, classification='private-user',
                       payload_digest=digest(payload), subject_digest='b' * 64, policy_digest='c' * 64)
        expected_request = dict(request)
        validate = bind_order_response_validator(request, payload, now_ms=1000)
        request['policy_digest'] = 'd' * 64
        payload['clientOid'] = 'changed'
        reply = {'code': '00000', 'data': {'orderId': '42', 'clientOid': client}}
        self.assertEqual(validate(expected_request, reply), reply['data'])
        for changed in (request, dict(expected_request, subject_digest='e' * 64),
                        dict(expected_request, payload_digest='f' * 64)):
            with self.assertRaisesRegex(CustodyDenied, '^BITGET_ORDER_RESPONSE_BINDING_REQUIRED$'):
                validate(changed, reply)

    def test_submission_requires_signing_acceptance_before_callbacks(self):
        def forbidden(*args, **kwargs):
            self.fail('submission callback executed before signing acceptance')

        with self.assertRaisesRegex(CustodyDenied, '^TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED$'):
            submit_recorded_order(
                outbound=None, egress=None, records=None, scope=None, credential_ref=None,
                request=None, payload=None, market=None, prepare_egress=forbidden, clock_ms=forbidden,
                authorize=forbidden,
            )

    def test_recovered_order_survives_reopen_and_stale_revision_denies(self):
        class Anchor:
            checkpoint = {'sequence': 0, 'head': GENESIS}

            def read(self, stream):
                return dict(self.checkpoint)

            def compare_and_swap(self, stream, old, new):
                if old != self.checkpoint:
                    return False
                self.checkpoint = dict(new)
                return True

        class PublicFixtureCodec:
            def _authorize(self, scope, operation):
                return None

            def seal(self, scope, value):
                return {'public_fixture': value}

            def open(self, scope, envelope):
                return envelope['public_fixture']

        tenant, record, key, client = (
            f'00000000-0000-0000-0000-{value:012d}' for value in range(1, 5)
        )
        scope = RecordScope(tenant, record, key, 1, 'transaction')
        payload = dict(symbol='BTCUSDT', side='buy', orderType='limit', force='ioc',
                       size='1', price='10', clientOid=client, requestTime='1000', receiveWindow='5000')
        request = dict(protocol='imortal-egress-request-v1', route=ORDER_ROUTE, origin=ORIGIN,
                       method='POST', path=ORDER_PATH, classification='private-user',
                       payload_digest=digest(payload), subject_digest='b' * 64)
        query = {'clientOid': client}
        status_request = dict(request, route=STATUS_ROUTE, method='GET', path=STATUS_PATH,
                              payload_digest=digest(query), policy_digest='c' * 64)
        row = dict(orderId='42', clientOid=client, symbol='BTCUSDT', orderType='limit',
                   side='buy', size='1', price='10', baseVolume='1', status='filled')
        response = {'code': '00000', 'data': [row]}
        anchor, codec = Anchor(), PublicFixtureCodec()

        with TemporaryDirectory() as directory:
            path = Path(directory).resolve() / 'fixture.sqlite'
            journal = AuthorizationJournal(path, stream='a' * 64, anchor=anchor, bootstrap=True)
            try:
                repository = AnchoredPrivateRecordRepository(journal=journal, codec=codec)
                calls = []

                def unexpected_callback():
                    calls.append('called')
                    raise RuntimeError('unexpected preflight callback')

                invalid_reservations = (
                    (object(), scope, request),
                    (repository, RecordScope(tenant, record, key, 2, 'transaction'), request),
                    (repository, RecordScope(tenant, record, key, 1, 'connection'), request),
                    (repository, scope, dict(request, subject_digest='not-a-digest')),
                )
                for store, candidate_scope, candidate_request in invalid_reservations:
                    with self.subTest(scope=candidate_scope), self.assertRaisesRegex(
                        CustodyDenied, 'RESERVATION_UNCERTAIN_DO_NOT_SEND',
                    ):
                        reserve_order_record(
                            store, candidate_scope, candidate_request, payload, market='BTC/USDT',
                            clock_ms=unexpected_callback, authorize=unexpected_callback,
                        )
                self.assertEqual(calls, [])
                self.assertEqual(anchor.checkpoint['sequence'], 0)
                with self.assertRaisesRegex(CustodyDenied, 'RESERVATION_UNCERTAIN_DO_NOT_SEND'):
                    reserve_order_record(repository, scope, request, payload, market='ETH/USDT',
                                         clock_ms=unexpected_callback, authorize=unexpected_callback)
                self.assertEqual(calls, [])
                for samples in ((1001, 1000), (1000, 6000)):
                    with self.subTest(clock_samples=samples):
                        with self.assertRaisesRegex(CustodyDenied, 'RESERVATION_UNCERTAIN_DO_NOT_SEND'):
                            reserve_order_record(
                                repository, scope, request, payload, market='BTC/USDT',
                                clock_ms=iter(samples).__next__,
                                authorize=lambda: True,
                            )
                        self.assertEqual(anchor.checkpoint['sequence'], 0)
                self.assertEqual(reserve_order_record(
                    repository, scope, request, payload, market='BTC/USDT', clock_ms=lambda: 1000,
                    authorize=lambda: True,
                ), scope)
                with self.assertRaisesRegex(CustodyDenied, 'RESERVATION_UNCERTAIN_DO_NOT_SEND'):
                    reserve_order_record(
                        repository, scope, request, payload, market='BTC/USDT', clock_ms=lambda: 1000,
                        authorize=lambda: True,
                    )
                validate_status = bind_status_response_validator(
                    status_request, query, record=repository.read(scope), expected_account_uid='123',
                )
                stored = repository.read(scope)
                self.assertTrue(_reservation_is_current(
                    repository, scope, request, payload, market='BTC/USDT', authorize=lambda: True,
                ))
                self.assertFalse(_reservation_is_current(
                    repository, scope, request, payload, market='BT/CUSDT', authorize=lambda: True,
                ))
                self.assertFalse(_reservation_is_current(
                    repository, scope, request, dict(payload, size='2'),
                    market='BTC/USDT', authorize=lambda: True,
                ))
                self.assertFalse(_reservation_is_current(
                    repository, scope, request, payload, market='BTC/USDT',
                    authorize=iter((True, False)).__next__,
                ))
                invalid_records = (
                    {key: value for key, value in stored.items() if key != 'market'},
                    dict(stored, market='ETH/USDT'),
                    dict(stored, payload=dict(stored['payload'], price='11')),
                    dict(stored, status='live', base_volume='0.1'),
                )
                for invalid in invalid_records:
                    with self.subTest(record=invalid), self.assertRaisesRegex(
                        CustodyDenied, '^BITGET_ORDER_STATUS_BINDING_REQUIRED$',
                    ):
                        bind_status_response_validator(
                            status_request, query, record=invalid, expected_account_uid='123',
                        )
                projected = validate_status(status_request, {'code': '00000', 'data': [
                    dict(row, userId='123'),
                ]})
                self.assertEqual(projected, response)
                with self.assertRaisesRegex(CustodyDenied, '^BITGET_ORDER_STATUS_BINDING_REQUIRED$'):
                    validate_status(dict(status_request, policy_digest='d' * 64), response)
                with self.assertRaisesRegex(CustodyDenied, 'COMMIT_UNCERTAIN_DO_NOT_RETRY'):
                    commit_order_reconciliation(
                        repository, scope, response,
                        request=dict(status_request, subject_digest='c' * 64),
                        payload=query, authorize=lambda: True,
                    )
                self.assertEqual(anchor.checkpoint['sequence'], 1)
                mutable_query = dict(query)
                mutable_reply = projected

                def mutate_inputs():
                    mutable_query['clientOid'] = 'changed'
                    mutable_reply['data'][0]['orderId'] = '99'
                    return True

                self.assertEqual(commit_order_reconciliation(
                    repository, scope, mutable_reply, request=status_request,
                    payload=mutable_query, authorize=mutate_inputs,
                )['orderId'], '42')
                with self.assertRaisesRegex(CustodyDenied, '^PRIVATE_RECORD_NOT_CURRENT$'):
                    _reservation_is_current(
                        repository, scope, request, payload, market='BTC/USDT', authorize=lambda: True,
                    )
            finally:
                journal.close()

            journal = AuthorizationJournal(path, stream='a' * 64, anchor=anchor)
            try:
                repository = AnchoredPrivateRecordRepository(journal=journal, codec=codec)
                recovered = repository.read(RecordScope(tenant, record, key, 2, 'transaction'))
                self.assertEqual((recovered['provider_order_id'], recovered['status'], recovered['market']),
                                 ('42', 'filled', 'BTC/USDT'))
                with self.assertRaisesRegex(CustodyDenied, 'COMMIT_UNCERTAIN_DO_NOT_RETRY'):
                    commit_order_reconciliation(repository, scope, response, request=status_request,
                                                payload=query, authorize=lambda: True)
                self.assertEqual(anchor.checkpoint['sequence'], 2)
                next_scope = RecordScope('00000000-0000-0000-0000-000000000007',
                                         '00000000-0000-0000-0000-000000000005',
                                         '00000000-0000-0000-0000-000000000008', 1, 'transaction')
                next_client = '00000000-0000-0000-0000-000000000006'
                next_payload = dict(payload, clientOid=next_client)
                next_request = dict(request, payload_digest=digest(next_payload), subject_digest='d' * 64)
                reserve_order_record(repository, next_scope, next_request, next_payload,
                                     market='BTC/USDT', clock_ms=lambda: 1000, authorize=lambda: True)
                acknowledgement = {'orderId': '43', 'clientOid': next_client}
                with self.assertRaisesRegex(CustodyDenied, 'ACKNOWLEDGEMENT_COMMIT_UNCERTAIN'):
                    commit_order_acknowledgement(
                        repository, RecordScope(tenant, next_scope.record_ref, key, 1, 'transaction'),
                        request=next_request, payload=next_payload, market='BTC/USDT',
                        acknowledgement=acknowledgement, authorize=lambda: True,
                    )
                with self.assertRaisesRegex(CustodyDenied, 'ACKNOWLEDGEMENT_COMMIT_UNCERTAIN'):
                    commit_order_acknowledgement(
                        repository, next_scope, request=next_request, payload=next_payload, market='BTC/USDT',
                        acknowledgement=dict(acknowledgement, clientOid=client), authorize=lambda: True,
                    )
                with self.assertRaisesRegex(CustodyDenied, 'ACKNOWLEDGEMENT_COMMIT_UNCERTAIN'):
                    commit_order_acknowledgement(
                        repository, next_scope, request=next_request, payload=next_payload, market='BT/CUSDT',
                        acknowledgement=acknowledgement, authorize=lambda: True,
                    )
                self.assertEqual(anchor.checkpoint['sequence'], 3)
                self.assertEqual(commit_order_acknowledgement(
                    repository, next_scope, request=next_request, payload=next_payload, market='BTC/USDT',
                    acknowledgement=acknowledgement, authorize=lambda: True,
                ), acknowledgement)
                saved = repository.read(RecordScope(next_scope.tenant_ref, next_scope.record_ref,
                                                    next_scope.key_ref, 2, 'transaction'))
                self.assertEqual((saved['provider_order_id'], saved['status']), ('43', None))
                original = repository.read(RecordScope(tenant, record, key, 2, 'transaction'))
                self.assertEqual((original['provider_order_id'], original['status']), ('42', 'filled'))
            finally:
                journal.close()

    def test_reconciliation_preserves_order_and_terminal_fills(self):
        client_id = '00000000-0000-0000-0000-000000000001'
        ownership = dict(owned_order_id='42', owned_client_oid=client_id,
                         owned_symbol='BTCUSDT', owned_side='buy',
                         owned_size='1', owned_price='10')

        def project(status, fill, previous_status, previous_fill):
            row = dict(orderId='42', clientOid=client_id, symbol='BTCUSDT',
                       orderType='limit', side='buy', size='1', price='10',
                       baseVolume=fill, status=status)
            return project_order_status({'code': '00000', 'data': [row]}, **ownership,
                                        previous_status=previous_status,
                                        previous_base_volume=previous_fill)

        cases = (
            ('partially_filled', '0.6', 'partially_filled', '0.3', True),
            ('cancelled', '0.6', 'partially_filled', '0.6', True),
            ('cancelled', '0', 'live', '0', True),
            ('cancelled', '1.00', 'partially_filled', '0.6', False),
            ('cancelled', '1', 'cancelled', '1', False),
            ('filled', '1.00', 'filled', '1', True),
            ('partially_filled', '0.3', 'partially_filled', '0.6', False),
            ('filled', '1', 'cancelled', '0.6', False),
            ('cancelled', '0.7', 'cancelled', '0.6', False),
            ('live', '0', 'filled', '1', False),
            ('partially_filled', '0.6', None, '0.3', False),
            ('partially_filled', '0.6', 'live', '0.3', False),
            ('partially_filled', '0.6', 'partially_filled', '0', False),
            ('filled', '1', 'partially_filled', '1', False),
        )
        for status, fill, previous_status, previous_fill, allowed in cases:
            with self.subTest(status=status, fill=fill, previous_status=previous_status,
                              previous_fill=previous_fill):
                if allowed:
                    self.assertEqual(project(status, fill, previous_status, previous_fill),
                                     {'orderId': '42', 'clientOid': client_id, 'status': status,
                                      'size': '1', 'baseVolume': fill})
                else:
                    with self.assertRaisesRegex(CustodyDenied, '^BITGET_ORDER_STATUS_UNCERTAIN$'):
                        project(status, fill, previous_status, previous_fill)
