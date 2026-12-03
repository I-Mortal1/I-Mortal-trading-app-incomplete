"""Offline tests for the Bitget native command boundary."""
import unittest

from imortal_custody.bitget_command import ACTIONS, translate_bitget_command
from imortal_custody.common import CustodyDenied, digest


class BitgetCommandTests(unittest.TestCase):
    def setUp(self):
        self.command = dict(protocol='imortal-tee-trading-command-v1',
                            requestId='00000000-0000-0000-0000-000000000001',
                            action='exchange.order', exchangeId='bitget',
                            credentialRef='fixture-ref', bindingHash='a' * 64,
                            parameters=dict(id='00000000-0000-0000-0000-000000000002',
                                            market='BTC/USDT', side='buy', amount='1.25', price='10'))
        self.binding = dict(subject=dict(account_ref='b' * 64, device_ref='c' * 64,
                                         grant_ref='d' * 64, session_ref='e' * 64),
                            credential_ref='fixture-ref', binding_hash='a' * 64,
                            venue_account_ref='f' * 64, market='BTC/USDT', symbol='BTCUSDT',
                            expires_at=200, allowed_actions=sorted(ACTIONS))

    def test_order_preserves_exact_market_and_commitments(self):
        result = translate_bitget_command(self.command, self.binding, now=100)
        intent = result['intent']
        self.assertEqual(intent['parameters'], dict(client_order_id=self.command['parameters']['id'],
                         market='BTC/USDT', symbol='BTCUSDT', side='buy', size='1.25', price='10'))
        self.assertEqual(intent['expires_at'], 160)
        self.assertEqual(result['request']['intent_digest'], digest(intent))
        self.assertEqual(result['request']['command_digest'], digest(self.command))
        self.assertEqual(result['request']['subject_digest'], digest(self.binding['subject']))
        self.assertEqual(result['request']['intent_ref'], result['intent_ref'])

    def test_order_and_cancel_slots_survive_rotation_and_are_account_scoped(self):
        for action in ('exchange.order', 'exchange.cancel'):
            command = dict(self.command, action=action)
            if action == 'exchange.cancel':
                command['parameters'] = {'orderId': '42', 'market': 'BTC/USDT'}
            original = translate_bitget_command(command, self.binding, now=100)
            rotated = dict(self.binding, credential_ref='rotated-ref', binding_hash='8' * 64,
                           subject=dict(self.binding['subject'], session_ref='9' * 64))
            retry = dict(command, requestId='00000000-0000-0000-0000-000000000003',
                         credentialRef='rotated-ref', bindingHash='8' * 64)
            successor = translate_bitget_command(retry, rotated, now=105)
            self.assertEqual(successor['intent_ref'], original['intent_ref'])
            self.assertNotEqual(successor['request']['subject_digest'], original['request']['subject_digest'])
            other = translate_bitget_command(
                retry, dict(rotated, venue_account_ref='7' * 64), now=105,
            )
            self.assertNotEqual(other['intent_ref'], original['intent_ref'])

    def test_read_actions_are_request_scoped(self):
        for action in ('exchange.probe', 'exchange.permissions', 'exchange.status'):
            parameters = {'orderId': '42', 'market': 'BTC/USDT'} if action == 'exchange.status' else {}
            command = dict(self.command, action=action, parameters=parameters)
            result = translate_bitget_command(command, self.binding, now=100)
            retry = dict(command, requestId='00000000-0000-0000-0000-000000000003')
            self.assertNotEqual(result['intent_ref'],
                                translate_bitget_command(retry, self.binding, now=100)['intent_ref'])
            self.assertEqual(result['intent']['parameters'],
                             {'order_id': '42', 'market': 'BTC/USDT', 'symbol': 'BTCUSDT'}
                             if action == 'exchange.status' else {})

    def test_substituted_bindings_and_malformed_commands_fail_closed(self):
        invalid = (
            (dict(self.command, exchangeId='kraken'), self.binding),
            (dict(self.command, bindingHash='0' * 64), self.binding),
            (self.command, dict(self.binding, credential_ref='other-ref')),
            (self.command, dict(self.binding, expires_at=100)),
            (self.command, dict(self.binding, allowed_actions=['exchange.permissions'])),
            (self.command, dict(self.binding, allowed_actions=['exchange.order'] * 2)),
            (dict(self.command, parameters=dict(self.command['parameters'], market='BT/CUSDT')), self.binding),
            (dict(self.command, parameters=dict(self.command['parameters'], price='1e2')), self.binding),
            (dict(self.command, parameters=dict(self.command['parameters'], amount=1)), self.binding),
            (dict(self.command, parameters=dict(self.command['parameters'], force='gtc')), self.binding),
            (dict(self.command, action='exchange.cancel',
                  parameters={'orderId': '0042', 'market': 'BTC/USDT'}), self.binding),
        )
        for command, binding in invalid:
            with self.subTest(action=command['action']), self.assertRaisesRegex(
                CustodyDenied, '^BITGET_NATIVE_COMMAND_REJECTED$',
            ):
                translate_bitget_command(command, binding, now=100)
