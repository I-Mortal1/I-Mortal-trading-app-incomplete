"""Translate native Bitget commands using a current protected enrollment snapshot."""
import re

from .bitget_execution import _ORDER_ID, _PROVIDER_ORDER_ID, _matches_market, _positive_decimal
from .common import CustodyDenied, canonical, digest, snapshot_public_json
from .trading_operations import ProtectedTradingOperations
from .trading_subject import snapshot_trading_subject

_READ_ACTIONS = frozenset({'exchange.probe', 'exchange.permissions'})
ACTIONS = _READ_ACTIONS | {'exchange.order', 'exchange.cancel', 'exchange.status'}
_CREDENTIAL_REF = re.compile(r'[-A-Za-z0-9_:.]{1,160}')
_DIGEST = re.compile(r'[0-9a-f]{64}')
_COMMAND_FIELDS = {
    'protocol', 'requestId', 'action', 'exchangeId', 'credentialRef', 'bindingHash', 'parameters',
}
_BINDING_FIELDS = {
    'subject', 'credential_ref', 'binding_hash', 'venue_account_ref', 'market',
    'symbol', 'expires_at', 'allowed_actions',
}


def translate_bitget_command(command, binding, *, now):
    """Prepare a sealable intent. Only the protected runtime can authorize it."""
    try:
        command, binding = snapshot_public_json([command, binding])
        if (type(now) is not int or not 0 <= now < 2**53 - 60
                or type(command) is not dict or set(command) != _COMMAND_FIELDS
                or command['protocol'] != 'imortal-tee-trading-command-v1'
                or command['exchangeId'] != 'bitget' or len(canonical(command)) > 16384
                or type(command['requestId']) is not str
                or _ORDER_ID.fullmatch(command['requestId']) is None
                or type(command['credentialRef']) is not str
                or _CREDENTIAL_REF.fullmatch(command['credentialRef']) is None
                or type(command['bindingHash']) is not str
                or _DIGEST.fullmatch(command['bindingHash']) is None
                or type(binding) is not dict or set(binding) != _BINDING_FIELDS
                or binding['credential_ref'] != command['credentialRef']
                or binding['binding_hash'] != command['bindingHash']
                or type(binding['venue_account_ref']) is not str
                or _DIGEST.fullmatch(binding['venue_account_ref']) is None
                or binding['venue_account_ref'] == '0' * 64
                or type(binding['expires_at']) is not int or not now < binding['expires_at'] < 2**53):
            raise ValueError()
        action, params = command['action'], command['parameters']
        allowed = binding['allowed_actions']
        if (type(action) is not str or type(params) is not dict
                or type(allowed) is not list or not 0 < len(allowed) <= len(ACTIONS)
                or any(type(item) is not str for item in allowed)
                or len(set(allowed)) != len(allowed) or not set(allowed) <= ACTIONS
                or action not in allowed):
            raise ValueError()

        subject = snapshot_trading_subject(binding['subject'])
        slot = {'protocol': 'imortal-native-bitget-intent-slot-v1',
                'account_ref': subject['account_ref'], 'venue_account_ref': binding['venue_account_ref'],
                'action': action}
        if action in _READ_ACTIONS:
            if params:
                raise ValueError()
            parameters = {}
            slot['request_id'] = command['requestId']
        else:
            market, symbol = binding['market'], binding['symbol']
            if not _matches_market(market, symbol) or params.get('market') != market:
                raise ValueError()
            parameters = {'market': market, 'symbol': symbol}
            if action == 'exchange.order':
                if (set(params) != {'id', 'market', 'side', 'amount', 'price'}
                        or type(params['id']) is not str or _ORDER_ID.fullmatch(params['id']) is None
                        or params['side'] not in ('buy', 'sell')
                        or not _positive_decimal(params['amount']) or not _positive_decimal(params['price'])):
                    raise ValueError()
                parameters.update(client_order_id=params['id'], side=params['side'],
                                  size=params['amount'], price=params['price'])
                slot['client_intent_id'] = params['id']
            else:
                order_id = params.get('orderId')
                if (set(params) != {'orderId', 'market'} or type(order_id) is not str
                        or _PROVIDER_ORDER_ID.fullmatch(order_id) is None):
                    raise ValueError()
                parameters['order_id'] = order_id
                if action == 'exchange.cancel':
                    slot['provider_order_id'] = order_id
                else:
                    slot['request_id'] = command['requestId']

        intent_ref = digest(slot)
        intent = {'protocol': 'imortal-trading-intent-v1', 'subject_digest': digest(subject),
                  'venue_id': 'bitget', 'action': action, 'command_digest': digest(command),
                  'expires_at': min(binding['expires_at'], now + 60), 'parameters': parameters}
        request = ProtectedTradingOperations.describe(
            venue_id='bitget', action=action, subject_digest=intent['subject_digest'],
            intent_ref=intent_ref, intent_digest=digest(intent), command_digest=intent['command_digest'],
        )
        return {'intent_ref': intent_ref, 'intent': intent, 'request': request}
    except Exception:
        raise CustodyDenied('BITGET_NATIVE_COMMAND_REJECTED') from None
