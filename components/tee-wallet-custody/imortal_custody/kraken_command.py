"""I_Mortal native-command translation; never an authorization or public endpoint.

Call only after authenticated native grant/binding/peer resolution. The supplied
binding must come from independently current protected enrollment state. Result
must be sealed and independently root-approved before ProtectedTradingOperations.
"""
import re
import uuid
from datetime import datetime, timezone
from .common import CustodyDenied, canonical, digest, hex_digest, snapshot_public_json
from .trading_operations import ProtectedTradingOperations
from .kraken_execution import number, order_id

ACTIONS = frozenset({'exchange.probe','exchange.permissions','exchange.order','exchange.cancel','exchange.status'})


def _uuid(value):
    if type(value) is not str or str(uuid.UUID(value)) != value: raise ValueError()


def _ascii_tree(value, depth=0):
    if depth > 8:raise ValueError()
    if type(value) is str:
        if not value.isascii() or any(ord(c)<32 or ord(c)==127 for c in value):raise ValueError()
    elif type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:raise ValueError()
            _ascii_tree(key,depth+1);_ascii_tree(item,depth+1)
    else:
        # Native trading command fields are objects and strings, never floating numbers.
        raise ValueError()


def translate_kraken_command(command, binding, *, now):
    try:
        command,binding=snapshot_public_json(command),snapshot_public_json(binding)
        if (type(now) is not int or not 0<=now<2**53-120
                or type(command) is not dict
                or set(command)!={'protocol','requestId','action','exchangeId','credentialRef','bindingHash','parameters'}
                or command['protocol']!='imortal-tee-trading-command-v1' or command['exchangeId']!='kraken'
                or command['action'] not in ACTIONS or type(command['parameters']) is not dict):raise ValueError()
        _ascii_tree(command)
        if len(canonical(command))>16384:raise ValueError()
        _uuid(command['requestId']);hex_digest(command['bindingHash'])
        if type(command['credentialRef']) is not str or re.fullmatch(r'[-A-Za-z0-9_:.]{1,160}',command['credentialRef']) is None:raise ValueError()
        required={'subject','credential_ref','binding_hash','market','pair','expires_at','order_deadline_seconds','allowed_actions'}
        if (type(binding) is not dict or set(binding)!=required
                or binding['credential_ref']!=command['credentialRef'] or binding['binding_hash']!=command['bindingHash']
                or type(binding['expires_at']) is not int or binding['expires_at']<=now
                or type(binding['subject']) is not dict
                or set(binding['subject'])!={'account_ref','device_ref','session_ref','grant_ref'}
                or type(binding['allowed_actions']) is not list or not binding['allowed_actions']
                or any(type(v) is not str for v in binding['allowed_actions'])
                or len(binding['allowed_actions'])!=len(set(binding['allowed_actions']))
                or not set(binding['allowed_actions'])<=ACTIONS or command['action'] not in binding['allowed_actions']):raise ValueError()
        for value in binding['subject'].values():hex_digest(value)
        subject_digest=digest(binding['subject']);action=command['action'];p=command['parameters']
        expiry=min(binding['expires_at'],now+120)
        slot_key={'protocol':'imortal-native-kraken-intent-slot-v1','account_ref':binding['subject']['account_ref'],
                  'venue_id':'kraken','action':action}
        if action in ('exchange.probe','exchange.permissions'):
            if p:raise ValueError()
            parameters={};slot_key['request_id']=command['requestId']
        else:
            if (type(binding['market']) is not str or re.fullmatch(r'[A-Z0-9]{2,16}/[A-Z0-9]{2,16}',binding['market']) is None
                    or type(binding['pair']) is not str or re.fullmatch(r'[A-Z0-9]{3,24}',binding['pair']) is None
                    or p.get('market')!=binding['market']):raise ValueError()
            if action=='exchange.order':
                if (set(p)!={'id','market','side','amount','price'} or p['side'] not in ('buy','sell')
                        or type(binding['order_deadline_seconds']) is not int
                        or not 2<=binding['order_deadline_seconds']<=60):raise ValueError()
                _uuid(p['id']);number(p['amount']);number(p['price'])
                deadline=min(now+binding['order_deadline_seconds'],expiry)
                if deadline-now<2:raise ValueError()
                parameters={'pair':binding['pair'],'side':p['side'],'volume':p['amount'],'limit_price':p['price'],
                            'client_order_id':p['id'],
                            'deadline':datetime.fromtimestamp(deadline,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
                # Stable across native request IDs, sessions, grants, devices and key rotation.
                slot_key['client_intent_id']=p['id']
            else:
                if set(p)!={'orderId','market'} or not order_id(p['orderId']):raise ValueError()
                parameters={'order_id':p['orderId']}
                if action=='exchange.cancel':
                    # I_Mortal stable cancellation identity across fresh messages,
                    # sessions, grants, devices and credential rotations.
                    slot_key['provider_order_id']=p['orderId']
                else:
                    # Read-only status checks remain repeatable.
                    slot_key['request_id']=command['requestId']
        intent_ref=digest(slot_key)
        intent={'protocol':'imortal-trading-intent-v1','subject_digest':subject_digest,'venue_id':'kraken',
                'action':action,'command_digest':digest(command),'expires_at':expiry,'parameters':parameters}
        request=ProtectedTradingOperations.describe(venue_id='kraken',action=action,subject_digest=subject_digest,
            intent_ref=intent_ref,intent_digest=digest(intent),command_digest=digest(command))
        return {'intent_ref':intent_ref,'intent':intent,'request':request}
    except Exception:
        raise CustodyDenied('KRAKEN_NATIVE_COMMAND_REJECTED') from None
