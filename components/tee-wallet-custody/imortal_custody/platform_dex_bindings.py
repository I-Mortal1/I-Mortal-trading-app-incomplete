"""Read-only central EVM DEX binding handler under an existing consumed root.

No enrollment, registry publisher, accepting authority, network client or signer.
The independent binding/deployment ports must verify actual current publication,
tenant ownership, chain/code/token and delegated signer permissions. Hashes and
callback presence do not establish those services or measured-runtime trust.
"""
import re
import threading
from .common import CustodyDenied, canonical, digest, hex_digest
from .operation_authority import UserOperationAuthority
from .anchored_records import AnchoredPrivateRecordRepository
from .private_records import PrivateRecordCodec, RecordScope
from .record_cipher import AttestedRecordCipher

from .trading_catalog import PLATFORM_DEX_BINDING as ACTION
PROVIDERS = frozenset({'uniswap', 'pancakeswap', 'aerodrome', 'curve'})
IDENTITY = {'accountId', 'agentId', 'ownerDeviceId', 'sessionId'}
MAX_TIME = 2**53 - 1


def _plain(value):
    """Bounded primitive snapshot without provider deepcopy/toJSON hooks."""
    nodes = 0
    def copy(item, depth=0):
        nonlocal nodes
        nodes += 1
        if nodes > 1024 or depth > 12: raise ValueError()
        if type(item) in (str, int, bool) or item is None:
            if type(item) is str and (len(item) > 4096 or not item.isascii()): raise ValueError()
            if type(item) is int and not -MAX_TIME <= item <= MAX_TIME: raise ValueError()
            return item
        if type(item) is not dict or len(item) > 32 or any(type(k) is not str or len(k) > 64 or not k.isascii() for k in item): raise ValueError()
        return {k: copy(v, depth+1) for k,v in item.items()}
    result = copy(value)
    if len(canonical(result)) > 16384: raise ValueError()
    return result


def _exact(value, keys):
    if type(value) is not dict or set(value) != set(keys): raise ValueError()


def _id(value):
    if type(value) is not str or not re.fullmatch(r'[-A-Za-z0-9_:.]{1,160}', value): raise ValueError()


def _uuid(value):
    if type(value) is not str or not re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', value): raise ValueError()


def _address(value, nonzero=False):
    if type(value) is not str or not re.fullmatch(r'0x[a-fA-F0-9]{40}', value) or nonzero and value.lower() == '0x'+'0'*40: raise ValueError()


def _configuration(value):
    _exact(value, {'executionRef', 'wallet', 'chainId', 'tokenIn', 'tokenOut'})
    _uuid(value['executionRef']); _address(value['wallet'], True)
    _address(value['tokenIn']); _address(value['tokenOut'])
    chain = value['chainId']
    if type(chain) is not str or not re.fullmatch(r'[1-9][0-9]{0,77}', chain) or int(chain) >= 2**256 or value['tokenIn'].lower() == value['tokenOut'].lower(): raise ValueError()


def binding_result(value):
    """Exact public response schema, also enforced by the trading workflow."""
    value = _plain(value)
    _exact(value, {'protocol', 'commandDigest', 'configuration', 'checkedAt', 'expiresAt'})
    if value['protocol'] != 'imortal-platform-dex-binding-result-v1': raise ValueError()
    hex_digest(value['commandDigest']); _configuration(value['configuration'])
    if any(type(value[k]) is not int for k in ('checkedAt', 'expiresAt')) or not 0 <= value['checkedAt'] < value['expiresAt'] <= min(MAX_TIME, value['checkedAt']+60000): raise ValueError()
    return value


class ProtectedPlatformDexBindings:
    def __init__(self, *, authority, records, registry, deployments, clock_ms):
        try:
            if (type(authority) is not UserOperationAuthority or type(records) is not AnchoredPrivateRecordRepository
                    or type(records.codec) is not PrivateRecordCodec or type(records.codec.cipher) is not AttestedRecordCipher
                    or authority.journal is records.journal or authority.journal.stream == records.journal.stream
                    or str(authority.journal.path) == str(records.journal.path) or not callable(clock_ms)
                    or not callable(getattr(registry, 'scope_for_binding', None))
                    or not callable(getattr(registry, 'binding_is_current', None))
                    or not callable(getattr(deployments, 'verify_binding', None))): raise ValueError()
            self.authority, self.records, self.registry, self.deployments, self.clock = authority, records, registry, deployments, clock_ms
            self._thread = threading.get_ident(); self._last = -1; self._busy = False
            self._objects = (authority, records, registry, deployments, clock_ms, records.codec, records.codec.cipher,
                             authority.journal, records.journal, authority.root, records.codec.authorizer, records.codec.cipher.release)
            self._methods = self._bound()
        except Exception: raise CustodyDenied('PROTECTED_PLATFORM_DEX_COMPOSITION_REQUIRED') from None

    def _bound(self):
        return (self.authority.revalidate, self.authority.clock, self.authority.root.verify, self.records.read,
                self.registry.scope_for_binding, self.registry.binding_is_current, self.deployments.verify_binding,
                self.records.codec.authorizer.authorize, self.records.codec.cipher.release.release_record_dek)

    def _profile(self):
        if (threading.get_ident() != self._thread or any(a is not b for a,b in zip(
                (self.authority, self.records, self.registry, self.deployments, self.clock, self.records.codec, self.records.codec.cipher,
                 self.authority.journal, self.records.journal, self.authority.root, self.records.codec.authorizer,
                 self.records.codec.cipher.release), self._objects)) or self._bound() != self._methods): raise ValueError()

    def _now(self):
        self._profile(); now = self.clock(); seconds = self.authority.clock()
        if (type(now) is not int or type(seconds) is not int or not max(0,self._last) <= now <= MAX_TIME-60000
                or not seconds*1000 <= now < (seconds+1)*1000): raise ValueError()
        self._last = now; self._profile(); return now

    def execute(self, request, intent, *, egress, authorize, root_operation):
        owned = False
        try:
            self._profile()
            if self._busy or not callable(authorize): raise ValueError()
            self._busy = owned = True
            request, intent, root_operation = map(_plain, (request, intent, root_operation))
            if (request['action'] != ACTION or request['venue_id'] not in PROVIDERS
                    or intent['action'] != ACTION or intent['venue_id'] != request['venue_id']
                    or intent['subject_digest'] != request['subject_digest'] or digest(intent) != request['intent_digest']
                    or root_operation['resource_digest'] != digest(request)
                    or root_operation['scope']['operation'] != 'exchange.read'
                    or digest(root_operation['scope']['subject']) != request['subject_digest']): raise ValueError()
            _exact(intent['parameters'], {'command'}); command = intent['parameters']['command']
            _exact(command, {'protocol', 'requestId', 'action', 'scope', 'ownerPrivateKeyExportAllowed', 'withdrawalsAllowed'})
            if (command['protocol'] != 'imortal-platform-dex-binding-v1' or command['action'] not in ('resolve', 'pair-current', 'binding-current')
                    or command['ownerPrivateKeyExportAllowed'] is not False or command['withdrawalsAllowed'] is not False
                    or digest(command) != request['command_digest'] or intent['command_digest'] != request['command_digest']): raise ValueError()
            _uuid(command['requestId']); scope = command['scope']; action = command['action']
            keys = IDENTITY | {'exchangeId', 'network', 'delegatedSigner'}
            _exact(scope, keys | ({'configuration'} if action == 'binding-current' else {'market', 'marketRef'} | ({'configuration'} if action == 'pair-current' else set())))
            for key in IDENTITY: _id(scope[key])
            if scope['exchangeId'] != request['venue_id'] or type(scope['network']) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}', scope['network']) or scope['network'] in ('Solana','Aptos','Hyperliquid'): raise ValueError()
            signer = scope['delegatedSigner']; _exact(signer, {'provider','agentId','keyAddress','keyRef'})
            _uuid(signer['agentId']); _address(signer['keyAddress'], True)
            if signer['provider'] != '1claw' or signer['keyRef'] != 'agents/'+signer['agentId']+'/chains/ethereum/private_key': raise ValueError()
            if action != 'binding-current':
                if (type(scope['market']) is not str or not re.fullmatch(r'[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}/[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}',scope['market']) or len(set(scope['market'].split('/'))) != 2): raise ValueError()
                hex_digest(scope['marketRef'])
            if action != 'resolve': _configuration(scope['configuration'])
            record_scope = record = None
            root_expiry = root_operation['root_receipt']['payload']['expires_at']
            if type(root_expiry) is not int: raise ValueError()
            started = self._now()
            def current():
                self._profile()
                if authorize() is not True or self.authority.revalidate(root_operation) is not True: raise ValueError()
                now = self._now()
                if (now-started >= 15000 or now >= intent['expires_at']*1000
                        or self.registry.binding_is_current(_plain(request), _plain(command),
                            None if record_scope is None else RecordScope(**record_scope.__dict__), now) is not True): raise ValueError()
                if record is not None and self.deployments.verify_binding(_plain(record), _plain(command), now) is not True: raise ValueError()
                if authorize() is not True or self.authority.revalidate(root_operation) is not True: raise ValueError()
                if self._now()-started >= 15000: raise ValueError()
                return True
            current()
            record_scope = self.registry.scope_for_binding(_plain(request), _plain(command))
            if type(record_scope) is not RecordScope or type(record_scope.purpose) is not str or record_scope.purpose != 'connection': raise ValueError()
            if any(type(getattr(record_scope,k)) is not str for k in ('tenant_ref','record_ref','key_ref','purpose')): raise ValueError()
            record_scope.validate(); current()
            record = _plain(self.records.read(record_scope))
            _exact(record, {'protocol','subject_digest','identity','exchangeId','network','delegatedSigner','market','marketRef','configuration','deployment','expiresAt'})
            if (record['protocol'] != 'imortal-platform-dex-binding-record-v1' or record['subject_digest'] != request['subject_digest']
                    or record['identity'] != {k:scope[k] for k in IDENTITY}
                    or any(record[k] != scope[k] for k in ('exchangeId','network','delegatedSigner'))): raise ValueError()
            _configuration(record['configuration'])
            if action != 'binding-current' and any(record[k] != scope[k] for k in ('market','marketRef')): raise ValueError()
            if action != 'resolve' and record['configuration'] != scope['configuration']: raise ValueError()
            deployment = record['deployment']; _exact(deployment, {'exchangeId','network','chainId','router','routerCodeHash','revision'})
            if (any(deployment[k] != record[k] for k in ('exchangeId','network')) or deployment['chainId'] != record['configuration']['chainId']
                    or type(deployment['revision']) is not int or not 1 <= deployment['revision'] < 2**53
                    or type(record['expiresAt']) is not int or not 0 <= record['expiresAt'] <= MAX_TIME): raise ValueError()
            _address(deployment['router'], True); hex_digest(deployment['routerCodeHash']); current()
            now = self._now()
            result = binding_result(dict(protocol='imortal-platform-dex-binding-result-v1',commandDigest=digest(command),
                configuration=_plain(record['configuration']),checkedAt=now,
                expiresAt=min(now+60000,record['expiresAt'],root_operation['expires_at']*1000,root_expiry*1000,intent['expires_at']*1000)))
            current()
            if self._now() >= result['expiresAt']: raise ValueError()
            return result
        except Exception: raise CustodyDenied('PLATFORM_DEX_BINDING_DENIED') from None
        finally:
            if owned: self._busy = False
