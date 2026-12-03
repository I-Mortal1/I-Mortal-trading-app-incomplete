"""Protected host journal adapter for opaque CEX account bindings."""
import re

from .common import CustodyDenied, digest, snapshot_public_json
from .dex_execution_admission import DEX_VENUES
from .journal import AuthorizationJournal
from .trading_catalog import VENUES

_SCOPE = ('accountId', 'agentId', 'ownerDeviceId', 'sessionId',
          'exchangeId', 'network', 'executionRef')
_ID = re.compile(r'[-A-Za-z0-9_:.]{1,160}')
_REF = re.compile(r'[0-9a-f]{64}')


# Candidate routes. Independent authorization decides whether a route is enabled.
_CEX_LINK_METHODS = {
    'binance': frozenset({'provider-consent', 'native-api-key'}),
    'bitget': frozenset({'provider-consent', 'native-api-key'}),
    'bybit': frozenset({'provider-consent'}),
    'coinbase': frozenset({'provider-consent'}),
    'kraken': frozenset({'provider-consent', 'native-api-key'}),
    'kucoin': frozenset({'provider-consent'}),
    'lbank': frozenset({'native-api-key'}),
    'okx': frozenset({'provider-consent'}),
    'robinhood': frozenset({'native-public-key-registration'}),
}


def describe_existing_cex_link(command, *, clock_ms):
    """Validate a short-lived request for independent existing-account enrollment."""
    try:
        command = snapshot_public_json(command)
        fields = {'protocol', 'requestId', 'accountId', 'ownerDeviceId', 'sessionId',
                  'exchangeId', 'method', 'profileDigest', 'nonce', 'issuedAt', 'expiresAt'}
        if (type(command) is not dict or set(command) != fields
                or command['protocol'] != 'imortal-cex-link-existing-v1'
                or any(type(command[key]) is not str or _ID.fullmatch(command[key]) is None
                       for key in ('requestId', 'accountId', 'ownerDeviceId', 'sessionId', 'exchangeId'))
                or command['exchangeId'] not in VENUES - DEX_VENUES
                or type(command['method']) is not str
                or command['method'] not in _CEX_LINK_METHODS.get(command['exchangeId'], ())
                or any(type(command[key]) is not str or _REF.fullmatch(command[key]) is None
                       or command[key] == '0' * 64 for key in ('nonce', 'profileDigest'))):
            raise ValueError()
        issued, expires = command['issuedAt'], command['expiresAt']
        if (type(issued) is not int or type(expires) is not int
                or not 0 <= issued < expires <= 2**53 - 1 or expires - issued > 60000):
            raise ValueError()
        now = clock_ms()
        if type(now) is not int or not issued <= now < expires:
            raise ValueError()
        return {'protocol': 'imortal-cex-link-existing-v1', 'commandDigest': digest(command)}
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


def admit_existing_cex_link(journal, command, *, clock_ms, authorize):
    """Commit replay protection before an approved enrollment can start."""
    try:
        if type(journal) is not AuthorizationJournal:
            raise ValueError()
        command = snapshot_public_json(command)
        descriptor = describe_existing_cex_link(command, clock_ms=clock_ms)
        last = -1

        def current():
            nonlocal last
            if authorize(dict(command), dict(descriptor)) is not True:
                raise ValueError()
            now = clock_ms()
            if type(now) is not int or now < last or not command['issuedAt'] <= now < command['expiresAt']:
                raise ValueError()
            last = now
            return now

        current()
        request_digest = digest({'protocol': 'imortal-cex-link-request-id-v1',
                                 'requestId': command['requestId']})
        entry = journal.burn_cex_link_nonce(command['nonce'], descriptor['commandDigest'],
                                            request_digest, current_time=current)
        current()
        if journal.current(entry['request_id']) != entry:
            raise ValueError()
        current()
        return descriptor
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


def begin_existing_cex_link(journal, command, *, clock_ms, authorize, open_setup):
    """Start a protected setup flow without returning provider credentials or URLs."""
    try:
        if not callable(open_setup):
            raise ValueError()
        command = snapshot_public_json(command)
        last = -1

        def monotonic_clock():
            nonlocal last
            now = clock_ms()
            if type(now) is not int or now < last:
                raise ValueError()
            last = now
            return now

        descriptor = admit_existing_cex_link(journal, command, clock_ms=monotonic_clock,
                                             authorize=authorize)

        def current():
            return (authorize(dict(command), dict(descriptor)) is True
                    and describe_existing_cex_link(command, clock_ms=monotonic_clock) == descriptor)

        if not current():
            raise ValueError()
        result = snapshot_public_json(open_setup(dict(command), dict(descriptor), authorize=current))
        if (type(result) is not dict or set(result) != {'commandDigest', 'setupRef'}
                or result['commandDigest'] != descriptor['commandDigest']
                or type(result['setupRef']) is not str or _REF.fullmatch(result['setupRef']) is None
                or result['setupRef'] == '0' * 64 or not current()):
            raise ValueError()
        return {'protocol': 'imortal-cex-link-started-v1',
                'commandDigest': descriptor['commandDigest'], 'setupRef': result['setupRef']}
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


class ExistingCexLinkRoutes:
    """Select only an explicitly installed protected setup adapter."""

    def __init__(self, routes):
        if type(routes) is not dict:
            raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED')
        self._routes = {}
        for key, adapter in routes.items():
            if (type(key) is not tuple or len(key) != 3
                    or any(type(value) is not str for value in key)):
                raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED')
            venue, method, profile = key
            if (method not in _CEX_LINK_METHODS.get(venue, ())
                    or _REF.fullmatch(profile) is None or profile == '0' * 64
                    or not callable(adapter)):
                raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED')
            self._routes[key] = adapter

    def begin(self, journal, command, *, clock_ms, authorize):
        command = snapshot_public_json(command)
        last = -1

        def current_clock():
            nonlocal last
            now = clock_ms()
            if type(now) is not int or now < last:
                raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED')
            last = now
            return now

        describe_existing_cex_link(command, clock_ms=current_clock)
        key = (command['exchangeId'], command['method'], command['profileDigest'])
        adapter = self._routes.get(key)
        if adapter is None:
            raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED')

        def current(supplied, descriptor):
            return (self._routes.get(key) is adapter
                    and authorize(supplied, descriptor) is True
                    and self._routes.get(key) is adapter)

        return begin_existing_cex_link(journal, command, clock_ms=current_clock,
                                       authorize=current, open_setup=adapter)


def confirm_existing_cex_link(journal, completion, *, clock_ms, resolve_binding, authorize):
    """Return linked status only for a current independently authorized binding."""
    try:
        if type(journal) is not AuthorizationJournal:
            raise ValueError()
        completion = snapshot_public_json(completion)
        scope = ('accountId', 'ownerDeviceId', 'sessionId', 'exchangeId')
        fields = set(scope) | {'protocol', 'setupRef', 'profileDigest', 'method', 'issuedAt', 'expiresAt'}
        if (type(completion) is not dict or set(completion) != fields
                or completion['protocol'] != 'imortal-cex-link-complete-v1'
                or any(type(completion[key]) is not str or _ID.fullmatch(completion[key]) is None
                       for key in scope)
                or type(completion['method']) is not str
                or completion['method'] not in _CEX_LINK_METHODS.get(completion['exchangeId'], ())
                or any(type(completion[key]) is not str or _REF.fullmatch(completion[key]) is None
                       or completion[key] == '0' * 64 for key in ('setupRef', 'profileDigest'))):
            raise ValueError()
        issued, expires = completion['issuedAt'], completion['expiresAt']
        if (type(issued) is not int or type(expires) is not int
                or not 0 <= issued < expires <= 2**53 - 1 or expires - issued > 60000):
            raise ValueError()
        last = -1

        def within_window():
            nonlocal last
            now = clock_ms()
            if type(now) is not int or now < last or not issued <= now < expires:
                return False
            last = now
            return True

        def current(binding):
            return (within_window()
                    and authorize(dict(completion), snapshot_public_json(binding)) is True
                    and within_window())

        if not current(None):
            raise ValueError()
        binding = snapshot_public_json(resolve_binding(dict(completion)))
        if (type(binding) is not dict or set(binding) != {'command', 'credentialRef', 'bindingHash'}
                or type(binding['command']) is not dict
                or any(binding['command'].get(key) != completion[key] for key in scope)):
            raise ValueError()
        _require_current_cex_binding(journal, binding['command'],
                                     credential_ref=binding['credentialRef'],
                                     binding_hash=binding['bindingHash'],
                                     authorize=lambda: current(binding),
                                     read_only=binding['command'].get('protocol') == 'imortal-cex-read-binding-commit-v1')
        return {'protocol': 'imortal-cex-link-complete-result-v1',
                'commandDigest': digest(completion), 'exchangeId': completion['exchangeId'],
                'linked': True}
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


class CexLinkNativePorts:
    """In-process enrollment ports for an independently admitted native channel."""

    def __init__(self, *, nonce_journal, binding_journal, callback_journal, routes, clock_ms,
                 authorize_start, authorize_complete, resolve_binding):
        if (type(nonce_journal) is not AuthorizationJournal
                or type(binding_journal) is not AuthorizationJournal
                or type(callback_journal) is not AuthorizationJournal
                or len({nonce_journal.stream, binding_journal.stream, callback_journal.stream}) != 3
                or type(routes) is not ExistingCexLinkRoutes
                or not all(callable(port) for port in
                           (clock_ms, authorize_start, authorize_complete, resolve_binding))):
            raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED')
        self._nonce_journal = nonce_journal
        self._binding_journal = binding_journal
        self._callback_journal = callback_journal
        self._routes = routes
        self._clock_ms = clock_ms
        self._authorize_start = authorize_start
        self._authorize_complete = authorize_complete
        self._resolve_binding = resolve_binding

    def invoke(self, method, command, *, channel_current):
        try:
            if (type(method) is not str or method not in ('beginExistingCexLink', 'completeExistingCexLink')
                    or not callable(channel_current) or channel_current() is not True):
                raise ValueError()

            def authorized(port, *args):
                return (channel_current() is True and port(*args) is True
                        and channel_current() is True)

            if method == 'beginExistingCexLink':
                result = self._routes.begin(
                    self._nonce_journal, command, clock_ms=self._clock_ms,
                    authorize=lambda *args: authorized(self._authorize_start, *args),
                )
            else:
                command = snapshot_public_json(command)
                if type(command) is not dict:
                    raise ValueError()
                scope_fields = ('accountId', 'ownerDeviceId', 'sessionId', 'exchangeId',
                                'method', 'profileDigest', 'setupRef')
                scope = _cex_callback_scope({key: command[key] for key in scope_fields})
                scope_digest = digest(scope)
                slot = digest({'protocol': 'imortal-cex-link-callback-slot-v1',
                               'setupRef': scope['setupRef']})

                def authorize_complete(supplied, binding):
                    if not authorized(self._authorize_complete, supplied, binding):
                        return False
                    entry = self._callback_journal.current(slot)
                    if not authorized(self._authorize_complete, supplied, binding):
                        return False
                    now = self._clock_ms()
                    return (type(entry) is dict and entry.get('state') == 'cex-link-callback-completed'
                            and entry.get('request_digest') == scope_digest
                            and (binding is None or entry.get('binding_digest') == digest(binding))
                            and type(now) is int
                            and entry['issued_at'] <= now < entry['expires_at'])

                result = confirm_existing_cex_link(
                    self._binding_journal, command, clock_ms=self._clock_ms,
                    resolve_binding=self._resolve_binding,
                    authorize=authorize_complete,
                )
            if channel_current() is not True:
                raise ValueError()
            return result
        except Exception:
            raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


def start_existing_cex_account(ports, request, *, channel_current, prepare_start):
    """Start protected setup and release the native request before user consent."""
    try:
        request = snapshot_public_json(request)
        scope = ('accountId', 'ownerDeviceId', 'sessionId', 'exchangeId')
        if (type(ports) is not CexLinkNativePorts or type(request) is not dict
                or set(request) != {*scope, 'protocol', 'requestId'}
                or request['protocol'] != 'imortal-native-cex-link-v1'
                or any(type(request[key]) is not str or _ID.fullmatch(request[key]) is None
                       for key in (*scope, 'requestId'))
                or request['exchangeId'] not in _CEX_LINK_METHODS):
            raise ValueError()

        def require_current():
            if channel_current() is not True:
                raise ValueError()

        require_current()
        start = snapshot_public_json(prepare_start(dict(request)))
        if (type(start) is not dict or start.get('requestId') != request['requestId']
                or any(start.get(key) != request[key] for key in scope)):
            raise ValueError()
        receipt = ports.invoke('beginExistingCexLink', start, channel_current=channel_current)
        require_current()
        return {'protocol': 'imortal-native-cex-link-started-v1',
                'commandDigest': digest(request), 'setupRef': receipt['setupRef']}
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


def read_existing_cex_link_status(ports, request, *, channel_current, resolve_completion, authorize):
    """Read status for one approved setup. Never start setup or exchange credentials."""
    try:
        request = snapshot_public_json(request)
        scope = ('accountId', 'ownerDeviceId', 'sessionId', 'exchangeId')
        if (type(ports) is not CexLinkNativePorts or type(request) is not dict
                or set(request) != {*scope, 'protocol', 'requestId', 'setupRef'}
                or request['protocol'] != 'imortal-native-cex-link-status-v1'
                or any(type(request[key]) is not str or _ID.fullmatch(request[key]) is None
                       for key in (*scope, 'requestId'))
                or request['exchangeId'] not in _CEX_LINK_METHODS
                or type(request['setupRef']) is not str or _REF.fullmatch(request['setupRef']) is None
                or request['setupRef'] == '0' * 64):
            raise ValueError()

        def current():
            return (channel_current() is True and authorize(dict(request)) is True
                    and channel_current() is True)

        if not current():
            raise ValueError()
        state = snapshot_public_json(resolve_completion(dict(request)))
        if not current() or type(state) is not dict or state.get('setupRef') != request['setupRef']:
            raise ValueError()
        if set(state) == {'setupRef', 'state'} and state['state'] in ('pending', 'expired'):
            status = state['state']
        elif set(state) == {'setupRef', 'state', 'completion'} and state['state'] == 'completed':
            completion = state['completion']
            if (type(completion) is not dict or completion.get('setupRef') != request['setupRef']
                    or any(completion.get(key) != request[key] for key in scope)):
                raise ValueError()
            confirmed = ports.invoke('completeExistingCexLink', completion, channel_current=current)
            if (confirmed['linked'] is not True or confirmed['exchangeId'] != request['exchangeId']
                    or confirmed['commandDigest'] != digest(completion)):
                raise ValueError()
            status = 'linked'
        else:
            raise ValueError()
        if not current():
            raise ValueError()
        return {'protocol': 'imortal-native-cex-link-status-result-v1',
                'commandDigest': digest(request), 'status': status}
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


class CexLinkHostGateway:
    """Dispatch the app's two account-link operations on an admitted channel."""

    def __init__(self, *, ports, prepare_start, resolve_completion, authorize_status, authorize_subject):
        if (type(ports) is not CexLinkNativePorts
                or not all(callable(port) for port in
                           (prepare_start, resolve_completion, authorize_status, authorize_subject))):
            raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED')
        self._ports = ports
        self._prepare_start = prepare_start
        self._resolve_completion = resolve_completion
        self._authorize_status = authorize_status
        self._authorize_subject = authorize_subject

    def invoke(self, method, command, *, channel_current):
        try:
            if (type(method) is not str or method not in
                    ('startExistingCexAccount', 'readExistingCexLinkStatus') or not callable(channel_current)):
                raise ValueError()
            command = snapshot_public_json(command)

            def current():
                subject = {key: command[key] for key in ('accountId', 'ownerDeviceId', 'sessionId')}
                return (channel_current() is True and self._authorize_subject(subject) is True
                        and channel_current() is True)

            if method == 'startExistingCexAccount':
                return start_existing_cex_account(
                    self._ports, command, channel_current=current, prepare_start=self._prepare_start,
                )
            return read_existing_cex_link_status(
                self._ports, command, channel_current=current,
                resolve_completion=self._resolve_completion, authorize=self._authorize_status,
            )
        except Exception:
            raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


def _cex_callback_scope(scope):
    scope = snapshot_public_json(scope)
    ids = ('accountId', 'ownerDeviceId', 'sessionId', 'exchangeId')
    if (type(scope) is not dict or set(scope) != {*ids, 'method', 'profileDigest', 'setupRef'}
            or any(type(scope[key]) is not str or _ID.fullmatch(scope[key]) is None for key in ids)
            or type(scope['method']) is not str
            or scope['method'] not in _CEX_LINK_METHODS.get(scope['exchangeId'], ())
            or any(type(scope[key]) is not str or _REF.fullmatch(scope[key]) is None
                   or scope[key] == '0' * 64 for key in ('profileDigest', 'setupRef'))):
        raise ValueError()
    return scope


def _call_with_cex_authorization(port, scope, current):
    """Keep delegated authorization within the port call that owns it."""
    active = True

    def authorize():
        return active and current() is True and active

    try:
        return port(dict(scope), authorize=authorize)
    finally:
        active = False


def reserve_existing_cex_callback(journal, scope, *, expires_at, clock_ms, authorize):
    """An enrolled adapter reserves the exact callback scope before opening consent."""
    try:
        if type(journal) is not AuthorizationJournal:
            raise ValueError()
        scope = _cex_callback_scope(scope)
        started = clock_ms()
        if (type(started) is not int or type(expires_at) is not int
                or not 0 <= started < expires_at < 2**53 or expires_at - started > 600000
                or authorize(dict(scope), expires_at) is not True):
            raise ValueError()
        now = clock_ms()
        if type(now) is not int or not started <= now < expires_at:
            raise ValueError()
        flow_digest = digest({'protocol': 'imortal-cex-link-active-flow-v1',
                              'accountId': scope['accountId'], 'exchangeId': scope['exchangeId']})
        entry = journal.bind_cex_link_callback(scope['setupRef'], digest(scope), flow_digest,
                                               now=now, expires_at=expires_at)
        now = clock_ms()
        if (type(now) is not int or not entry['issued_at'] <= now < expires_at
                or authorize(dict(scope), expires_at) is not True):
            raise ValueError()
        finished = clock_ms()
        if type(finished) is not int or not now <= finished < expires_at:
            raise ValueError()
        return True
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


def consume_existing_cex_callback(journal, scope, *, clock_ms, authorize):
    """Burn a verified callback before exchanging any provider credential."""
    try:
        if type(journal) is not AuthorizationJournal:
            raise ValueError()
        scope = _cex_callback_scope(scope)

        def current():
            if authorize(dict(scope)) is not True:
                raise ValueError()
            return clock_ms()

        entry = journal.consume_cex_link_callback(scope['setupRef'], digest(scope),
                                                  current_time=current)
        now = current()
        if type(now) is not int or not entry['issued_at'] <= now < entry['expires_at']:
            raise ValueError()
        return True
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


def open_existing_cex_setup(journal, command, descriptor, *, allocate_setup, open_authorization,
                            authorize, authorize_callback, clock_ms):
    """Reserve an opaque callback before the native adapter opens authorization."""
    try:
        command, descriptor = snapshot_public_json([command, descriptor])
        if (describe_existing_cex_link(command, clock_ms=clock_ms) != descriptor
                or authorize() is not True):
            raise ValueError()
        setup = snapshot_public_json(allocate_setup(dict(command)))
        if type(setup) is not dict or set(setup) != {'setupRef', 'expiresAt'}:
            raise ValueError()
        scope = {key: command[key] for key in ('accountId', 'ownerDeviceId', 'sessionId',
                                                'exchangeId', 'method', 'profileDigest')}
        scope['setupRef'] = setup['setupRef']
        expiry = setup['expiresAt']
        last = -1

        def current():
            nonlocal last
            if authorize() is not True or authorize_callback(dict(scope), expiry) is not True:
                return False
            now = clock_ms()
            if type(now) is not int or now < last or not command['issuedAt'] <= now < min(command['expiresAt'], expiry):
                return False
            last = now
            return True

        reserve_existing_cex_callback(journal, scope, expires_at=expiry, clock_ms=clock_ms,
                                      authorize=lambda *_: current())
        if (not current() or _call_with_cex_authorization(open_authorization, scope, current) is not True
                or not current()):
            raise ValueError()
        return {'commandDigest': descriptor['commandDigest'], 'setupRef': scope['setupRef']}
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


def exchange_verified_cex_callback(journal, scope, *, clock_ms, authorize, exchange):
    """Dispatch one verified callback using an exchange port that retains credentials."""
    try:
        if type(journal) is not AuthorizationJournal or not callable(exchange):
            raise ValueError()
        scope = _cex_callback_scope(scope)
        scope_digest = digest(scope)
        last = -1

        def authorized_time():
            nonlocal last
            if authorize(dict(scope)) is not True:
                raise ValueError()
            now = clock_ms()
            if type(now) is not int or now < last:
                raise ValueError()
            last = now
            return now

        entry = journal.consume_cex_link_callback(scope['setupRef'], scope_digest,
                                                  current_time=authorized_time)

        def current():
            return (entry['issued_at'] <= authorized_time() < entry['expires_at']
                    and journal.current(entry['request_id']) == entry
                    and entry['issued_at'] <= authorized_time() < entry['expires_at'])

        if not current():
            raise ValueError()
        binding_digest = _call_with_cex_authorization(exchange, scope, current)
        if (type(binding_digest) is not str or _REF.fullmatch(binding_digest) is None
                or binding_digest == '0' * 64 or not current()):
            raise ValueError()
        completed = journal.complete_cex_link_callback(entry, binding_digest,
                                                       current_time=authorized_time)
        if not completed['issued_at'] <= authorized_time() < completed['expires_at']:
            raise ValueError()
        return True
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None


def stage_verified_cex_permission_evidence(journal, evidence, *, clock_ms, authorize):
    """Stage independently verified trade-only permission evidence."""
    return _stage_cex_permission_evidence(journal, evidence, clock_ms=clock_ms, authorize=authorize,
                                          read_only=False)


def stage_verified_cex_read_permission_evidence(journal, evidence, *, clock_ms, authorize):
    """Stage dashboard permission evidence under a separate protocol."""
    return _stage_cex_permission_evidence(journal, evidence, clock_ms=clock_ms, authorize=authorize,
                                          read_only=True)


def _stage_cex_permission_evidence(journal, evidence, *, clock_ms, authorize, read_only):
    try:
        evidence = snapshot_public_json(evidence)
        fields = set(_SCOPE) | {'protocol', 'commandDigest', 'checkedAt', 'expiresAt',
                                'verified', 'credentialRef', 'bindingHash'}
        protocol = 'imortal-cex-permission-evidence-v1'
        if read_only:
            fields.add('readOnly')
            protocol = 'imortal-cex-read-permission-evidence-v1'
        if (type(journal) is not AuthorizationJournal or type(evidence) is not dict
                or set(evidence) != fields or evidence['protocol'] != protocol
                or (read_only and evidence['readOnly'] is not True)
                or evidence['verified'] is not True
                or any(type(evidence[key]) is not str or _ID.fullmatch(evidence[key]) is None
                       for key in _SCOPE[:5])
                or evidence['exchangeId'] not in VENUES - DEX_VENUES
                or evidence['network'] != 'Exchange account'):
            raise ValueError()
        for key in ('executionRef', 'commandDigest', 'credentialRef', 'bindingHash'):
            value = evidence[key]
            if type(value) is not str or _REF.fullmatch(value) is None or value == '0' * 64:
                raise ValueError()
        checked, expires = evidence['checkedAt'], evidence['expiresAt']
        if (type(checked) is not int or type(expires) is not int
                or not 0 <= checked < expires <= 2**53 - 1 or expires - checked > 120000):
            raise ValueError()
        last = -1

        def current():
            nonlocal last
            if authorize() is not True:
                raise ValueError()
            now = clock_ms()
            if type(now) is not int or not checked <= now < expires or now < last:
                raise ValueError()
            last = now
            return now

        entry = journal.stage_cex_permission_evidence(
            evidence['commandDigest'], evidence, current_time=current,
        )
        current()
        if journal.current(evidence['commandDigest']) != entry:
            raise ValueError()
        current()
        return True
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_BINDING_REQUIRED') from None


def read_staged_cex_permission_evidence(journal, command, *, clock_ms, authorize):
    """Read staged trade-only evidence for the exact binding command."""
    return _read_staged_cex_evidence(journal, command, clock_ms=clock_ms, authorize=authorize, read_only=False)


def _read_staged_cex_evidence(journal, command, *, clock_ms, authorize, read_only):
    try:
        command_protocol = 'imortal-cex-read-binding-commit-v1' if read_only else 'imortal-cex-binding-commit-v1'
        evidence_protocol = 'imortal-cex-read-permission-evidence-v1' if read_only else 'imortal-cex-permission-evidence-v1'
        command = snapshot_public_json(command)
        if (type(journal) is not AuthorizationJournal or type(command) is not dict
                or command.get('protocol') != command_protocol
                or type(command.get('permissionCommandDigest')) is not str
                or _REF.fullmatch(command['permissionCommandDigest']) is None
                or authorize() is not True):
            raise ValueError()
        first = clock_ms()
        if type(first) is not int or first < 0:
            raise ValueError()
        event = journal.current(command['permissionCommandDigest'])
        if type(event) is not dict or event.get('state') != 'cex-evidence-staged':
            raise ValueError()
        evidence = snapshot_public_json(event['evidence'])
        if (type(evidence) is not dict
                or evidence.get('protocol') != evidence_protocol
                or (read_only and evidence.get('readOnly') is not True)
                or evidence.get('verified') is not True
                or evidence.get('commandDigest') != command['permissionCommandDigest']
                or any(key not in command or evidence.get(key) != command[key] for key in _SCOPE)
                or type(evidence.get('checkedAt')) is not int or type(evidence.get('expiresAt')) is not int
                or evidence['checkedAt'] != command.get('permissionCheckedAt')
                or evidence['expiresAt'] != command.get('permissionExpiresAt')
                or authorize() is not True):
            raise ValueError()
        last = clock_ms()
        if type(last) is not int or not evidence['checkedAt'] <= first <= last < evidence['expiresAt']:
            raise ValueError()
        return evidence
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_BINDING_REQUIRED') from None


def require_current_cex_binding(journal, command, *, credential_ref, binding_hash, authorize):
    """Check a current trade binding without disclosing stored fields."""
    return _require_current_cex_binding(journal, command, credential_ref=credential_ref,
                                        binding_hash=binding_hash, authorize=authorize, read_only=False)


def require_current_cex_read_binding(journal, command, *, credential_ref, binding_hash, authorize):
    """Confirm a dashboard binding using its read-only protocol."""
    return _require_current_cex_binding(journal, command, credential_ref=credential_ref,
                                        binding_hash=binding_hash, authorize=authorize, read_only=True)


def _require_current_cex_binding(journal, command, *, credential_ref, binding_hash, authorize, read_only):
    try:
        protocol = 'imortal-cex-read-binding-commit-v1' if read_only else 'imortal-cex-binding-commit-v1'
        command = snapshot_public_json(command)
        if (type(journal) is not AuthorizationJournal or type(command) is not dict
                or command.get('protocol') != protocol):
            raise ValueError()
        evidence_digest = command.get('permissionCommandDigest')
        for value in (evidence_digest, credential_ref, binding_hash):
            if type(value) is not str or _REF.fullmatch(value) is None or value == '0' * 64:
                raise ValueError()
        if authorize() is not True:
            raise ValueError()
        event = journal.current(evidence_digest)
        if (type(event) is not dict or event.get('state') != 'cex-binding-committed'
                or event.get('request_digest') != digest(command)
                or event.get('credential_ref') != credential_ref or event.get('binding_hash') != binding_hash
                or authorize() is not True
                or journal.current(evidence_digest) != event
                or authorize() is not True):
            raise ValueError()
        return True
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_BINDING_REQUIRED') from None


def commit_verified_cex_binding(journal, command, evidence, *, credential_ref,
                                binding_hash, clock_ms, authorize):
    """Commit independently verified trade-only evidence."""
    return _commit_verified_cex_binding(journal, command, evidence, credential_ref=credential_ref,
                                        binding_hash=binding_hash, clock_ms=clock_ms,
                                        authorize=authorize, read_only=False)


def _commit_verified_cex_binding(journal, command, evidence, *, credential_ref,
                                 binding_hash, clock_ms, authorize, read_only):
    try:
        command, evidence = snapshot_public_json([command, evidence])
        command_protocol = 'imortal-cex-read-binding-commit-v1' if read_only else 'imortal-cex-binding-commit-v1'
        evidence_protocol = 'imortal-cex-read-permission-evidence-v1' if read_only else 'imortal-cex-permission-evidence-v1'
        receipt_protocol = 'imortal-cex-read-binding-result-v1' if read_only else 'imortal-cex-binding-commit-result-v1'
        if (type(journal) is not AuthorizationJournal or type(command) is not dict
                or set(command) != set(_SCOPE) | {'protocol', 'requestId', 'permissionCommandDigest',
                                                'permissionCheckedAt', 'permissionExpiresAt'}
                or command['protocol'] != command_protocol
                or any(type(command[key]) is not str or _ID.fullmatch(command[key]) is None
                       for key in ('requestId', *_SCOPE[:5]))
                or command['exchangeId'] not in VENUES - DEX_VENUES
                or command['network'] != 'Exchange account'):
            raise ValueError()
        for value in (command['executionRef'], command['permissionCommandDigest'],
                      credential_ref, binding_hash):
            if type(value) is not str or _REF.fullmatch(value) is None or value == '0' * 64:
                raise ValueError()
        checked_at, expires_at = command['permissionCheckedAt'], command['permissionExpiresAt']
        if (type(checked_at) is not int or type(expires_at) is not int
                or not 0 <= checked_at < expires_at <= 2**53 - 1
                or expires_at - checked_at > 120000
                or type(evidence) is not dict or type(evidence.get('checkedAt')) is not int
                or type(evidence.get('expiresAt')) is not int or evidence.get('verified') is not True
                or evidence != {**{key: command[key] for key in _SCOPE},
                                'protocol': evidence_protocol,
                                **({'readOnly': True} if read_only else {}),
                                'commandDigest': command['permissionCommandDigest'],
                                'checkedAt': checked_at, 'expiresAt': expires_at, 'verified': True,
                                'credentialRef': credential_ref, 'bindingHash': binding_hash}):
            raise ValueError()
        last = -1

        def current():
            nonlocal last
            if authorize() is not True:
                raise ValueError()
            now = clock_ms()
            if type(now) is not int or not checked_at <= now < expires_at or now < last:
                raise ValueError()
            last = now
            return now

        command_digest = digest(command)
        current()
        entry = journal.commit_cex_binding(
            evidence_digest=command['permissionCommandDigest'], command_digest=command_digest,
            credential_ref=credential_ref, binding_hash=binding_hash, checked_at=checked_at,
            expires_at=expires_at, current_time=current, expected_evidence=evidence,
        )
        current()
        if journal.current(command['permissionCommandDigest']) != entry:
            raise ValueError()
        current()
        return {'protocol': receipt_protocol, 'commandDigest': command_digest,
                'credentialRef': credential_ref, 'bindingHash': binding_hash}
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_BINDING_REQUIRED') from None

def commit_existing_cex_callback_binding(journal, scope, command, *, clock_ms, authorize):
    """Commit independently staged permissions for this callback's account scope."""
    try:
        scope = _cex_callback_scope(scope)
        command = snapshot_public_json(command)
        if (type(command) is not dict or any(command.get(key) != scope[key]
                for key in ('accountId', 'ownerDeviceId', 'sessionId', 'exchangeId'))):
            raise ValueError()

        def current():
            return authorize(dict(scope), dict(command)) is True

        read_only = command.get('protocol') == 'imortal-cex-read-binding-commit-v1'
        evidence = _read_staged_cex_evidence(
            journal, command, clock_ms=clock_ms, authorize=current, read_only=read_only,
        )
        credential_ref, binding_hash = evidence['credentialRef'], evidence['bindingHash']
        _commit_verified_cex_binding(journal, command, evidence, credential_ref=credential_ref,
                                     binding_hash=binding_hash, clock_ms=clock_ms, authorize=current,
                                     read_only=read_only)
        _require_current_cex_binding(journal, command, credential_ref=credential_ref,
                                     binding_hash=binding_hash, authorize=current, read_only=read_only)
        return digest({'command': command, 'credentialRef': credential_ref, 'bindingHash': binding_hash})
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None

def complete_existing_cex_callback(callback_journal, binding_journal, scope, *, clock_ms,
                                  authorize_callback, enroll_credential, authorize_binding):
    """Consume a callback, enroll inside custody, then verify its committed binding."""
    try:
        if (type(callback_journal) is not AuthorizationJournal
                or type(binding_journal) is not AuthorizationJournal
                or callback_journal.stream == binding_journal.stream
                or not all(callable(port) for port in
                           (authorize_callback, enroll_credential, authorize_binding, clock_ms))):
            raise ValueError()

        def exchange(exact_scope, *, authorize):
            if authorize() is not True:
                raise ValueError()
            command = _call_with_cex_authorization(enroll_credential, exact_scope, authorize)
            return commit_existing_cex_callback_binding(
                binding_journal, exact_scope, command, clock_ms=clock_ms,
                authorize=lambda supplied, expected: (
                    authorize() is True and authorize_binding(supplied, expected) is True
                    and authorize() is True
                ),
            )

        return exchange_verified_cex_callback(callback_journal, scope, clock_ms=clock_ms,
                                              authorize=authorize_callback, exchange=exchange)
    except Exception:
        raise CustodyDenied('PROTECTED_CEX_LINK_REQUIRED') from None

def authorize_cex_dashboard_allocation(journal, scope, revision, allocation, *, resolve_binding, authorize):
    """Confirm the exact read-only binding used by one dashboard allocation."""
    try:
        scope, allocation = snapshot_public_json([scope, allocation])
        ids = ('requestId', 'accountId', 'agentId', 'ownerDeviceId', 'sessionId')
        if (type(scope) is not dict or set(scope) != set(ids)
                or any(type(scope[key]) is not str or _ID.fullmatch(scope[key]) is None for key in ids)
                or type(allocation) is not dict or set(allocation) != {'allocationRef', 'exchangeId', 'bindingRef'}
                or type(allocation['exchangeId']) is not str or allocation['exchangeId'] not in _CEX_LINK_METHODS
                or any(type(value) is not str or _REF.fullmatch(value) is None or value == '0' * 64
                       for value in (revision, allocation['allocationRef'], allocation['bindingRef']))):
            return False

        def current(binding):
            return authorize(dict(scope), revision, dict(allocation), snapshot_public_json(binding)) is True

        if not current(None):
            return False
        binding = snapshot_public_json(resolve_binding(dict(scope), revision, dict(allocation)))
        fields = ('accountId', 'agentId', 'ownerDeviceId', 'sessionId')
        if (type(binding) is not dict or set(binding) != {'command', 'credentialRef', 'bindingHash'}
                or digest(binding) != allocation['bindingRef'] or type(binding['command']) is not dict
                or any(binding['command'].get(key) != scope[key] for key in fields)
                or binding['command'].get('exchangeId') != allocation['exchangeId']):
            return False
        return require_current_cex_read_binding(
            journal, binding['command'], credential_ref=binding['credentialRef'],
            binding_hash=binding['bindingHash'], authorize=lambda: current(binding),
        )
    except Exception:
        return False
