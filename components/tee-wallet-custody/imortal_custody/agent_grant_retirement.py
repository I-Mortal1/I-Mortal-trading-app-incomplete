"""Protected host operation for retiring a resolved agent trading grant."""
import re

from .common import CustodyDenied, digest, snapshot_public_json
from .journal import AuthorizationJournal
from .trading_subject import snapshot_trading_subject
from .trading_catalog import VENUES

_STOP_IDS = ('requestId', 'accountId', 'agentId', 'ownerDeviceId', 'sessionId',
             'grantId', 'connectionId', 'exchangeId')


def execute_agent_stop(journal, command, *, resolve_subject, authorize, disconnect, clock_ms):
    """Retire a grant only after matching its authoritative exchange and network."""
    try:
        command = snapshot_public_json(command)
        if (type(command) is not dict or set(command) != {*_STOP_IDS, 'protocol', 'network'}
                or command['protocol'] != 'imortal-agent-stop-v1'
                or any(type(command[key]) is not str
                       or re.fullmatch(r'[-A-Za-z0-9_:.]{1,160}', command[key]) is None
                       for key in _STOP_IDS)
                or command['exchangeId'] not in VENUES or type(command['network']) is not str
                or re.fullmatch(r'[-A-Za-z0-9_:. ]{1,160}', command['network']) is None):
            raise ValueError()
        if authorize(dict(command), None) is not True:
            raise ValueError()
        resolved = snapshot_public_json(resolve_subject(dict(command)))
        if (type(resolved) is not dict or set(resolved) != {'subject', 'exchangeId', 'network'}
                or resolved['exchangeId'] != command['exchangeId']
                or resolved['network'] != command['network']):
            raise ValueError()
        subject = snapshot_trading_subject(resolved['subject'])

        def current(actual):
            return actual == subject and authorize(dict(command), dict(subject)) is True

        revoke_trading_connection(journal, subject=subject, clock_ms=clock_ms, authorize=current)
        disconnect_active = True

        def disconnect_current():
            return (disconnect_active and current(subject) and journal.agent_grant_is_retired(
                account_ref=subject['account_ref'], grant_ref=subject['grant_ref']) is True
                and current(subject))

        try:
            if not disconnect_current() or disconnect(
                    dict(command), dict(subject), authorize=disconnect_current) is not True:
                raise ValueError()
            if not disconnect_current():
                raise ValueError()
        finally:
            disconnect_active = False
        return {'protocol': 'imortal-agent-stop-result-v1', 'commandDigest': digest(command),
                'exchangeDisconnected': True}
    except Exception:
        raise CustodyDenied('TRADING_STOP_UNCONFIRMED') from None


def revoke_trading_connection(journal, *, subject, clock_ms, authorize):
    """Confirm durable retirement after independent stop authorization.

    The protected host resolves the subject from the connection. The callback
    checks the actor's authority to stop it independently of the trading grant.
    """
    try:
        subject = snapshot_trading_subject(subject)
        if type(journal) is not AuthorizationJournal:
            raise ValueError()
        scope = {field: subject[field] for field in ('account_ref', 'grant_ref')}
        previous = -1

        def current():
            nonlocal previous
            if authorize(dict(subject)) is not True:
                raise ValueError()
            now = clock_ms()
            if type(now) is not int or not 0 <= now < 2**63 or now < previous:
                raise ValueError()
            previous = now
            return now

        current()
        if not journal.agent_grant_is_retired(**scope):
            try:
                journal.retire_agent_grant(**scope, current_time=current)
            except CustodyDenied as exc:
                if exc.args != ('AGENT_GRANT_ALREADY_RETIRED',):
                    raise
        current()
        if not journal.agent_grant_is_retired(**scope):
            raise ValueError()
        current()
        return True
    except Exception:
        raise CustodyDenied('TRADING_STOP_UNCONFIRMED') from None
