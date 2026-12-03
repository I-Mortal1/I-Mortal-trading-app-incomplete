"""I_Mortal login nonce journal backed by an independently enrolled checkpoint.

The protected host must provision a dedicated stream and verify the checkpoint
service and journal storage are independent of the login SQL restore boundary.
This adapter never enrolls a stream, discovers a service, or admits a session.
"""
import threading

from .I_Mortal_checkpoint_client import SignedCheckpointClient
from .authentication_login_ledger import LoginJournalAcknowledgement
from .authentication_login_replay import InitialLoginReservation
from .common import CustodyDenied, hex_digest
from .journal import AuthorizationJournal


_MAXIMUM_RESERVATIONS = 10_000
_OUTCOMES = {'consumed': 'sql-consumed', 'denied': 'sql-denied',
             'unavailable': 'sql-unavailable'}
_STATES = frozenset({'reserved', 'published', 'burned', *_OUTCOMES.values()})
_FIELDS = frozenset({'request_id', 'protocol', 'state', 'transcript_sha256', 'expires_at'})
_PROTOCOL = 'imortal-initial-login-journal-v1'


class AnchoredInitialLoginJournal:
    """Use a dedicated AuthorizationJournal stream with signed checkpoint reads and CAS."""

    def __init__(self, *, journal, expected_stream, trusted_clock):
        if (type(journal) is not AuthorizationJournal
                or type(journal.anchor) is not SignedCheckpointClient
                or type(expected_stream) is not str
                or hex_digest(expected_stream) == '0' * 64 or journal.stream != expected_stream
                or not callable(trusted_clock)):
            raise CustodyDenied('INITIAL_LOGIN_ANCHORED_JOURNAL_REQUIRED')
        self._journal = journal
        self._anchor = journal.anchor
        self._stream = expected_stream
        self._clock = trusted_clock
        self._last_time = 0
        self._owner = threading.current_thread()
        self._busy = False
        self._retired = False

    def _check_fresh(self, expires_at):
        now = self._clock()
        if type(now) is not int or not max(1, self._last_time) <= now < expires_at <= now + 60:
            raise CustodyDenied('INITIAL_LOGIN_JOURNAL_DEADLINE_DENIED')
        self._last_time = now

    def _transition(self, reservation, before, after, *, fresh=False):
        if (type(reservation) is not InitialLoginReservation
                or type(reservation.nonce_id) is not str or hex_digest(reservation.nonce_id) == '0' * 64
                or type(reservation.transcript_sha256) is not str
                or hex_digest(reservation.transcript_sha256) == '0' * 64
                or type(reservation.expires_at) is not int or not 1 <= reservation.expires_at < 2**63):
            raise CustodyDenied('INITIAL_LOGIN_RESERVATION_REQUIRED')
        if self._busy or self._retired or threading.current_thread() is not self._owner:
            raise CustodyDenied('INITIAL_LOGIN_ANCHORED_JOURNAL_UNAVAILABLE')
        self._busy = True
        try:
            journal = self._journal
            if journal.anchor is not self._anchor or journal.stream != self._stream:
                raise CustodyDenied('INITIAL_LOGIN_JOURNAL_IDENTITY_CHANGED')
            event = {
                'request_id': reservation.nonce_id, 'protocol': _PROTOCOL, 'state': after,
                'transcript_sha256': reservation.transcript_sha256, 'expires_at': reservation.expires_at,
            }

            def update(rows):
                if any(set(row) != _FIELDS or row['protocol'] != _PROTOCOL or row['state'] not in _STATES
                       for row in rows.values()):
                    raise CustodyDenied('INITIAL_LOGIN_DEDICATED_JOURNAL_REQUIRED')
                old = rows.get(reservation.nonce_id)
                if before is None:
                    if old is not None or len(rows) >= _MAXIMUM_RESERVATIONS:
                        raise CustodyDenied('INITIAL_LOGIN_JOURNAL_RESERVATION_DENIED')
                elif old != {**event, 'state': before}:
                    raise CustodyDenied('INITIAL_LOGIN_JOURNAL_TRANSITION_DENIED')
                if fresh:
                    self._check_fresh(reservation.expires_at)
                return event

            committed = AuthorizationJournal._append(journal, update)
            if (committed != event or journal.anchor is not self._anchor
                    or journal.stream != self._stream):
                raise CustodyDenied('INITIAL_LOGIN_JOURNAL_COMMIT_UNCERTAIN')
            if fresh:
                self._check_fresh(reservation.expires_at)
            return LoginJournalAcknowledgement(
                reservation.nonce_id, reservation.transcript_sha256, reservation.expires_at, after,
            )
        except Exception:
            self._retired = True
            raise CustodyDenied('INITIAL_LOGIN_ANCHORED_JOURNAL_DENIED_OR_UNCERTAIN') from None
        finally:
            self._busy = False

    def begin(self, reservation):
        return self._transition(reservation, None, 'reserved', fresh=True)

    def publish(self, reservation):
        return self._transition(reservation, 'reserved', 'published', fresh=True)

    def burn(self, reservation):
        # An expired attempt is still spent. The issuer separately checks time
        # and may never turn an expired or uncertain burn into login authority.
        return self._transition(reservation, 'published', 'burned')

    def record_sql_outcome(self, reservation, outcome):
        if type(outcome) is not str or outcome not in _OUTCOMES:
            raise CustodyDenied('INITIAL_LOGIN_SQL_OUTCOME_DENIED')
        return self._transition(reservation, 'burned', _OUTCOMES[outcome])
