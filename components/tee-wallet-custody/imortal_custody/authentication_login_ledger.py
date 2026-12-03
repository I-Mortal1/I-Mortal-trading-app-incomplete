"""I_Mortal candidate ordering for SQL and independent login replay state.

Only a trusted issuer may provide the two ports. The journal port must be
independent of SQL restores and enforce atomic transitions with fresh writer
fencing. The acknowledgement structure cannot establish that provenance.
"""
from dataclasses import dataclass
import hashlib
import threading
from typing import Protocol

from .authentication_login_postgres import InitialLoginPostgresLedger
from .authentication_login_replay import (
    InitialLoginReservation, _NONCE_DOMAIN, describe_initial_login_reservation,
)
from .common import CustodyDenied, hex_digest, snapshot_public_json


@dataclass(frozen=True, slots=True)
class LoginJournalAcknowledgement:
    nonce_id: str
    transcript_sha256: str
    expires_at: int
    state: str


class IndependentLoginJournal(Protocol):
    """Trusted port. Failed or uncertain transitions never restore replay state."""

    def begin(self, reservation: InitialLoginReservation) -> LoginJournalAcknowledgement: ...
    def publish(self, reservation: InitialLoginReservation) -> LoginJournalAcknowledgement: ...
    def burn(self, reservation: InitialLoginReservation) -> LoginJournalAcknowledgement: ...
    def record_sql_outcome(self, reservation: InitialLoginReservation,
                           outcome: str) -> LoginJournalAcknowledgement: ...


def _require_state(ack, reservation, state):
    if (type(ack) is not LoginJournalAcknowledgement
            or type(ack.state) is not str or ack.state != state
            or type(ack.nonce_id) is not str or ack.nonce_id != reservation.nonce_id
            or type(ack.transcript_sha256) is not str
            or ack.transcript_sha256 != reservation.transcript_sha256
            or type(ack.expires_at) is not int or ack.expires_at != reservation.expires_at):
        raise CustodyDenied('INITIAL_LOGIN_JOURNAL_ACKNOWLEDGEMENT_DENIED')


class InitialLoginReplayLedger:
    """Compose the two ledgers without granting session or proof authority."""

    def __init__(self, *, sql: InitialLoginPostgresLedger, journal: IndependentLoginJournal):
        if type(sql) is not InitialLoginPostgresLedger:
            raise CustodyDenied('INITIAL_LOGIN_SQL_ADAPTER_REQUIRED')
        self._sql = sql
        self._journal = journal
        self._owner = threading.current_thread()
        self._busy = False
        self._retired = False

    def _enter(self):
        if self._busy or self._retired or threading.current_thread() is not self._owner:
            raise CustodyDenied('INITIAL_LOGIN_LEDGER_UNAVAILABLE')
        self._busy = True

    def reserve(self, *, key_record, outstanding_challenge, now):
        # Snapshot before callbacks can alter the inputs for the SQL half.
        record = snapshot_public_json(key_record)
        challenge = snapshot_public_json(outstanding_challenge)
        reservation = describe_initial_login_reservation(
            key_record=record, outstanding_challenge=challenge, now=now,
        )
        self._enter()
        try:
            _require_state(self._journal.begin(reservation), reservation, 'reserved')
            if self._sql.reserve(key_record=record, outstanding_challenge=challenge, now=now) is not True:
                raise CustodyDenied('INITIAL_LOGIN_SQL_RESERVATION_DENIED')
            _require_state(self._journal.publish(reservation), reservation, 'published')
            return reservation
        except Exception:
            self._retired = True
            raise CustodyDenied('INITIAL_LOGIN_LEDGER_RESERVATION_DENIED_OR_UNCERTAIN') from None
        finally:
            self._busy = False

    def consume(self, *, reservation, nonce):
        if (type(reservation) is not InitialLoginReservation or type(nonce) is not str
                or type(reservation.nonce_id) is not str or type(reservation.transcript_sha256) is not str
                or type(reservation.expires_at) is not int or not 1 <= reservation.expires_at < 2**63):
            raise CustodyDenied('INITIAL_LOGIN_RESERVATION_REQUIRED')
        nonce_bytes = bytes.fromhex(hex_digest(nonce))
        if (nonce_bytes == bytes(32)
                or hashlib.sha256(_NONCE_DOMAIN + nonce_bytes).hexdigest() != reservation.nonce_id
                or hex_digest(reservation.transcript_sha256) == '0' * 64):
            raise CustodyDenied('INITIAL_LOGIN_RESERVATION_REQUIRED')
        self._enter()
        try:
            # A restore or uncertain commit cannot undo the independent burn.
            _require_state(self._journal.burn(reservation), reservation, 'burned')
            outcome = self._sql.consume(nonce=nonce, expected_transcript_digest=reservation.transcript_sha256)
            expected = {'consumed': 'sql-consumed', 'denied': 'sql-denied', 'unavailable': 'sql-unavailable'}
            if type(outcome) is not str or outcome not in expected:
                raise CustodyDenied('INITIAL_LOGIN_SQL_CONSUMPTION_UNCERTAIN')
            ack = self._journal.record_sql_outcome(reservation, outcome)
            _require_state(ack, reservation, expected[outcome])
            return outcome
        except Exception:
            self._retired = True
            raise CustodyDenied('INITIAL_LOGIN_LEDGER_CONSUMPTION_DENIED_OR_UNCERTAIN') from None
        finally:
            self._busy = False
