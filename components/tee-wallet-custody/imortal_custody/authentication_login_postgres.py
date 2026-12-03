"""I_Mortal SQL half of a protected initial-login replay ledger.

The issuer must supply an independently admitted, exclusively leased database
connection and fence attempts in its independent journal. SQL results do not
authorize login. There is no database discovery, retry, or credential handling.
"""
import threading

from .authentication_login_replay import describe_initial_login_reservation
from .common import CustodyDenied, hex_digest, snapshot_public_json
from .sql_transaction_state import require_idle_transaction


class InitialLoginPostgresLedger:
    def __init__(self, *, connection):
        self._connection = connection
        self._owner = threading.current_thread()
        self._busy = False
        self._retired = False

    def reserve(self, *, key_record, outstanding_challenge, now):
        challenge = snapshot_public_json(outstanding_challenge)
        reservation = describe_initial_login_reservation(
            key_record=key_record, outstanding_challenge=challenge, now=now,
        )
        return self._execute(
            'SELECT imortal_initial_login_replay_v1.reserve(%s,%s,%s,%s)',
            (bytes.fromhex(challenge['nonce']), bytes.fromhex(reservation.transcript_sha256),
             challenge['issued_at'], reservation.expires_at),
            reservation=True,
        )

    def consume(self, *, nonce, expected_transcript_digest):
        """Attempt the commit even for a digest mismatch or expired reservation."""
        if type(nonce) is not str or type(expected_transcript_digest) is not str:
            raise CustodyDenied('LOGIN_REPLAY_INPUT_DENIED')
        nonce_bytes = bytes.fromhex(hex_digest(nonce))
        if nonce_bytes == bytes(32):
            raise CustodyDenied('LOGIN_REPLAY_INPUT_DENIED')
        return self._execute(
            'SELECT imortal_initial_login_replay_v1.consume(%s,%s)',
            (nonce_bytes, bytes.fromhex(hex_digest(expected_transcript_digest))),
            reservation=False,
        )

    def _execute(self, statement, parameters, *, reservation):
        if self._owner is not threading.current_thread() or self._busy or self._retired:
            raise CustodyDenied('LOGIN_REPLAY_SQL_CONNECTION_UNAVAILABLE')
        self._busy = True
        try:
            connection = self._connection
            if connection.autocommit is not True or connection.closed is not False:
                raise CustodyDenied('LOGIN_REPLAY_SQL_CONNECTION_UNAVAILABLE')
            require_idle_transaction(connection)
            with connection.transaction():
                row = connection.execute(statement, parameters).fetchone()
            # Process the outcome only after commit. 'denied' is a committed
            # burn, so handling it inside the transaction could undo it.
            require_idle_transaction(connection)
            if type(row) is not tuple or len(row) != 1:
                raise ValueError()
            result = row[0]
            if reservation and type(result) is bool:
                return result
            if not reservation and type(result) is str and result in ('consumed', 'denied', 'unavailable'):
                return result
            raise ValueError()
        except Exception:
            self._retired = True
            raise CustodyDenied('LOGIN_REPLAY_SQL_OUTCOME_UNCERTAIN_DO_NOT_RETRY') from None
        finally:
            self._busy = False
