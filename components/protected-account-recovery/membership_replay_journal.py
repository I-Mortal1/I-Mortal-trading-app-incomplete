"""I_Mortal candidate one-use membership journal for a protected caller."""

from threading import current_thread

from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient
from imortal_custody.common import CustodyDenied, hex_digest
from imortal_custody.journal import AuthorizationJournal
from membership_replay import MembershipReservation


_PROTOCOL = 'imortal-membership-replay-journal-v1'
_FIELDS = frozenset({'protocol', 'request_id', 'transcript_sha256', 'expires_at', 'state'})
_CAPACITY = 10_000


def _reference(value):
    if type(value) is not str:
        return False
    try:
        return hex_digest(value) != '0' * 64
    except CustodyDenied:
        return False


class AnchoredMembershipJournal:
    """Reserve or burn an exact descriptor on an independently anchored stream.

    The protected caller provisions and verifies the dedicated stream and its
    checkpoint service. A confirmed burn is replay protection only.
    """

    def __init__(self, *, journal, expected_stream, trusted_clock):
        if (type(journal) is not AuthorizationJournal
                or type(journal.anchor) is not SignedCheckpointClient
                or not _reference(expected_stream) or journal.stream != expected_stream
                or not callable(trusted_clock)):
            raise CustodyDenied('MEMBERSHIP_ANCHORED_JOURNAL_REQUIRED')
        self._resources = (journal, journal.anchor, expected_stream, trusted_clock)
        self._owner = current_thread()
        self._last_time = 0
        self._busy = False
        self._retired = False

    def _require_current(self, resources):
        journal, anchor, stream, _ = resources
        if (self._retired or current_thread() is not self._owner
                or self._resources is not resources
                or journal.anchor is not anchor or journal.stream != stream):
            raise CustodyDenied('MEMBERSHIP_ANCHORED_JOURNAL_UNAVAILABLE')

    def _require_fresh(self, resources, expires_at):
        self._require_current(resources)
        now = resources[3]()
        self._require_current(resources)
        if type(now) is not int or not max(1, self._last_time) <= now < expires_at <= now + 60:
            raise CustodyDenied('MEMBERSHIP_JOURNAL_DEADLINE_DENIED')
        self._last_time = now

    def _transition(self, reservation, *, burn):
        if (type(reservation) is not MembershipReservation
                or not _reference(reservation.nonce_id)
                or not _reference(reservation.transcript_sha256)
                or type(reservation.expires_at) is not int
                or not 1 <= reservation.expires_at < 2**63):
            raise CustodyDenied('MEMBERSHIP_RESERVATION_REQUIRED')
        resources = self._resources
        journal = resources[0]
        self._require_current(resources)
        if self._busy:
            self._retired = True
            raise CustodyDenied('MEMBERSHIP_ANCHORED_JOURNAL_UNAVAILABLE')
        self._busy = True
        event = {
            'protocol': _PROTOCOL, 'request_id': reservation.nonce_id,
            'transcript_sha256': reservation.transcript_sha256,
            'expires_at': reservation.expires_at, 'state': 'burned' if burn else 'reserved',
        }
        try:
            def update(rows):
                self._require_current(resources)
                if (type(rows) is not dict or len(rows) > _CAPACITY
                        or any(type(row) is not dict or set(row) != _FIELDS
                               or not _reference(slot)
                               or type(row['protocol']) is not str
                               or type(row['request_id']) is not str
                               or row['protocol'] != _PROTOCOL or row['request_id'] != slot
                               or not _reference(row['transcript_sha256'])
                               or type(row['expires_at']) is not int
                               or not 1 <= row['expires_at'] < 2**63
                               or type(row['state']) is not str
                               or row['state'] not in {'reserved', 'burned'}
                               for slot, row in rows.items())):
                    raise CustodyDenied('MEMBERSHIP_DEDICATED_JOURNAL_REQUIRED')
                old = rows.get(reservation.nonce_id)
                if burn:
                    if old != {**event, 'state': 'reserved'}:
                        raise CustodyDenied('MEMBERSHIP_JOURNAL_TRANSITION_DENIED')
                else:
                    if old is not None or len(rows) >= _CAPACITY:
                        raise CustodyDenied('MEMBERSHIP_JOURNAL_RESERVATION_DENIED')
                    self._require_fresh(resources, reservation.expires_at)
                return event.copy()

            committed = AuthorizationJournal._append(journal, update)
            self._require_current(resources)
            if committed != event or AuthorizationJournal.current(journal, reservation.nonce_id) != event:
                raise CustodyDenied('MEMBERSHIP_JOURNAL_COMMIT_UNCERTAIN')
            # An expired or uncertain burn stays spent and grants no permission.
            self._require_fresh(resources, reservation.expires_at)
        except Exception:
            self._retired = True
            raise CustodyDenied('MEMBERSHIP_ANCHORED_JOURNAL_DENIED_OR_UNCERTAIN') from None
        finally:
            self._busy = False

    def reserve(self, reservation):
        self._transition(reservation, burn=False)

    def burn(self, reservation):
        self._transition(reservation, burn=True)
