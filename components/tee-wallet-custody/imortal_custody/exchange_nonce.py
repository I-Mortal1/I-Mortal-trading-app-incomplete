"""Protected nonce reservation; requires real current enrollment and checkpoint.

No service endpoint or production authority is supplied. This is not an API key
store and does not serialize request arrival at the exchange across workers.
"""
from .common import CustodyDenied, hex_digest
from .journal import AuthorizationJournal


class ProtectedExchangeNonceAllocator:
    def __init__(self, *, journal, enrollment, clock_ms):
        if (type(journal) is not AuthorizationJournal or not callable(clock_ms)
                or not callable(getattr(enrollment, 'is_current', None))):
            raise CustodyDenied('PROTECTED_EXCHANGE_NONCE_AUTHORITY_REQUIRED')
        self.journal, self.enrollment, self.clock = journal, enrollment, clock_ms

    def reserve(self, *, credential_ref, request_digest, authorize):
        try:
            credential_ref, request_digest = hex_digest(credential_ref), hex_digest(request_digest)
            if not callable(authorize):raise ValueError()
            previous = -1
            def current():
                nonlocal previous
                now = self.clock()
                if (type(now) is not int or not 0 < now < 2**63-1 or now < previous
                        or authorize() is not True
                        or self.enrollment.is_current(credential_ref, request_digest, now) is not True
                        or authorize() is not True):
                    raise ValueError()
                after = self.clock()
                if type(after) is not int or after < now or after >= 2**63-1:
                    raise ValueError()
                previous = after
                return after
            now = current()
            nonce = self.journal.reserve_exchange_nonce(credential_ref, request_digest, now_ms=now)
            # A failed final check leaves a burned reservation, never a reusable nonce.
            current()
            return nonce
        except Exception:
            raise CustodyDenied('EXCHANGE_NONCE_DENIED_OR_UNCERTAIN_DO_NOT_RETRY') from None
