"""Durable per-credential outbound exclusion, NOT an auto-expiring lease.

An uncertain/crashed request blocks the lane until an independent recovery design
can prove prior sends quiescent and reconcile effects. This module has no reset,
force-unlock, takeover or retry API. All senders must use one protected authority.
"""
from copy import deepcopy
from .common import CustodyDenied, canonical, digest, hex_digest
from .journal import AuthorizationJournal


class ProtectedExchangeOutbound:
    def __init__(self, *, journal, enrollment, clock_ms):
        if (type(journal) is not AuthorizationJournal or not callable(clock_ms)
                or not callable(getattr(enrollment,'is_current',None))):
            raise CustodyDenied('PROTECTED_OUTBOUND_AUTHORITY_REQUIRED')
        self.journal,self.enrollment,self.clock=journal,enrollment,clock_ms

    def run(self, *, credential_ref, request_digest, prepare, send, authorize):
        lane=None
        try:
            credential_ref,request_digest=hex_digest(credential_ref),hex_digest(request_digest)
            if not all(callable(f) for f in (prepare,send,authorize)):raise ValueError()
            last=-1
            def current():
                nonlocal last
                now=self.clock()
                if (type(now) is not int or not 0 < now < 2**63-1 or now<last
                        or authorize() is not True
                        or self.enrollment.is_current(credential_ref,request_digest,now) is not True
                        or authorize() is not True):raise ValueError()
                if lane is not None and self.journal.current(lane['request_id'])!=lane:raise ValueError()
                after=self.clock()
                if type(after) is not int or after<now or after>=2**63-1:raise ValueError()
                last=after
                return True
            current()
            lane=self.journal.acquire_exchange_lane(credential_ref,request_digest,now_ms=last)
            current()
            # Reserve nonce/construct exact egress receipts ONLY after lane acquisition.
            prepared=prepare(authorize=current)
            current()
            # Trusted protected sender must propagate this callback into actual I/O.
            result=send(prepared,authorize=current)
            current()
            if type(result) is not dict or len(canonical(result))>262144:raise ValueError()
            result=deepcopy(result)
            lane=self.journal.finish_exchange_lane(lane,result_digest=digest(result))
            # Check publication after CAS with the same time/enrollment/root guards.
            # A completed reservation is terminal and cannot authorize another send.
            current()
            return result
        except Exception:
            if lane is not None:
                try:self.journal.finish_exchange_lane(lane)
                except Exception:pass
            raise CustodyDenied('OUTBOUND_BLOCKED_OR_UNCERTAIN_DO_NOT_RETRY') from None
