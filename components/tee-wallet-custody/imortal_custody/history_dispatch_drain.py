"""Unselected, process-local drain for history dispatch and reply delivery."""

from hashlib import sha256
from inspect import getattr_static
from threading import Lock
from types import FunctionType, MethodType

from .common import CustodyDenied, digest
from .history_admission_cutover import AnchoredHistoryAdmissionCutover
from .history_admission_fence import fence_history_admission
from .history_delivery_ledger import HistoryDeliveryLedger
from .history_native_gateway import HistoryNativeGateway
from .history_request_admission import _is_digest
from .journal import AuthorizationJournal


_DENIED = 'PROTECTED_HISTORY_DISPATCH_DRAIN_DENIED_OR_UNCERTAIN'


class HistoryDispatchDrain:
    """Close admissions before checking for quiescence and retiring the writer.

    The native host must route all of this process's exchanges through one
    instance and verify delivery acknowledgements on the admitted channel.
    Other processes require independent fences.
    """

    def __init__(self, *, gateway, journal, deliveries):
        try:
            if (type(gateway) is not HistoryNativeGateway or type(journal) is not AuthorizationJournal
                    or type(deliveries) is not HistoryDeliveryLedger or deliveries.replay_stream != journal.stream):
                raise ValueError()
            authorizer = getattr_static(gateway, '_authorize')
            if (type(authorizer) is not MethodType
                    or type(authorizer.__self__) is not AnchoredHistoryAdmissionCutover
                    or authorizer.__func__ is not AnchoredHistoryAdmissionCutover.authorize_request):
                raise ValueError()
            cutover = authorizer.__self__
            resources, selection = getattr_static(cutover, '_resources'), getattr_static(cutover, '_expected')
            if resources[0][0] is not journal or selection['activeStream'] != journal.stream:
                raise ValueError()
            self._gateway, self._journal, self._authorizer = gateway, journal, authorizer
            self._resources, self._selection, self._stream = resources, selection, journal.stream
            self._exchange = MethodType(HistoryNativeGateway.exchange, gateway)
            self._deliveries = deliveries
            self._delivery_methods = tuple(MethodType(method, deliveries) for method in (
                HistoryDeliveryLedger.require_clear, HistoryDeliveryLedger.prepare, HistoryDeliveryLedger.acknowledge,
            ))
            self._lock = Lock()
            self._target = None
            self._in_flight = 0
            self._delivery_uncertain = False
            self._retirement_started = False
            self._check()
            self._dispatch_permitted = self._delivery_methods[0]() is True
        except Exception:
            raise CustodyDenied(_DENIED) from None

    def _check(self):
        cutover = self._authorizer.__self__
        if (getattr_static(self._gateway, '_authorize') is not self._authorizer
                or getattr_static(self._gateway, 'exchange') is not self._exchange.__func__
                or getattr_static(cutover, '_resources') is not self._resources
                or getattr_static(cutover, '_expected') is not self._selection
                or getattr_static(self._journal, 'stream') != self._stream
                or self._selection['activeStream'] != self._stream
                or getattr_static(self._deliveries, '_replay_stream') != self._stream
                or any(getattr_static(self._deliveries, method.__func__.__name__) is not method.__func__
                       for method in self._delivery_methods)):
            raise CustodyDenied(_DENIED)

    def dispatch(self, frame, *, authenticated_owner, channel_current, deliver):
        if type(deliver) not in (FunctionType, MethodType):
            raise CustodyDenied(_DENIED)
        with self._lock:
            self._check()
            if self._target is not None or self._delivery_uncertain or not self._dispatch_permitted:
                raise CustodyDenied(_DENIED)
            self._in_flight += 1
        try:
            reply = self._exchange(frame, authenticated_owner=authenticated_owner, channel_current=channel_current)
            try:
                self._check()
                if channel_current() is not True:
                    raise ValueError()
                reply_digest = sha256(reply.encode('utf-8')).hexdigest()
                self._delivery_methods[1](reply_digest)
                self._check()
                if channel_current() is not True:
                    raise ValueError()
                acknowledgement = deliver(reply, reply_digest)
                if (type(acknowledgement) is not str or acknowledgement != reply_digest
                        or channel_current() is not True):
                    raise ValueError()
                self._check()
                self._delivery_methods[2](reply_digest)
            except Exception:
                with self._lock:
                    self._delivery_uncertain = True
                raise CustodyDenied(_DENIED) from None
        finally:
            with self._lock:
                self._in_flight -= 1

    def begin_drain(self, next_stream, *, authorize):
        try:
            if (not _is_digest(next_stream) or next_stream == self._stream
                    or type(authorize) not in (FunctionType, MethodType)):
                raise ValueError()
            self._check()
            binding = digest({'protocol': 'imortal-history-dispatch-drain-v1',
                              'stream': self._stream, 'next_stream': next_stream,
                              'generation': self._selection['generation']})
            if authorize(binding) is not True:
                raise ValueError()
            with self._lock:
                self._check()
                if self._target is not None or self._retirement_started:
                    raise ValueError()
                self._target = next_stream
        except Exception:
            raise CustodyDenied(_DENIED) from None

    def retire(self, *, expected_sequence, expected_head, authorize):
        """A busy dispatcher returns a denial before a journal attempt starts."""
        with self._lock:
            self._check()
            if (self._target is None or self._in_flight != 0 or self._retirement_started or self._delivery_uncertain
                    or type(authorize) not in (FunctionType, MethodType)):
                raise CustodyDenied(_DENIED)
            self._delivery_methods[0]()
            self._retirement_started = True
            target = self._target
        return fence_history_admission(self._journal, stream=self._stream, next_stream=target,
                                       expected_sequence=expected_sequence, expected_head=expected_head,
                                       authorize=authorize)
