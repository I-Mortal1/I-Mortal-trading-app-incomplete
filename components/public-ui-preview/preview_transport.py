"""I_Mortal public preview admission/write leases; NO socket or I/O ports.

Opaque tokens/batches are internal transport coordination, never authentication
or signing grants. Physical close must be performed by a separately accepted
listener before it calls release_after_close; this module cannot prove it.
"""
from dataclasses import dataclass
import threading,time
from preview_http import PublicPreviewHttp
from preview_connection import PublicPreviewConnection
MAX_CONNECTIONS=8
MAX_WRITE=65536

@dataclass(frozen=True,repr=False)
class PublicWriteBatch:
    offset:int
    data:bytes
    def __repr__(self):return 'I_MortalPublicWriteBatch [bytes redacted]'

@dataclass(frozen=True,eq=False,repr=False)
class _Token:
    owner:object
    cancelled:threading.Event
    def __repr__(self):return 'I_MortalPreviewLeaseToken [opaque]'

@dataclass(repr=False)
class _Lease:
    connection:PublicPreviewConnection
    phase:str='receiving'
    wire:bytes|None=None
    offset:int=0
    pending:PublicWriteBatch|None=None

class PublicPreviewTransport:
    __slots__=('_http','_clock','_lock','_leases','_stopping','_creating','_owner')
    def __init__(self,http,*,clock=time.monotonic):
        if type(http) is not PublicPreviewHttp or not callable(clock):raise ValueError('PUBLIC_PREVIEW_TRANSPORT_INVALID')
        self._http=http;self._clock=clock;self._lock=threading.RLock();self._leases={};self._stopping=threading.Event();self._creating=0;self._owner=object()
    def __repr__(self):return 'I_MortalPublicPreviewTransport [no request diagnostics]'
    def _lease(self,token):return self._leases.get(token) if type(token) is _Token and token.owner is self._owner else None
    def _retire(self,state):
        state.phase='closing';state.connection.close();state.wire=None;state.pending=None
    def _live(self,state):
        if state.phase=='closing':return False
        if self._stopping.is_set() or not state.connection.live_for_write() or state.phase=='closing' or self._stopping.is_set():self._retire(state);return False
        return True
    @property
    def reserved_count(self):
        with self._lock:return len(self._leases)+self._creating
    def state(self,token):
        with self._lock:
            state=self._lease(token)
            return state.phase if state is not None else 'closed'
    def accept(self):
        with self._lock:
            if self._stopping.is_set() or len(self._leases)+self._creating>=MAX_CONNECTIONS:return None
            self._creating+=1
        connection=None;token=None;signal=threading.Event()
        try:
            connection=PublicPreviewConnection(self._http,clock=self._clock,cancel_event=signal)
        except Exception:pass
        finally:
            with self._lock:
                self._creating-=1
                if connection is not None:
                    if self._stopping.is_set() or signal.is_set():connection.close()
                    else:
                        token=_Token(self._owner,signal);self._leases[token]=_Lease(connection)
        return token
    def receive(self,token,chunk):
        with self._lock:
            state=self._lease(token)
            if state is None:return False
            if self._stopping.is_set():self._retire(state);return False
            if state.phase!='receiving':
                if state.phase!='closing':self._retire(state)
                return False
            wire=state.connection.receive(chunk)
            if wire is not None and self._live(state):state.wire=wire;state.phase='writing';return True
            if state.connection.closed:self._retire(state);return False
            return True
    def next_write(self,token):
        with self._lock:
            state=self._lease(token)
            if state is None or not self._live(state) or state.phase!='writing':return None
            if state.pending is None:state.pending=PublicWriteBatch(state.offset,state.wire[state.offset:state.offset+MAX_WRITE])
            return state.pending
    def acknowledge(self,token,batch,written):
        with self._lock:
            state=self._lease(token)
            if state is None or not self._live(state):return False
            if state.phase!='writing' or type(batch) is not PublicWriteBatch or batch is not state.pending or batch.offset!=state.offset or type(written) is not int or not 1<=written<=len(batch.data):self._retire(state);return False
            state.offset+=written;state.pending=None
            if state.offset==len(state.wire):self._retire(state)
            return True
    def cancel(self,token):
        if type(token) is not _Token or token.owner is not self._owner or type(token.cancelled) is not threading.Event:return False
        token.cancelled.set()  # Visible to in-flight work before waiting for the pool lock.
        with self._lock:
            state=self._lease(token)
            if state is None:return False
            self._retire(state);return True
    def reap(self):
        with self._lock:
            for token,state in tuple(self._leases.items()):
                if self._lease(token) is state:self._live(state)
    def release_after_close(self,token):
        # Trusted listener acknowledgement, NOT independent OS close evidence.
        with self._lock:
            state=self._lease(token)
            if state is None or state.phase!='closing':return False
            del self._leases[token];return True
    def shutdown(self):
        self._stopping.set()
        with self._lock:
            for state in tuple(self._leases.values()):self._retire(state)
