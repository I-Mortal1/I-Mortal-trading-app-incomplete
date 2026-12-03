"""I_Mortal preview framing/lifecycle only; no sockets, I/O or credential ports.

Limits require a future listener to poll deadlines and bound reads/writes before
buffering. Cancellation cannot retract bytes a transport has already sent.
"""
import math,re,threading,time
from preview_adapter import PreviewReply,SECURITY,MIME,MAX_ASSET,ERRORS
from preview_http import PublicPreviewHttp,MAX_REQUEST
TIMEOUT_SECONDS=5.0
MAX_CHUNKS=128
REASONS={200:'OK',206:'Partial Content',400:'Bad Request',404:'Not Found',405:'Method Not Allowed',416:'Range Not Satisfiable',503:'Service Unavailable'}
EXTRA_ERRORS={400:{b'{"code":"PUBLIC_PREVIEW_HTTP_REQUEST_DENIED"}'},416:{b'{"code":"PUBLIC_PREVIEW_RANGE_UNAVAILABLE"}'}}

def encode_public_reply(reply,*,head=False):
    try:
        if type(reply) is not PreviewReply or type(head) is not bool or type(reply.status) is not int or reply.status not in REASONS or type(reply.body) is not bytes or len(reply.body)>MAX_ASSET or type(reply.headers) is not tuple or not 1<=len(reply.headers)<=16:raise ValueError()
        allowed={k for k,v in SECURITY}|{'Content-Type','Content-Length','Connection','Accept-Ranges','Content-Range','Allow'}
        headers={};size=0
        for pair in reply.headers:
            if type(pair) is not tuple or len(pair)!=2:raise ValueError()
            name,value=pair
            if type(name) is not str or name not in allowed or name in headers or type(value) is not str or len(value)>512 or any(ord(c)<32 or ord(c)>126 for c in value):raise ValueError()
            size+=len(name)+len(value)+4
            if size>4096:raise ValueError()
            headers[name]=value
        if any(headers.get(k)!=v for k,v in SECURITY) or headers.get('Connection')!='close' or headers.get('Content-Type') not in set(MIME.values()):raise ValueError()
        length=headers.get('Content-Length','')
        if re.fullmatch(r'0|[1-9][0-9]{0,8}',length) is None or int(length)>MAX_ASSET:raise ValueError()
        count=int(length)
        if (not head or reply.body) and len(reply.body)!=count:raise ValueError()
        if headers.get('Accept-Ranges','bytes')!='bytes' or 'Allow' in headers and headers['Allow']!='GET, HEAD':raise ValueError()
        if reply.status>=400:
            bodies=set(EXTRA_ERRORS.get(reply.status,set()))
            if reply.status in ERRORS:bodies.add(ERRORS[reply.status])
            if reply.body not in bodies and not (head and not reply.body and count in {len(b) for b in bodies}):raise ValueError()
        content=headers.get('Content-Range')
        if reply.status==206:
            match=re.fullmatch(r'bytes ([0-9]{1,9})-([0-9]{1,9})/([0-9]{1,9})',content or '')
            if match is None:raise ValueError()
            start,end,total=map(int,match.groups())
            if not 0<=start<=end<total<=MAX_ASSET or count!=end-start+1:raise ValueError()
        elif reply.status==416:
            match=re.fullmatch(r'bytes \*/([0-9]{1,9})',content or '')
            if match is None or int(match[1])>MAX_ASSET:raise ValueError()
        elif content is not None:raise ValueError()
        wire=(f'HTTP/1.1 {reply.status} {REASONS[reply.status]}\r\n'+''.join(f'{k}: {v}\r\n' for k,v in reply.headers)+'\r\n').encode('ascii')
        return wire+(b'' if head else reply.body)
    except Exception:raise ValueError('PUBLIC_PREVIEW_REPLY_INVALID') from None

class PublicPreviewConnection:
    __slots__=('_http','_clock','_last','_deadline','_buffer','_chunks','_terminal','_cancelled','_lock')
    def __init__(self,http,*,clock=time.monotonic,cancel_event=None):
        if type(http) is not PublicPreviewHttp or not callable(clock):raise ValueError('PUBLIC_PREVIEW_CONNECTION_INVALID')
        if cancel_event is not None and type(cancel_event) is not threading.Event:raise ValueError('PUBLIC_PREVIEW_CONNECTION_INVALID')
        signal=threading.Event() if cancel_event is None else cancel_event
        if signal.is_set():raise ValueError('PUBLIC_PREVIEW_CONNECTION_INVALID')
        try:
            now=clock()
            if signal.is_set() or type(now) is not float or not math.isfinite(now) or now<0 or not now+TIMEOUT_SECONDS>now:raise ValueError()
        except Exception:raise ValueError('PUBLIC_PREVIEW_CONNECTION_INVALID') from None
        self._http=http;self._clock=clock;self._last=now;self._deadline=now+TIMEOUT_SECONDS
        self._buffer=bytearray();self._chunks=0;self._terminal=False;self._cancelled=signal;self._lock=threading.Lock()
    def __repr__(self):return 'I_MortalPublicPreviewConnection [request state redacted]'
    @property
    def closed(self):return self._terminal or self._cancelled.is_set()
    def _current(self):
        if self._cancelled.is_set():raise ValueError()
        now=self._clock()
        if self._cancelled.is_set() or type(now) is not float or not math.isfinite(now) or not self._last<=now<self._deadline:raise ValueError()
        self._last=now
    def receive(self,chunk):
        with self._lock:
            if self.closed:self._buffer.clear();return None
            try:
                self._current()
                if type(chunk) is not bytes or not chunk or self._chunks>=MAX_CHUNKS or len(self._buffer)+len(chunk)>MAX_REQUEST:raise ValueError()
                self._chunks+=1;self._buffer.extend(chunk)
                if self._buffer.find(b'\r\n\r\n')<0:return None
                raw=bytes(self._buffer);self._buffer.clear();self._terminal=True
                reply=self._http.respond_request(raw)
                wire=encode_public_reply(reply,head=raw.startswith(b'HEAD '))
                self._current()
                return wire
            except Exception:
                self._terminal=True;self._buffer.clear();return None
    def live_for_write(self):
        with self._lock:
            try:self._current();return True
            except Exception:self._terminal=True;self._buffer.clear();return False
    def poll(self):
        with self._lock:
            if self.closed:self._buffer.clear();return False
            try:self._current();return True
            except Exception:self._terminal=True;self._buffer.clear();return False
    def close(self):
        self._cancelled.set()
        if self._lock.acquire(blocking=False):
            try:self._terminal=True;self._buffer.clear()
            finally:self._lock.release()
