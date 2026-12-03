"""I_Mortal bounded HTTP/1.1 preview adapter; NO listener or socket/file ports.

Only complete read-only header frames reach an already-pinned byte adapter.
A future transport must enforce byte/time/concurrency limits BEFORE buffering.
"""
from dataclasses import dataclass
import re
from preview_adapter import PublicPreviewAdapter,PreviewReply,SECURITY
MAX_REQUEST=8192
FORBIDDEN=frozenset({b'authorization',b'proxy-authorization',b'cookie',b'set-cookie',b'content-length',b'transfer-encoding',b'expect',b'upgrade',b'trailer',b'te',b'x-api-key',b'x-api-secret',b'x-auth-token'})

def _error(status,head=False,total=None):
    codes={400:b'PUBLIC_PREVIEW_HTTP_REQUEST_DENIED',405:b'PUBLIC_PREVIEW_READ_ONLY',416:b'PUBLIC_PREVIEW_RANGE_UNAVAILABLE',503:b'PUBLIC_PREVIEW_SERVICE_UNAVAILABLE'}
    body=b'{"code":"'+codes[status]+b'"}'
    headers=SECURITY+(('Content-Type','application/json; charset=utf-8'),('Content-Length',str(len(body))),('Connection','close'))
    if status==405:headers+=(('Allow','GET, HEAD'),)
    if status==416:headers+=(('Content-Range',f'bytes */{total}'),)
    return PreviewReply(status,headers,b'' if head else body)

@dataclass(frozen=True,init=False,repr=False)
class PublicPreviewHttp:
    _adapter:PublicPreviewAdapter
    _host:bytes
    def __init__(self,adapter,host):
        if type(adapter) is not PublicPreviewAdapter or type(host) is not str:raise ValueError('PUBLIC_PREVIEW_HTTP_CONFIGURATION_INVALID')
        match=re.fullmatch(r'(localhost|127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})',host)
        if match is None or int(match[2])>65535:raise ValueError('PUBLIC_PREVIEW_HTTP_CONFIGURATION_INVALID')
        object.__setattr__(self,'_adapter',adapter);object.__setattr__(self,'_host',host.encode('ascii'))
    def __repr__(self):return 'I_MortalPublicPreviewHttp [no request state]'
    def respond_request(self,raw):
        head=False
        try:
            if type(raw) is not bytes or not 1<=len(raw)<=MAX_REQUEST:return _error(400)
            end=raw.find(b'\r\n\r\n')
            if end<0 or end+4!=len(raw):return _error(400)
            lines=raw[:end].split(b'\r\n')
            if not 1<=len(lines)<=33 or len(lines[0])>2080:return _error(400)
            parts=lines[0].split(b' ')
            if len(parts)!=3 or parts[2]!=b'HTTP/1.1':return _error(400)
            method,target=parts[:2];head=method==b'HEAD'
            if method not in (b'GET',b'HEAD'):return _error(405)
            headers={}
            for line in lines[1:]:
                name,separator,value=line.partition(b':')
                if not separator or re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+",name) is None:return _error(400,head)
                name=name.lower()
                if name in headers or name in FORBIDDEN or name.endswith((b'-token',b'-secret',b'-key')):return _error(400,head)
                if any(c<32 or c>126 for c in value):return _error(400,head)
                headers[name]=value.strip(b' ')
            if headers.get(b'host')!=self._host:return _error(400,head)
            reply=self._adapter.respond(method.decode('ascii'),target.decode('ascii'))
            base=PreviewReply(reply.status,reply.headers+(('Connection','close'),),reply.body)
            if reply.status!=200:return base
            base=PreviewReply(200,base.headers+(('Accept-Ranges','bytes'),),base.body)
            value=headers.get(b'range')
            if head or value is None or b'if-range' in headers or not value.lower().startswith(b'bytes=') or b',' in value or not reply.body:return base
            match=re.fullmatch(rb'bytes=([0-9]{0,19})-([0-9]{0,19})',value,re.IGNORECASE)
            total=len(reply.body)
            if match is None or not any(match.groups()):return _error(416,head,total)
            first,last=match.groups()
            if first:
                start=int(first);finish=min(int(last),total-1) if last else total-1
                if start>=total or finish<start:return _error(416,head,total)
            else:
                count=int(last)
                if count==0:return _error(416,head,total)
                start=max(0,total-count);finish=total-1
            body=reply.body[start:finish+1]
            response_headers=tuple((k,v) for k,v in base.headers if k!='Content-Length')+(('Content-Length',str(len(body))),('Content-Range',f'bytes {start}-{finish}/{total}'))
            return PreviewReply(206,response_headers,body)
        except Exception:return _error(503,head)
