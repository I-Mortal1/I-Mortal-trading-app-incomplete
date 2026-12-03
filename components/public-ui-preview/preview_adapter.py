"""I_Mortal in-memory public preview adapter; no file/config/network/provider I/O.

A trusted publisher must separately approve the entire public asset pack.
Hash consistency is not secret inspection, signing approval or a sandbox.
"""
from dataclasses import dataclass
import hashlib
import re
from types import MappingProxyType
from preview_policy import PublicPreviewPolicy

MAX_ASSET=32*1024*1024
MAX_PACK=128*1024*1024
MIME=MappingProxyType({'html':'text/html; charset=utf-8','css':'text/css; charset=utf-8','js':'text/javascript; charset=utf-8','mjs':'text/javascript; charset=utf-8','json':'application/json; charset=utf-8','svg':'image/svg+xml','png':'image/png','jpg':'image/jpeg','jpeg':'image/jpeg','webp':'image/webp','gif':'image/gif','ico':'image/x-icon','woff':'font/woff','woff2':'font/woff2','ttf':'font/ttf','mp4':'video/mp4','webm':'video/webm','avif':'image/avif'})
SECURITY=(('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer'),('Permissions-Policy','camera=(), microphone=(), geolocation=()'),('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; media-src 'self' blob:; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"))
ERRORS=MappingProxyType({400:b'{"code":"PUBLIC_PREVIEW_REQUEST_DENIED"}',404:b'{"code":"PUBLIC_ASSET_NOT_FOUND"}',405:b'{"code":"PUBLIC_PREVIEW_READ_ONLY"}',503:b'{"code":"PUBLIC_PREVIEW_SERVICE_UNAVAILABLE"}'})

@dataclass(frozen=True,repr=False)
class PreviewReply:
    status:int
    headers:tuple
    body:bytes
    def __repr__(self):return 'I_MortalPreviewReply [headers and body redacted]'

@dataclass(frozen=True,init=False,repr=False)
class PublicPreviewAdapter:
    _policy:PublicPreviewPolicy
    _assets:object
    def __repr__(self):return 'I_MortalPublicPreviewAdapter [asset pack redacted]'
    def __init__(self,pack):
        if type(pack) is not tuple or not 1<=len(pack)<=4096:raise ValueError('PUBLIC_ASSET_PACK_REQUIRED')
        assets={};total=0
        for row in pack:
            if type(row) is not tuple or len(row)!=4:raise ValueError('PUBLIC_ASSET_PACK_INVALID')
            name,size,expected,data=row
            if type(name) is not str or name in assets or type(size) is not int or not 0<=size<=MAX_ASSET or type(expected) is not str or re.fullmatch('[0-9a-f]{64}',expected) is None or type(data) is not bytes:
                raise ValueError('PUBLIC_ASSET_PACK_INVALID')
            total+=size
            if total>MAX_PACK or len(data)!=size or hashlib.sha256(data).hexdigest()!=expected:raise ValueError('PUBLIC_ASSET_PACK_MISMATCH')
            assets[name]=data
        policy=PublicPreviewPolicy(tuple(assets))
        object.__setattr__(self,'_policy',policy)
        object.__setattr__(self,'_assets',MappingProxyType(assets))
    def respond(self,method,target):
        result=self._policy.route(method,target)
        head=type(method) is str and method=='HEAD'
        if result.status==200:
            data=self._assets.get(result.asset)
            if type(data) is bytes:
                mime=MIME[result.asset.rsplit('.',1)[-1].lower()]
                return PreviewReply(200,SECURITY+(('Content-Type',mime),('Content-Length',str(len(data)))),b'' if head else data)
        status=result.status if result.status in ERRORS else 503
        body=ERRORS[status]
        headers=SECURITY+(('Content-Type','application/json; charset=utf-8'),('Content-Length',str(len(body))))
        if status==405:headers+=(('Allow','GET, HEAD'),)
        return PreviewReply(status,headers,b'' if head else body)
