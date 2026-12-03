"""I_Mortal public preview routing ONLY: no configuration, I/O or provider ports.

Asset names must come from an independently reviewed public-asset manifest.
This policy is not a server, sandbox, secret scanner or signing authority.
"""
from dataclasses import dataclass
import re
from urllib.parse import unquote_to_bytes,urlsplit

SUFFIXES=frozenset({'.html','.css','.js','.mjs','.json','.svg','.png','.jpg','.jpeg','.webp','.gif','.ico','.woff','.woff2','.ttf','.mp4','.webm','.avif'})
SERVICE_ROOTS=frozenset({'api','auth','native','market','uniswap','platform','transactions','inference','oneclaw','trade','trading','dex','cex'})
DEVICE_NAMES=frozenset({'CON','PRN','AUX','NUL'}|{f'{prefix}{n}' for prefix in ('COM','LPT') for n in range(1,10)})

def _asset_name(value):
    if type(value) is not str or not 1<=len(value)<=512:return False
    if not re.fullmatch(r'[A-Za-z0-9_@+ ./-]+',value):return False
    parts=value.split('/')
    if any(not part or len(part)>255 or part.startswith('.') or part.strip(' .')!=part or part.split('.',1)[0].upper() in DEVICE_NAMES for part in parts):return False
    if parts[0].lower() in SERVICE_ROOTS:return False
    return '.'+parts[-1].rsplit('.',1)[-1].lower() in SUFFIXES

@dataclass(frozen=True)
class PreviewRoute:
    status:int
    kind:str
    asset:str|None=None

class PublicPreviewPolicy:
    __slots__=('_assets',)
    def __init__(self,asset_names):
        if type(asset_names) not in (tuple,frozenset) or not 1<=len(asset_names)<=4096:
            raise ValueError('PUBLIC_ASSET_MANIFEST_REQUIRED')
        if not all(_asset_name(name) for name in asset_names) or len({name.casefold() for name in asset_names})!=len(asset_names):
            raise ValueError('PUBLIC_ASSET_MANIFEST_INVALID')
        self._assets=frozenset(asset_names)
    def route(self,method,target):
        if type(method) is not str or method not in {'GET','HEAD'}:return PreviewRoute(405,'denied')
        if type(target) is not str or not 1<=len(target)<=2048 or any(ord(c)<32 or ord(c)>126 for c in target):
            return PreviewRoute(400,'denied')
        try:
            value=urlsplit(target)
            if value.scheme or value.netloc or value.fragment or not value.path.startswith('/'):
                return PreviewRoute(400,'denied')
            path=unquote_to_bytes(value.path).decode('utf-8','strict')
            if '\\' in path or '%' in path:return PreviewRoute(400,'denied')
            asset=path[1:] or 'index.html'
            if not _asset_name(asset):
                root=asset.split('/',1)[0].lower()
                return PreviewRoute(503,'service-unavailable') if root in SERVICE_ROOTS else PreviewRoute(400,'denied')
            if asset not in self._assets:return PreviewRoute(404,'not-found')
            return PreviewRoute(200,'public-asset',asset)
        except (ValueError,UnicodeError):return PreviewRoute(400,'denied')
