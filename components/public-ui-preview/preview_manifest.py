"""I_Mortal bounded PUBLIC manifest metadata; not approval or an I/O loader."""
from dataclasses import dataclass
import json,re
from preview_policy import PublicPreviewPolicy
from preview_adapter import MAX_ASSET,MAX_PACK
PROTOCOL='I_Mortal_public_preview_manifest_v1'
MAX_MANIFEST=1024*1024

@dataclass(frozen=True)
class PublicAssetPin:
    name:str
    size:int
    sha256:str

@dataclass(frozen=True)
class PublicManifest:
    entries:tuple
    total_bytes:int

def _preflight(text):
    depth=0;tokens=0;quoted=False;escaped=False
    for char in text:
        if quoted:
            if escaped:escaped=False
            elif char=='\\':escaped=True
            elif char=='"':quoted=False
            continue
        if char=='"':quoted=True
        elif char in '{[':
            depth+=1;tokens+=1
            if depth>4:raise ValueError()
        elif char in '}]':
            depth-=1;tokens+=1
            if depth<0:raise ValueError()
        elif char in ',:':tokens+=1
        if tokens>65536:raise ValueError()
    if depth or quoted:raise ValueError()

def _pairs(pairs):
    result={}
    for name,value in pairs:
        if name in result:raise ValueError()
        result[name]=value
    return result

def _integer(value):
    if len(value.lstrip('-'))>9:raise ValueError()
    return int(value)

def _no_number(value):raise ValueError()

def parse_public_manifest(raw):
    try:
        if type(raw) is not bytes or not 1<=len(raw)<=MAX_MANIFEST:raise ValueError()
        text=raw.decode('utf-8','strict');_preflight(text)
        value=json.loads(text,object_pairs_hook=_pairs,parse_int=_integer,parse_float=_no_number,parse_constant=_no_number)
        if type(value) is not dict or set(value)!={'protocol','assets'} or value['protocol']!=PROTOCOL:raise ValueError()
        rows=value['assets']
        if type(rows) is not list or not 1<=len(rows)<=4096:raise ValueError()
        pins=[];total=0
        for row in rows:
            if type(row) is not dict or set(row)!={'name','size','sha256'}:raise ValueError()
            name,size,sha=row['name'],row['size'],row['sha256']
            if type(name) is not str or type(size) is not int or not 0<=size<=MAX_ASSET or type(sha) is not str or re.fullmatch('[0-9a-f]{64}',sha) is None:raise ValueError()
            total+=size
            if total>MAX_PACK:raise ValueError()
            pins.append(PublicAssetPin(name,size,sha))
        PublicPreviewPolicy(tuple(pin.name for pin in pins))
        return PublicManifest(tuple(pins),total)
    except Exception:raise ValueError('PUBLIC_PREVIEW_MANIFEST_INVALID') from None
