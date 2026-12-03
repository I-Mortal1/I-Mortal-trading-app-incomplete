"""Public repository metadata structure only; no signature or admission authority.

Unselected operator helper. Input must separately come from an independently
accepted verifier's exact authenticated payload. Parsing, hashes and public
fields never establish signer trust, freshness, package eligibility or runtime
approval. Declared index sizes are scalar metadata, never download/allocation
budgets. No filesystem, subprocess, network, environment or installation APIs.
"""
from dataclasses import dataclass
import hashlib
import re
from types import MappingProxyType


@dataclass(frozen=True)
class ReleaseIndex:
    sha256: str
    bytes: int


@dataclass(frozen=True)
class ReleaseMetadata:
    payload_sha256: str
    origin: str
    label: str
    suite: str
    codename: str
    date_text: str
    valid_until_text: str | None
    architectures: tuple[str, ...]
    components: tuple[str, ...]
    sha256_indices: object


def parse_release_metadata(payload):
    """Parse one exact plain-text Release payload, not an InRelease armor.

    Date strings are retained, not declared current. Exact trusted-time,
    signature/digest-chain, expected suite/architecture and antirollback checks
    are separate mandatory boundaries. Unknown single fields are not authority.
    Only SHA256 index digests are returned; weak checksum sections are ignored.
    """
    denied=ValueError('REPOSITORY_METADATA_DENIED')
    if type(payload) is not bytes or not 1<=len(payload)<=512*1024:
        raise denied
    try:text=payload.decode('ascii','strict')
    except UnicodeError:raise denied from None
    if any(ord(c)<32 and c!='\n' for c in text) or '\x7f' in text:
        raise denied
    lines=text.splitlines()
    if len(lines)>8192:raise denied
    fields={};current=None
    for line in lines:
        if not line or len(line)>4096:raise denied
        if line.startswith(' '):
            if current is None:raise denied
            fields[current].append(line[1:])
            continue
        if ':' not in line:raise denied
        key,value=line.split(':',1)
        if re.fullmatch('[A-Za-z][A-Za-z0-9-]{0,63}',key) is None or key in fields:
            raise denied
        if value and not value.startswith(' '):raise denied
        current=key;fields[key]=[value[1:] if value else '']
        if len(fields)>128:raise denied
    def single(key,optional=False):
        if key not in fields:
            if optional:return None
            raise denied
        values=fields[key]
        if len(values)!=1 or not values[0] or values[0].strip()!=values[0]:raise denied
        return values[0]
    origin,label,suite,codename,date=(single(k) for k in ('Origin','Label','Suite','Codename','Date'))
    valid=single('Valid-Until',True)
    def tokens(key):
        value=single(key);parts=value.split(' ')
        if not 1<=len(parts)<=32 or len(set(parts))!=len(parts) or any(re.fullmatch('[a-z0-9][a-z0-9+.-]{0,63}',part) is None for part in parts):raise denied
        return tuple(parts)
    arches,components=tokens('Architectures'),tokens('Components')
    entries=fields.get('SHA256')
    if not entries or entries[0]!='' or not 2<=len(entries)<=4097:raise denied
    indices={}
    for entry in entries[1:]:
        parts=entry.split()
        if len(parts)!=3:raise denied
        digest,size,path=parts
        if re.fullmatch('[a-f0-9]{64}',digest) is None or re.fullmatch('0|[1-9][0-9]{0,15}',size) is None:raise denied
        if int(size)>9007199254740991:raise denied
        if (len(path)>512 or re.fullmatch('[A-Za-z0-9_+./@-]+',path) is None
                or path.startswith('/') or any(part in ('','.','..') for part in path.split('/'))
                or path in indices):raise denied
        indices[path]=ReleaseIndex(digest,int(size))
    return ReleaseMetadata(hashlib.sha256(payload).hexdigest(),origin,label,suite,codename,
                           date,valid,arches,components,MappingProxyType(indices))
