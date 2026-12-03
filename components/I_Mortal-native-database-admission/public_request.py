"""I_Mortal public database request grammar; never native admission or authority.

Reference shared by five target adapter reviews. No I/O, SQL, keys, provider,
clock, callback or execution capability. Only a separately accepted native
factory may bind a request to its own scope, file identities and current trust.
Do not expose a database/file operation port to an app/model/browser harness.
"""
from dataclasses import dataclass
import json
import re

PLATFORMS=frozenset(('windows','linux','android','ios','macos'))
ROLES=frozenset(('main','journal','wal','shm'))
ACCESS=frozenset(('read-only','read-write','create-new'))
FIELDS=frozenset(('protocol','platform','account_ref','device_ref','profile_digest',
                  'database_ref','session_ref','role','access','epoch','nonce'))
PROTOCOL='imortal-native-database-open-request-v1'
DIGESTS=('account_ref','device_ref','profile_digest','database_ref','session_ref','nonce')

class DatabaseRequestDenied(ValueError):
    pass

@dataclass(frozen=True,slots=True,repr=False)
class DatabaseRequestReview:
    """Detached untrusted metadata. Construction/possession authorizes nothing."""
    fields: tuple[tuple[str,str],...]
    @property
    def kind(self):return 'untrusted-database-open-request'
    def __repr__(self):return 'I_Mortal DatabaseRequestReview [untrusted metadata]'

def review_open_request(raw):
    """Accept exact canonical public wire shape, not authenticity or permission."""
    try:
        if type(raw) is not bytes or not 1<=len(raw)<=2048:raise ValueError()
        def pairs(items):
            result={}
            for key,value in items:
                if key in result:raise ValueError()
                result[key]=value
            return result
        def nonfinite(_):raise ValueError()
        value=json.loads(raw,object_pairs_hook=pairs,parse_constant=nonfinite)
        if type(value) is not dict or set(value)!=FIELDS or any(type(v) is not str for v in value.values()):raise ValueError()
        if value['protocol']!=PROTOCOL or value['platform'] not in PLATFORMS or value['role'] not in ROLES or value['access'] not in ACCESS:raise ValueError()
        for name in DIGESTS:
            if not re.fullmatch(r'[0-9a-f]{64}',value[name]) or value[name]=='0'*64:raise ValueError()
        epoch=value['epoch']
        if not re.fullmatch(r'[1-9][0-9]{0,19}',epoch) or int(epoch)>18446744073709551615:raise ValueError()
        canonical=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
        if canonical!=raw:raise ValueError()
        return DatabaseRequestReview(tuple(sorted(value.items())))
    except Exception:
        raise DatabaseRequestDenied('I_Mortal_DATABASE_OPEN_REQUEST_DENIED') from None

def review_exact_open_request(raw,expected_raw):
    """Compare all public fields with factory-supplied expected metadata.

    Both wires are checked independently. The expected wire must come from the
    separately accepted factory's own context, never from the request itself.
    Equality proves no authenticity/currentness, consumes no nonce and grants
    no native access. The returned review remains untrusted metadata.
    """
    actual=review_open_request(raw)
    expected=review_open_request(expected_raw)
    if actual.fields!=expected.fields:
        raise DatabaseRequestDenied('I_Mortal_DATABASE_OPEN_REQUEST_DENIED') from None
    return actual
