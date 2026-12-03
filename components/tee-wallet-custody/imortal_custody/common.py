import hashlib
import math
import json
import re

class CustodyDenied(RuntimeError):
    """Safe diagnostic code only; never include provider payloads or secrets."""

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def hex_digest(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value):
        raise CustodyDenied('INVALID_DIGEST')
    return value

def strict_json(value):
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise CustodyDenied('DUPLICATE_JSON_KEY')
            result[key] = item
        return result
    try:
        return json.loads(value, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(CustodyDenied('INVALID_JSON')))
    except (ValueError, UnicodeError):
        raise CustodyDenied('INVALID_JSON') from None


def snapshot_public_json(value):
    """Detach bounded plain metadata without invoking object-copy hooks.

    Exact dict/list/string/bool/null and <=256-bit integers only; no floats.
    Limits: 8 MiB conservative JSON budget, 100000 nodes, 32 levels. This
    checks representation, NOT secrecy, schema, consent or authenticity.
    Never route credentials/private material through this public input helper.
    """
    return _snapshot_plain_json(value,allow_finite_floats=False)


def snapshot_inspection_json(value):
    """Same bounded plain snapshot, preserving finite public JSON decimals.

    For public inspection data only; no schema, secrecy or authority is implied.
    Metadata-only callers must retain snapshot_public_json's stricter format.
    """
    return _snapshot_plain_json(value,allow_finite_floats=True)


def _snapshot_plain_json(value, *, allow_finite_floats):
    budget,nodes,active=8*1024*1024,100000,set()
    def visit(item,depth):
        nonlocal budget,nodes
        nodes-=1
        if depth>32 or nodes<0 or budget<0:raise ValueError()
        kind=type(item)
        if kind is str:
            if len(item)>budget:raise ValueError()
            budget-=2
            for char in item:
                code=ord(char)
                budget-=2 if char in ('"','\\') else 6 if code<32 or code>126 else 1
                if budget<0:raise ValueError()
            return item
        if item is None:budget-=4;return None
        if kind is bool:budget-=5;return item
        if kind is int:
            if item.bit_length()>256:raise ValueError()
            budget-=len(str(item));return item
        if kind is float and allow_finite_floats:
            if not math.isfinite(item):raise ValueError()
            budget-=len(repr(item));return item
        if kind is not dict and kind is not list:raise ValueError()
        identity=id(item)
        if identity in active or len(item)>nodes:raise ValueError()
        active.add(identity);budget-=2+len(item)*2
        try:
            if kind is list:return [visit(child,depth+1) for child in item]
            result={}
            for key,child in item.items():
                if type(key) is not str:raise ValueError()
                result[visit(key,depth+1)]=visit(child,depth+1)
            return result
        finally:active.remove(identity)
    try:
        result=visit(value,0)
        if budget<0:raise ValueError()
        return result
    except Exception:
        raise CustodyDenied('BOUNDED_PLAIN_PUBLIC_JSON_REQUIRED') from None
