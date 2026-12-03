"""I_Mortal trading-ingress JSON resource preflight, not authentication."""
from .common import CustodyDenied,strict_json as _decode_json
from math import isfinite
MAX_WIRE_BYTES=4*1024*1024+65536
MAX_DEPTH=64
MAX_TOKENS=65536

def bounded_trading_json(value):
 try:
  if type(value) is not bytes or not 0<len(value)<=MAX_WIRE_BYTES:raise ValueError()
  depth=tokens=0;quoted=escaped=atom=False
  start=3 if value.startswith(b'\xef\xbb\xbf') else 0
  for byte in memoryview(value)[start:]:
   if quoted:
    if escaped:escaped=False
    elif byte==92:escaped=True
    elif byte==34:quoted=False
    continue
   if byte==34:quoted=True;atom=False;tokens+=1
   elif byte in (123,91):depth+=1;tokens+=1;atom=False
   elif byte in (125,93):depth-=1;atom=False
   elif byte in (44,58,32,9,10,13):atom=False
   elif not atom:tokens+=1;atom=True
   if depth<0 or depth>MAX_DEPTH or tokens>MAX_TOKENS:raise ValueError()
  if depth or quoted or escaped or not tokens:raise ValueError()
  # Exact syntax, duplicate-key and non-finite checks remain in the existing
  # decoder. Decode explicitly as UTF-8; UTF-8 BOM remains compatible.
  result=_decode_json(value.decode('utf-8-sig'))
  pending=[result]
  while pending:
   item=pending.pop();kind=type(item)
   if kind is dict:
    if any(type(key) is not str for key in item):raise ValueError()
    pending.extend(item.values())
   elif kind is list:pending.extend(item)
   elif kind is float:
    if not isfinite(item):raise ValueError()
   elif item is not None and kind not in (bool,int,str):raise ValueError()
  return result
 except Exception:raise CustodyDenied('INVALID_JSON') from None
