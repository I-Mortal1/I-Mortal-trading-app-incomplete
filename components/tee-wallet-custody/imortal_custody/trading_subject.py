"""I_Mortal detached public peer identity, never authentication or signing."""
from .common import CustodyDenied,hex_digest

def snapshot_trading_subject(value):
 try:
  keys=('account_ref','device_ref','session_ref','grant_ref')
  if type(value) is not dict or len(value)!=4 or any(type(key) is not str for key in value) or set(value)!=set(keys):raise ValueError()
  result={}
  for key in keys:
   item=value[key]
   if type(item) is not str:raise ValueError()
   result[key]=hex_digest(item)
  return result
 except Exception:raise CustodyDenied('EXACT_SUBJECT_REQUIRED') from None
