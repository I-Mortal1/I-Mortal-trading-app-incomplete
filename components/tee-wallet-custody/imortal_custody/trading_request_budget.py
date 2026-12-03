"""I_Mortal local request checkpoints, not authority or remote cancellation."""
from time import monotonic as _monotonic
from math import isfinite
from types import MethodType
from .common import CustodyDenied

def _denied():raise CustodyDenied('TRADING_GATEWAY_DENIED_OR_UNCERTAIN')

class _TradingRequestBudget:
 def __init__(self):
  self._active=True
  try:
   value=_monotonic()
   if type(value) not in (int,float) or not isfinite(value) or value<0:_denied()
   self._last=value;self._deadline=value+10.0
  except Exception:_denied()
 def check(self):
  if not self._active:_denied()
  try:
   value=_monotonic()
   if type(value) not in (int,float) or not isfinite(value) or value<self._last or value>=self._deadline:
    self._active=False;_denied()
   self._last=value
  except Exception:
   self._active=False;_denied()
 def retire(self):self._active=False

def new_trading_budget():return _TradingRequestBudget()

def require_trading_budget_callback(value):
 if value is None:return None
 if (type(value) is not MethodType or type(value.__self__) is not _TradingRequestBudget
     or value.__func__ is not _TradingRequestBudget.check):_denied()
 return value
