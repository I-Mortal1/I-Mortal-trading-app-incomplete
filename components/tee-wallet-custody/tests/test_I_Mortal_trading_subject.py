"""I_Mortal public subject snapshot tests; no keys or authentication fixtures."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
from imortal_custody.trading_subject import snapshot_trading_subject

def subject():return dict(zip(('account_ref','device_ref','session_ref','grant_ref'),[c*64 for c in 'abcd']))
class I_MortalTradingSubject(unittest.TestCase):
 def test_subject_detaches_exact_primitive_public_refs(self):
  source=subject();copy=snapshot_trading_subject(source);source['account_ref']='f'*64;self.assertEqual(copy['account_ref'],'a'*64);self.assertEqual(set(copy),set(subject()))
 def test_malformed_or_extra_identity_fields_deny(self):
  for value in ({},{**subject(),'extra':'e'*64},{**subject(),'account_ref':{}},{**subject(),'device_ref':'not-hex'},{**subject(),'session_ref':'a'*64+'\n'}):
   with self.assertRaises(CustodyDenied):snapshot_trading_subject(value)
 def test_dict_subclass_hooks_are_not_executed(self):
  reads=[]
  class Active(dict):
   def __iter__(self):reads.append('iter');raise AssertionError('unread')
   def __getitem__(self,key):reads.append('get');raise AssertionError('unread')
  with self.assertRaises(CustodyDenied):snapshot_trading_subject(Active(subject()))
  self.assertEqual(reads,[])
if __name__=='__main__':unittest.main(verbosity=2)
