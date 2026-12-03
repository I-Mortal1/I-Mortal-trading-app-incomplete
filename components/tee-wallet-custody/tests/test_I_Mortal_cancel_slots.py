"""I_Mortal public translation/slot tests only; no cryptographic key fixtures."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
from imortal_custody.kraken_command import translate_kraken_command
from imortal_custody.trading_operations import ProtectedTradingOperations

class I_MortalCancelSlots(unittest.TestCase):
 def setUp(self):
  self.command={'protocol':'imortal-tee-trading-command-v1','requestId':'11111111-1111-4111-8111-111111111111','action':'exchange.cancel','exchangeId':'kraken','credentialRef':'public-binding','bindingHash':'a'*64,'parameters':{'orderId':'OUF4EM-FRGI2-MQMWZD','market':'BTC/USD'}}
  self.binding={'subject':dict(zip(('account_ref','device_ref','session_ref','grant_ref'),[c*64 for c in 'cdef'])),'credential_ref':'public-binding','binding_hash':'a'*64,'market':'BTC/USD','pair':'XBTUSD','expires_at':1100,'order_deadline_seconds':20,'allowed_actions':['exchange.cancel','exchange.status']}
 def translate(self):return translate_kraken_command(self.command,self.binding,now=1000)
 def test_cancel_slot_survives_message_session_device_grant_and_binding_rotation(self):
  first=self.translate();self.command['requestId']='22222222-2222-4222-8222-222222222222'
  for key,char in [('device_ref','1'),('session_ref','2'),('grant_ref','3')]:self.binding['subject'][key]=char*64
  self.command['credentialRef']=self.binding['credential_ref']='public-rotated-binding';self.command['bindingHash']=self.binding['binding_hash']='b'*64
  second=self.translate();self.assertEqual(first['intent_ref'],second['intent_ref']);self.assertEqual(ProtectedTradingOperations.slot(first['request']),ProtectedTradingOperations.slot(second['request']));self.assertNotEqual(first['request']['command_digest'],second['request']['command_digest'])
 def test_account_and_provider_order_keep_distinct_cancel_slots(self):
  first=self.translate()['intent_ref'];self.binding['subject']['account_ref']='1'*64;self.assertNotEqual(first,self.translate()['intent_ref']);self.binding['subject']['account_ref']='c'*64;self.command['parameters']['orderId']='OABC12-DEFG3-HIJKLM';self.assertNotEqual(first,self.translate()['intent_ref'])
 def test_status_queries_keep_repeatable_message_scoped_slots(self):
  self.command['action']='exchange.status';first=self.translate()['intent_ref'];self.command['requestId']='22222222-2222-4222-8222-222222222222';self.assertNotEqual(first,self.translate()['intent_ref'])
 def test_cancel_and_status_cannot_share_execution_slot(self):
  first=self.translate();self.command['action']='exchange.status';second=self.translate();self.assertNotEqual(ProtectedTradingOperations.slot(first['request']),ProtectedTradingOperations.slot(second['request']))
 def test_translation_is_immutable_and_rejects_wrong_market_or_multi_order(self):
  before=deepcopy((self.command,self.binding));self.translate();self.assertEqual((self.command,self.binding),before)
  for patch in ({'market':'ETH/USD'},{'orderId':'OUF4EM-FRGI2-MQMWZD,OTHER'}):
   self.command=deepcopy(before[0]);self.command['parameters'].update(patch)
   with self.assertRaises(CustodyDenied):self.translate()

if __name__=='__main__':unittest.main(verbosity=2)
