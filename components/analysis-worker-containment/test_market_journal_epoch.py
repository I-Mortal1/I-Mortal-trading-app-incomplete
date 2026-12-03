"""I_Mortal unprovisioned store-epoch rejection before native ports."""
import json
import unittest
from market_journal_channel import MarketJournalChannel
from market_journal_receiver import MarketJournalReceiver,parse_journal_operation

class Tests(unittest.TestCase):
 def setUp(self):
  self.calls=0
  async def port(*args):self.calls+=1;return False
  self.port=port
 def receiver(self,epoch):
  return MarketJournalReceiver(authenticate=self.port,current=self.port,
   consume_command=self.port,reserve_committed=self.port,outcome_committed=self.port,store_epoch=epoch)
 def wire(self,epoch):
  return json.dumps(dict(protocol='imortal-market-journal-operation-v1',operation='reserve',
   account_ref='a'*64,epoch_ref='b'*64,catalog_ref='c'*64,request_id='d'*32,
   request_digest='e'*64,reservation_id='f'*32,expires_ms=104000,command_id='1'*32,
   store_epoch=epoch),sort_keys=True,separators=(',',':')).encode('ascii')
 def test_channel_rejects_unprovisioned_epoch_without_callbacks(self):
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):
   MarketJournalChannel(exchange_once=self.port,current=self.port,store_epoch='0'*64)
  self.assertEqual(self.calls,0)
 def test_receiver_rejects_unprovisioned_epoch_without_callbacks(self):
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):
   self.receiver('0'*64)
  self.assertEqual(self.calls,0)
 def test_parser_rejects_matching_zero_configuration_and_packet(self):
  with self.assertRaisesRegex(ValueError,'^PUBLIC_MARKET_JOURNAL_DENIED_OR_UNCERTAIN$'):
   parse_journal_operation(self.wire('0'*64),store_epoch='0'*64)
  self.assertEqual(self.calls,0)
 def test_nonzero_epoch_retains_normal_construction_and_parsing(self):
  epoch='2'*64
  MarketJournalChannel(exchange_once=self.port,current=self.port,store_epoch=epoch)
  self.receiver(epoch)
  self.assertEqual(parse_journal_operation(self.wire(epoch),store_epoch=epoch).store_epoch,epoch)
  self.assertEqual(self.calls,0)
if __name__=='__main__':unittest.main()
