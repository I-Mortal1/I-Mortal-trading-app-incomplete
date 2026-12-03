"""I_Mortal trading JSON limits; synthetic public bytes only."""
from pathlib import Path
import sys,json
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
import imortal_custody.trading_json as parser

class I_MortalTradingJson(unittest.TestCase):
 def test_utf8_bom_escapes_and_brackets_in_strings_preserve_values(self):
  value={'public':'['*128+'\\\"[]{}'+'é'+'}}'*128};wire=json.dumps(value,ensure_ascii=False).encode('utf-8')
  self.assertEqual(parser.bounded_trading_json(wire),value);self.assertEqual(parser.bounded_trading_json(b'\xef\xbb\xbf'+wire),value)
 def test_depth_limit_accepts_boundary_and_rejects_before_decoder(self):
  self.assertIsInstance(parser.bounded_trading_json(b'['*parser.MAX_DEPTH+b'0'+b']'*parser.MAX_DEPTH),list)
  with patch.object(parser,'_decode_json',side_effect=AssertionError('decoder must not run')) as decoder:
   with self.assertRaises(CustodyDenied):parser.bounded_trading_json(b'['*(parser.MAX_DEPTH+1)+b'0'+b']'*(parser.MAX_DEPTH+1))
  decoder.assert_not_called()
 def test_flat_token_limit_rejects_before_decoded_container_allocation(self):
  wire=b'['+b','.join([b'0']*parser.MAX_TOKENS)+b']'
  with patch.object(parser,'_decode_json',side_effect=AssertionError('decoder must not run')) as decoder:
   with self.assertRaises(CustodyDenied):parser.bounded_trading_json(wire)
  decoder.assert_not_called()
 def test_byte_limit_rejects_before_decoder(self):
  wire=b'"'+b'x'*parser.MAX_WIRE_BYTES+b'"'
  with patch.object(parser,'_decode_json',side_effect=AssertionError('decoder must not run')) as decoder:
   with self.assertRaises(CustodyDenied):parser.bounded_trading_json(wire)
  decoder.assert_not_called()
 def test_strict_syntax_duplicate_nonfinite_and_non_utf8_still_deny(self):
  for wire in (b'{"a":1,"a":2}',b'{"a":NaN}',b'{"a":Infinity}',b'{"a":"\xff"}',b'{"a":1}garbage','{"a":1}'.encode('utf-16'),b'"unterminated',b'[{]}'):
   with self.assertRaises(CustodyDenied):parser.bounded_trading_json(wire)
 def test_numeric_exponent_overflow_is_not_allowed_as_nonfinite_data(self):
  for wire in (b'{"public":[1e9999]}',b'{"public":{"nested":-1e9999}}'):
   with self.assertRaises(CustodyDenied):parser.bounded_trading_json(wire)
  self.assertEqual(parser.bounded_trading_json(b'{"public":[1.25]}'),{'public':[1.25]})

if __name__=='__main__':unittest.main(verbosity=2)
