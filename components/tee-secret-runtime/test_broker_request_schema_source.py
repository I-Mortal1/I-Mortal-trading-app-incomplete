"""I_Mortal native schema source contracts; no compilation/runtime acceptance."""
from pathlib import Path
import unittest
BASE=Path(__file__).parent
class Tests(unittest.TestCase):
    def setUp(self):self.source=(BASE/'broker_request_schema.c').read_text()
    def test_five_unique_fields_and_all_orders(self):
        for term in ('field<5','seen&(1U<<(unsigned)key)','seen==31U&&position==length',
                     '"protocol","request_id","operation","catalog_id","page_token"'):
            self.assertIn(term,self.source)
        self.assertNotIn('key!=(int)field',self.source)
    def test_lengths_and_character_sets_match_existing_protocol(self):
        for term in ('size!=32','size<1||size>64','size>128','lower_alnum(value[0])',
                     'position-start>=128',"c=='\\\\'||c<0x20||c>0x7e"):
            self.assertIn(term,self.source)
    def test_key_compare_is_bounded_and_trailing_bytes_deny(self):
        self.assertIn('needed<=length-*position',self.source)
        self.assertIn("bytes[position++]!=(field==4?'}':',')",self.source)
        self.assertIn('position==length',self.source)
    def test_frame_digest_checked_before_schema_on_same_snapshot(self):
        text=self.source[self.source.index('int imortal_broker_typed_request_frame_check'):]
        self.assertLess(text.index('imortal_broker_request_frame_check(snapshot,length,pin)'),
                        text.index('imortal_broker_request_schema_check(snapshot+'))
        self.assertIn('memcpy(pin,expected_frame_sha256',text)
    def test_no_io_dispatch_or_general_parser(self):
        for operation in ('malloc(','calloc(','write(','send(','recv(','connect(','open(','getenv(','execve'):
            self.assertNotIn(operation,self.source)
    def test_header_keeps_independent_authority_mandatory(self):
        header=(BASE/'broker_request_schema.h').read_text()
        for term in ('not authorization','all field','replay burn','No deployed wiring'):
            self.assertIn(term,header)
    def test_claim_request_id_checked_after_format_validation(self):
        self.assertLess(self.source.index('!field_value(key,bytes+start,position-start)'),
                        self.source.index('!request_id_matches(bytes+start,expected_request_id)'))
        self.assertIn('ascii[2*i]^hex[expected[i]>>4]',self.source)
        self.assertIn('ascii[2*i+1]^hex[expected[i]&15]',self.source)
    def test_claim_copied_and_both_fields_bound_without_authority_defaults(self):
        text=self.source[self.source.index('int imortal_broker_claimed_request_frame_check'):]
        for term in ('!frame||!expected','const struct imortal_receiver_message message=*expected',
                     'if(!nonzero)return 0','imortal_broker_request_frame_check(snapshot,length,message.frame_sha256)',
                     'length-I_MORTAL_BROKER_FRAME_HEADER,message.request_id'):
            self.assertIn(term,text)
        self.assertIn('return schema_check(payload,length,NULL);',self.source)
if __name__=='__main__':unittest.main()
