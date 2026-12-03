"""I_Mortal public native-frame source contract checks; no native execution."""
from pathlib import Path
import unittest
BASE=Path(__file__).parent
class Tests(unittest.TestCase):
    def setUp(self):
        self.source=(BASE/'broker_request_frame.c').read_text()
        self.header=(BASE/'broker_request_frame.h').read_text()
    def test_closed_version_and_exact_length(self):
        for term in ('"IMBK0001",8','payload<1||payload>I_MORTAL_BROKER_FRAME_PAYLOAD_MAX',
                     'length!=I_MORTAL_BROKER_FRAME_HEADER+(size_t)payload'):
            self.assertIn(term,self.source)
        self.assertIn('I_MORTAL_BROKER_FRAME_MAX 2092U',self.header)
    def test_pin_is_external_and_copied_before_wire(self):
        self.assertLess(self.source.index('memcpy(pin,expected_frame_sha256'),self.source.index('memcpy(snapshot,frame,length)'))
        self.assertIn('CRYPTO_memcmp(pin,zero,sizeof(pin))',self.source)
        self.assertIn('digest(snapshot,length,actual)',self.source)
    def test_payload_hash_cannot_substitute_for_frame_hash(self):
        self.assertLess(self.source.index('CRYPTO_memcmp(actual,pin,sizeof(pin))'),
                        self.source.index('digest(snapshot+I_MORTAL_BROKER_FRAME_HEADER'))
        self.assertIn('CRYPTO_memcmp(actual,snapshot+12,sizeof(actual))',self.source)
    def test_no_wire_casts_unbounded_allocation_or_io(self):
        for term in ('malloc(','calloc(','write(','send(','recv(','open(','getenv(','execve',
                     '(uint32_t *)','(struct '):self.assertNotIn(term,self.source)
    def test_no_authority_or_writer_claim(self):
        for term in ('NOT authority or dispatch','ENTIRE frame','durable replay burn','PIPE_BUF',
                     'not deployed','immutable ownership','uncertain writes'):
            self.assertIn(term,self.header)
if __name__=='__main__':unittest.main()
