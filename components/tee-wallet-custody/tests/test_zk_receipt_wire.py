"""I_Mortal synthetic public wire tests; no real proof/key/native execution."""
import unittest
from imortal_custody.common import CustodyDenied
from imortal_custody.zk_receipt_wire import parse_public_receipt_wire, PublicReceiptFrameCollector
from imortal_custody.zk_authorization import require_accepted_zk_authorization

class WireTests(unittest.TestCase):
    def wire(self, journal=b'PUBLIC_JOURNAL'):
        return b'IMZ1' + len(journal).to_bytes(2, 'big') + b'P'*256 + b'C'*32 + journal
    def test_public_bounds_and_field_separation(self):
        for journal in (b'P', b'P'*4096):
            parsed=parse_public_receipt_wire(self.wire(journal))
            self.assertEqual((parsed.seal,parsed.claim_digest,parsed.journal),(b'P'*256,b'C'*32,journal))
            self.assertNotIn('PUBLIC',repr(parsed))
    def test_every_truncation_is_rejected(self):
        wire=self.wire()
        for end in range(len(wire)):
            with self.subTest(end=end),self.assertRaises(CustodyDenied):parse_public_receipt_wire(wire[:end])
    def test_trailing_overflow_and_zero_length_rejected(self):
        for wire in (self.wire()+b'P',self.wire(b''),self.wire(b'P'*4097),b'IMZ1'+b'\xff\xff'+b'P'*288):
            with self.assertRaisesRegex(CustodyDenied,'^ZK_PUBLIC_RECEIPT_WIRE_INVALID$'):parse_public_receipt_wire(wire)
    def test_version_and_declared_length_substitution_rejected(self):
        raw=self.wire()
        for wire in (b'IMZ0'+raw[4:],b'IMZ2'+raw[4:],raw[:4]+b'\x00\x01'+raw[6:],raw[:4]+b'\x10\x00'+raw[6:]):
            with self.assertRaises(CustodyDenied):parse_public_receipt_wire(wire)
    def test_active_or_coercible_inputs_rejected_without_hooks(self):
        class Active:
            def __bytes__(self):raise AssertionError('hook invoked')
            def __len__(self):raise AssertionError('hook invoked')
        for wire in (Active(),{},bytearray(self.wire()),memoryview(self.wire()),self.wire().decode('ascii')):
            with self.assertRaises(CustodyDenied):parse_public_receipt_wire(wire)
    def test_shape_acceptance_never_grants_authority(self):
        parse_public_receipt_wire(self.wire())
        with self.assertRaisesRegex(CustodyDenied,'^ZK_AUTHORIZATION_ACCEPTANCE_REQUIRED$'):require_accepted_zk_authorization()
    def test_every_two_chunk_boundary_preserves_exact_frame(self):
        raw=self.wire()
        for split in range(1,len(raw)):
            collector=PublicReceiptFrameCollector()
            collector.feed(raw[:split]);collector.feed(raw[split:])
            self.assertEqual(collector.finish(),parse_public_receipt_wire(raw))
    def test_largest_frame_one_byte_at_a_time_and_single_consumption(self):
        raw=self.wire(b'P'*4096);collector=PublicReceiptFrameCollector()
        for value in raw:collector.feed(bytes([value]))
        self.assertEqual(collector.finish().journal,b'P'*4096)
        with self.assertRaises(CustodyDenied):collector.finish()
        with self.assertRaises(CustodyDenied):collector.feed(raw)
    def test_bad_headers_overflow_and_empty_feed_permanently_poison_collector(self):
        for chunks in ((b'X',),(b'IMZ1\x00\x00',),(b'IMZ1\xff\xff',),(b'',),
                       (self.wire()+b'P',),(b'P'*4391,),
                       (self.wire(),b'P'),(self.wire()[:5],b'\x01'+b'P'*4096)):
            collector=PublicReceiptFrameCollector()
            with self.subTest(lengths=[len(x) for x in chunks]),self.assertRaises(CustodyDenied):
                for chunk in chunks:collector.feed(chunk)
            with self.assertRaises(CustodyDenied):collector.feed(self.wire())
            with self.assertRaises(CustodyDenied):collector.finish()
    def test_premature_finish_never_resumes_and_active_chunks_are_not_coerced(self):
        collector=PublicReceiptFrameCollector();collector.feed(self.wire()[:-1])
        with self.assertRaises(CustodyDenied):collector.finish()
        with self.assertRaises(CustodyDenied):collector.feed(b'P')
        class Active:
            def __len__(self):raise AssertionError('hook invoked')
        for raw in (Active(),bytearray(b'IMZ1'),memoryview(b'IMZ1')):
            collector=PublicReceiptFrameCollector()
            with self.assertRaises(CustodyDenied):collector.feed(raw)

if __name__=='__main__':unittest.main()
