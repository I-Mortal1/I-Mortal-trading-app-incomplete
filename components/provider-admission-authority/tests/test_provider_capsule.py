"""I_Mortal public capsule codec fixtures; no file/key/socket operations."""
import dataclasses,hashlib,math,socket,struct,unittest
from provider_authority import decode_admission_capsule,AdmissionDenied,AdmissionSocketCapsule

class CapsuleTests(unittest.TestCase):
    def setUp(self):
        self.raw=bytearray(192);self.raw[:8]=b'IMAH0001'
        struct.pack_into('>QQIIIII',self.raw,8,17,29,1001,1002,socket.AF_INET,443,34567)
        self.raw[48:52]=b'\x7f\x00\x00\x01';self.raw[64:68]=b'\x7f\x00\x00\x02';self.raw[80:112]=b's'*32
        struct.pack_into('>QQI',self.raw,112,20000000000,20250000000,123)
        struct.pack_into('>QQ',self.raw,136,4,4026531834)
        self.args=dict(expected_scope=b's'*32,receiver_pid=123,time_namespace_device=4,time_namespace_inode=4026531834,now_ns=20100000000,timeout_ms=250)
    def decode(self,raw=None,**changes):
        raw=bytes(self.raw) if raw is None else raw
        args=dict(self.args,expected_sha256=hashlib.sha256(raw).digest());args.update(changes)
        return decode_admission_capsule(raw,**args)
    def denied(self,**changes):
        with self.assertRaisesRegex(AdmissionDenied,'^PROVIDER_PUBLIC_CAPSULE_DENIED$'):self.decode(**changes)
    def test_ipv4_exact_fields(self):
        p=self.decode();self.assertIs(type(p),AdmissionSocketCapsule)
        self.assertEqual((p.pin.device,p.pin.inode,p.pin.uid,p.pin.gid),(17,29,1001,1002))
        self.assertEqual((p.pin.local_address,p.pin.peer_address),(b'\x7f\x00\x00\x01',b'\x7f\x00\x00\x02'))
        self.assertEqual((p.pin.local_port,p.pin.peer_port,p.start_ns,p.deadline_ns),(443,34567,20000000000,20250000000))
    def test_ipv6_exact_fields(self):
        struct.pack_into('>I',self.raw,32,socket.AF_INET6)
        self.raw[48:64]=socket.inet_pton(socket.AF_INET6,'::1');self.raw[64:80]=socket.inet_pton(socket.AF_INET6,'::2')
        p=self.decode();self.assertEqual(p.pin.family,socket.AF_INET6);self.assertEqual(len(p.pin.peer_address),16)
    def test_result_and_pin_are_frozen(self):
        p=self.decode()
        with self.assertRaises(dataclasses.FrozenInstanceError):p.receiver_pid=1
        with self.assertRaises(dataclasses.FrozenInstanceError):p.pin.deadline=30
    def test_wrong_magic(self):self.raw[0]^=1;self.denied()
    def test_wrong_lengths(self):
        for size in (0,191,193,4096):
            with self.subTest(size=size):self.denied(raw=(bytes(self.raw)+bytes(4096))[:size])
    def test_mutable_or_foreign_packet_type_denied(self):
        for raw in (self.raw,memoryview(self.raw),'SENSITIVE_TEST_SENTINEL',None):
            with self.subTest(type=type(raw).__name__):
                with self.assertRaisesRegex(AdmissionDenied,'^PROVIDER_PUBLIC_CAPSULE_DENIED$'):decode_admission_capsule(raw,expected_sha256=b'x'*32,**self.args)
    def test_wrong_hash(self):self.denied(expected_sha256=b'x'*32)
    def test_hash_and_scope_types(self):
        for name in ('expected_sha256','expected_scope'):
            for value in (None,bytes(32),b'x',bytearray(b'x'*32)):
                with self.subTest(name=name,value_type=type(value).__name__):self.denied(**{name:value})
    def test_wrong_scope(self):self.denied(expected_scope=b't'*32)
    def test_reserved_zero_regions(self):
        for offset in (44,47,132,135,152,191):
            with self.subTest(offset=offset):
                raw=bytearray(self.raw);raw[offset]=1;self.denied(raw=bytes(raw))
    def test_zero_socket_metadata(self):
        for offset,size in ((8,8),(16,8),(24,4),(28,4)):
            with self.subTest(offset=offset):
                raw=bytearray(self.raw);raw[offset:offset+size]=bytes(size);self.denied(raw=bytes(raw))
    def test_ports_in_range(self):
        for offset in (36,40):
            for port in (0,65536,2**32-1):
                raw=bytearray(self.raw);struct.pack_into('>I',raw,offset,port);self.denied(raw=bytes(raw))
    def test_unknown_family(self):struct.pack_into('>I',self.raw,32,socket.AF_UNIX);self.denied()
    def test_ipv4_padding(self):
        for offset in (52,63,68,79):
            raw=bytearray(self.raw);raw[offset]=1;self.denied(raw=bytes(raw))
    def test_unspecified_addresses(self):
        for offset in (48,64):
            raw=bytearray(self.raw);raw[offset:offset+16]=bytes(16);self.denied(raw=bytes(raw))
    def test_pid_mismatch(self):self.denied(receiver_pid=124)
    def test_time_namespace_mismatch(self):
        self.denied(time_namespace_device=5);self.denied(time_namespace_inode=4026531835)
    def test_expectation_integer_types_and_ranges(self):
        for name in ('receiver_pid','time_namespace_device','time_namespace_inode','now_ns'):
            for value in (True,False,0,-1,1.0,None,2**64):
                with self.subTest(name=name,type=type(value).__name__):self.denied(**{name:value})
        self.denied(receiver_pid=2**32)
    def test_timeout_types_and_ranges(self):
        for value in (True,249,5001,250.0,None):self.denied(timeout_ms=value)
    def test_expired_exact_deadline(self):self.denied(now_ns=20250000000)
    def test_clock_before_start(self):self.denied(now_ns=19999999999)
    def test_start_zero(self):struct.pack_into('>Q',self.raw,112,0);self.denied()
    def test_negative_or_zero_duration(self):
        for end in (19999999999,20000000000):
            struct.pack_into('>Q',self.raw,120,end);self.denied()
    def test_duration_shorter_than_native_minimum(self):struct.pack_into('>Q',self.raw,120,20249000000);self.denied()
    def test_extending_handler_timeout_denied(self):struct.pack_into('>Q',self.raw,120,20251000000);self.denied()
    def test_non_millisecond_native_duration_denied(self):struct.pack_into('>Q',self.raw,120,20249999999);self.denied(timeout_ms=5000)
    def test_maximum_native_duration_accepted(self):
        struct.pack_into('>Q',self.raw,120,25000000000);self.assertEqual(self.decode(timeout_ms=5000).deadline_ns,25000000000)
    def test_over_maximum_native_duration_denied(self):struct.pack_into('>Q',self.raw,120,25001000000);self.denied(timeout_ms=5000)
    def test_deadline_conversion_never_extends_native_budget(self):
        for start in (20000000001,12345678901234567,2**64-500000001):
            end=start+250000000;struct.pack_into('>QQ',self.raw,112,start,end)
            p=self.decode(now_ns=start+1);num,den=p.pin.deadline.as_integer_ratio()
            self.assertLessEqual(num*1000000000,end*den)
    def test_unrepresentable_remaining_deadline_denied(self):
        start=2**64-500000001;end=start+250000000;struct.pack_into('>QQ',self.raw,112,start,end)
        self.denied(now_ns=end-1)
    def test_committed_mutation_denied(self):
        expected=hashlib.sha256(bytes(self.raw)).digest();self.raw[48]^=2;self.denied(expected_sha256=expected)
    def test_admission_exception_contains_no_packet_or_expectations(self):
        self.raw[80:112]=b'SENSITIVE_TEST_SENTINEL'.ljust(32,b'x')
        try:self.decode()
        except AdmissionDenied as e:
            self.assertNotIn('SENSITIVE',str(e));self.assertIsNone(e.__cause__);self.assertTrue(e.__suppress_context__)
        else:self.fail('expected denial')

if __name__=='__main__':unittest.main()
