"""I_Mortal real client configuration API checks; public key bytes, no signing/I/O."""
import unittest
from imortal_custody.I_Mortal_checkpoint_client import SignedCheckpointClient
from imortal_custody.common import CustodyDenied

class PublicTransport:
    def __init__(self):self.calls=0
    def exchange(self,request):self.calls+=1;raise AssertionError("UNUSED_PUBLIC_TRANSPORT")

class Tests(unittest.TestCase):
    def client(self):return SignedCheckpointClient(transport=PublicTransport(),public_key=bytes(32),clock=lambda:1001)
    def test_constructor_keeps_configured_public_references(self):
        transport=PublicTransport();clock=lambda:1001
        client=SignedCheckpointClient(transport=transport,public_key=bytes(32),clock=clock)
        self.assertIs(client.transport,transport);self.assertIs(client.clock,clock)
        self.assertEqual(transport.calls,0)
    def test_ordinary_configuration_assignment_denied(self):
        client=self.client();original={name:getattr(client,name) for name in ('key','transport','clock','_slots')}
        for name in original:
            with self.subTest(name=name),self.assertRaisesRegex(CustodyDenied,'IMMUTABLE_CHECKPOINT_CLIENT_CONFIGURATION'):
                setattr(client,name,None)
            self.assertIs(getattr(client,name),original[name])
    def test_ordinary_configuration_deletion_denied(self):
        client=self.client()
        for name in ('key','transport','clock','_slots'):
            with self.subTest(name=name),self.assertRaises(CustodyDenied):delattr(client,name)
            self.assertTrue(hasattr(client,name))
    def test_reinitialization_does_not_replace_existing_context(self):
        client=self.client();original=(client.key,client.transport,client.clock,client._slots)
        with self.assertRaises(CustodyDenied):client.__init__(transport=PublicTransport(),public_key=bytes([1])*32,clock=lambda:1002)
        for before,after in zip(original,(client.key,client.transport,client.clock,client._slots)):self.assertIs(before,after)
    def test_no_instance_dictionary_or_method_shadowing(self):
        client=self.client();self.assertFalse(hasattr(client,'__dict__'))
        for name in ('read','compare_and_swap','_request_admitted','unreviewed'):
            with self.subTest(name=name),self.assertRaises(CustodyDenied):setattr(client,name,lambda *_:None)
    def test_new_client_preserves_explicit_replacement_path(self):
        first=self.client();second=self.client()
        self.assertIsNot(first,second);self.assertIsNot(first.key,second.key)
        self.assertIsNot(first.transport,second.transport);self.assertIsNot(first._slots,second._slots)

if __name__=='__main__':unittest.main()
