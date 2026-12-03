"""I_Mortal public evidence only; no actual device keys or signing fixtures."""
import unittest
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from imortal_custody.common import CustodyDenied
from imortal_custody.registration_public import public_registration_evidence

class DeviceKeyNontransfer(unittest.TestCase):
    def test_device_owner_registration_transfer_aliases_deny(self):
        for name in ('encryptedDeviceKey','wrappedOwnerKey','sealed_registration_key',
                     'deviceKeyBlob','owner_key_backup','registrationKeyCiphertext',
                     'deviceKeyShare','ownerKeyExport','encrypted_key','wrapped_key'):
            with self.subTest(name=name),self.assertRaises(CustodyDenied):
                public_registration_evidence({name:'public-fixture-not-key-material'})

    def test_nested_transfer_material_does_not_become_public_evidence(self):
        with self.assertRaises(CustodyDenied):
            public_registration_evidence({'publicEnvelope':{'device_key_ciphertext':{'publicFixture':True}}})

    def test_public_key_fingerprint_and_reference_fields_remain_usable(self):
        public_registration_evidence({'devicePublicKey':'public-key-fixture',
            'ownerKeyFingerprint':'a'*64,'registrationKeyRef':'opaque-device-reference',
            'operationHandle':'opaque-short-lived-handle'})

    def test_active_dictionary_subclasses_are_not_traversed(self):
        touched=[]
        class Active(dict):
            def items(self):
                touched.append(True)
                raise RuntimeError('UNEXPECTED_ACTIVE_VALUE')
        for value in (Active(),{'publicEnvelope':Active()}):
            with self.assertRaises(CustodyDenied):public_registration_evidence(value)
        self.assertEqual(touched,[])

if __name__=='__main__':unittest.main()
