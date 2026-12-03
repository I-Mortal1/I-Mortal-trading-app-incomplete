"""Public binding inspection cannot turn mismatches into enrolled authority."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

spec=importlib.util.spec_from_file_location('wallet_inventory',Path(__file__).with_name('inspect-wallet-runtime.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


class Tests(unittest.TestCase):
    def test_unreadable_candidate_directory_is_unknown_not_empty(self):
        output=StringIO()
        with patch('os.access',return_value=False),patch('pathlib.Path.iterdir',side_effect=AssertionError('must not enumerate unreadable directory')) as listing,patch('subprocess.run',return_value=SimpleNamespace(stdout='',returncode=0)),redirect_stdout(output):
            exec(compile(module.GUEST,'fixed-guest-inventory','exec'),{})
        import json
        self.assertIsNone(json.loads(output.getvalue())['candidate_directories'])
        listing.assert_not_called()
    def setUp(self):
        self.key=ec.generate_private_key(ec.SECP256K1()).public_key()
        self.version=f'projects/{module.PROJECT}/locations/{module.LOCATION}/keyRings/{module.RING}/cryptoKeys/gateway/cryptoKeyVersions/1'
        der=self.key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.candidate=dict(version=self.version,algorithm='EC_SIGN_SECP256K1_SHA256',
                            publicSpkiSha256=hashlib.sha256(der).hexdigest(),publicSpkiDerHex=der.hex())
        self.metadata=dict(name=self.version,state='ENABLED',protectionLevel='HSM',algorithm=self.candidate['algorithm'])
        self.public=self.key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        self.calls=[]

    def query(self,args):
        self.calls.append(args)
        if args[3]=='describe':return copy.deepcopy(self.metadata)
        if args[3]=='get-public-key':return self.public
        self.fail('Unexpected cloud operation')

    def test_exact_metadata_and_public_candidate_match(self):
        value=module.key_observation('gateway',self.candidate,self.query)
        self.assertTrue(value['matches_existing_public_candidate'])
        self.assertNotIn('production_authorized',value)
        self.assertEqual([v[3] for v in self.calls],['describe','get-public-key'])

    def test_wrong_candidate_version_denied_before_cloud_access(self):
        self.candidate['version']=self.version.replace('/1','/2')
        self.assertIn('error',module.key_observation('gateway',self.candidate,self.query))
        self.assertEqual(self.calls,[])

    def test_disabled_software_wrong_algorithm_and_wrong_version_stop_before_public_fetch(self):
        for field,value in [('state','DISABLED'),('protectionLevel','SOFTWARE'),('algorithm','EC_SIGN_P256_SHA256'),('name',self.version+'0')]:
            with self.subTest(field=field):
                self.setUp();self.metadata[field]=value
                self.assertIn('error',module.key_observation('gateway',self.candidate,self.query))
                self.assertEqual(len(self.calls),1)

    def test_substituted_or_wrong_curve_public_key_rejected(self):
        for curve in (ec.SECP256K1(),ec.SECP256R1()):
            self.public=ec.generate_private_key(curve).public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
            self.assertIn('error',module.key_observation('gateway',self.candidate,self.query))

    def test_private_key_or_ambiguous_cli_output_rejected(self):
        private=ec.generate_private_key(ec.SECP256K1()).private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode()
        for value in (private,self.public+'[]',self.public+self.public,None):
            self.public=value
            self.assertIn('error',module.key_observation('gateway',self.candidate,self.query))

    def test_failure_diagnostics_are_not_reflected(self):
        def fail(_):raise ValueError('synthetic-secret-diagnostic')
        value=module.key_observation('gateway',self.candidate,fail)
        self.assertEqual(value,dict(role='gateway',error='KEY_METADATA_OR_PUBLIC_BINDING_UNVERIFIED'))


if __name__=='__main__':unittest.main()
