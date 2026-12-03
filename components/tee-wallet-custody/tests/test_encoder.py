import hashlib
import shutil
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from imortal_custody.encoder import PinnedPermitEncoder
from imortal_custody.common import CustodyDenied
from test_custody import signer_fixture

class EncoderIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node=Path(shutil.which('node')).resolve()
        cls.script=Path(__file__).resolve().parents[2]/'wallet-contracts/custody/permit.mjs'
        cls.encoder=PinnedPermitEncoder(node_path=str(cls.node),node_sha256=hashlib.sha256(cls.node.read_bytes()).hexdigest(),script_path=str(cls.script),script_sha256=hashlib.sha256(cls.script.read_bytes()).hexdigest(),timeout_seconds=30)
        cls.permit={'chain_id':'1','gateway':'0x'+'1'*40,'wallet':'0x'+'2'*40,'nonce':'0','deadline':1500,'policy_digest':'0x'+'a'*64,'data':'0x12345678'}
    def test_python_hsm_signature_encodes_as_solidity_gateway_call(self):
        signer,key=signer_fixture()
        h=self.encoder.digest(self.permit)
        raw=signer.sign(h,{'fixture':'root-commit'})
        public=key.private.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)
        result=self.encoder.encode_execution(self.permit,raw,public)
        self.assertEqual(result['gateway'],self.permit['gateway'])
        self.assertEqual(len(result['signature']),132)
    def test_library_pin_cannot_be_changed(self):
        with self.assertRaises(CustodyDenied):PinnedPermitEncoder(node_path=str(self.node),node_sha256='0'*64,script_path=str(self.script),script_sha256=hashlib.sha256(self.script.read_bytes()).hexdigest())
