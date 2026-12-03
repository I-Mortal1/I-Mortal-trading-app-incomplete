"""Pinned guest payload rejection tests, never attestation."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
spec=importlib.util.spec_from_file_location('account_guest',Path(__file__).with_name('review-account-access-candidate.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve()
        (self.root/'fixture.so').write_bytes(b'synthetic')
        self.row=dict(protocol='imortal-account-access-guest-software-review-v1',files={'fixture.so':hashlib.sha256(b'synthetic').hexdigest()},release_approved=False,production_ready=False,registration_activated=False,live_signing_enabled=False)
        self.pin()
    def pin(self):
        raw=json.dumps(self.row).encode();(self.root/m.MANIFEST).write_bytes(raw);self.digest=hashlib.sha256(raw).hexdigest()
    def check(self):return m.verify_payload(self.root,self.digest)
    def test_exact_closed_payload(self):self.assertEqual(set(self.check()[1]),{'fixture.so',m.MANIFEST})
    def test_changed_payload(self):
        (self.root/'fixture.so').write_bytes(b'changed')
        with self.assertRaises(ValueError):self.check()
    def test_rewritten_manifest(self):
        old=self.digest;self.row['files']['fixture.so']='0'*64;self.pin();self.digest=old
        with self.assertRaises(ValueError):self.check()
    def test_injection(self):
        (self.root/'injected.py').write_bytes(b'code')
        with self.assertRaises(ValueError):self.check()
    def test_activation_and_integer_false(self):
        for value in (True,0,None):
            self.row['production_ready']=value;self.pin()
            with self.assertRaises(ValueError):self.check()
    def test_symlink(self):
        (self.root/'fixture.so').unlink();(self.root/'fixture.so').symlink_to(self.root/m.MANIFEST)
        with self.assertRaises(ValueError):self.check()
    def test_hardlink(self):
        os.link(self.root/'fixture.so',self.root/'alias')
        with self.assertRaises(ValueError):self.check()
    def test_traversal(self):
        self.row['files']={'../fixture.so':'0'*64};self.pin()
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_json(self):
        p=self.root/m.MANIFEST;p.write_bytes(p.read_bytes()[:-1]+b',"production_ready":false}');self.digest=hashlib.sha256(p.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):self.check()
    def test_external_pin_required(self):
        with self.assertRaises(ValueError):m.verify_payload(self.root,'')
if __name__=='__main__':unittest.main()
