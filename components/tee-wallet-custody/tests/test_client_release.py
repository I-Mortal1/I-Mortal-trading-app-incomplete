"""Software fixture attestation is deliberately confined to these unit tests."""
import copy
import datetime
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from imortal_custody.client_channel import AttestedChannelVerifier
from imortal_custody.release_manifest import SignedReleaseVerifier
from imortal_custody.checkpoint import b64
from imortal_custody.common import canonical,digest,CustodyDenied

class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);(self.root/'app').write_bytes(b'synthetic release')
        self.key=ed25519.Ed25519PrivateKey.generate();self.current=True;self.now=1001;self.approval_action=None
        self.payload={'protocol':'imortal-release-v1','release':'a'*64,'version':2,'issued_at':1000,'expires_at':1100,'files':{'app':hashlib.sha256(b'synthetic release').hexdigest()}}
        self.verifier=SignedReleaseVerifier(public_key=self.key.public_key().public_bytes_raw(),
            current_release=lambda *args:self.approval_action(*args) if self.approval_action is not None else self.current,clock=lambda:self.now)
    def tearDown(self):self.tmp.cleanup()
    def wire(self):return {'payload':copy.deepcopy(self.payload),'signature':b64(self.key.sign(canonical(self.payload)))}
    def test_exact_tree_and_current_release(self):self.assertEqual(self.verifier.verify(self.root,self.wire())['version'],2)
    def test_modified_added_and_missing_files_denied(self):
        (self.root/'app').write_bytes(b'modified')
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())
        (self.root/'app').write_bytes(b'synthetic release');(self.root/'extra').write_bytes(b'extra')
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())
        (self.root/'extra').unlink();(self.root/'app').unlink()
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())
    def test_revoked_and_expired_releases_denied(self):
        self.current=False
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())
        self.current=True;self.payload['expires_at']=1001
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())
    def test_signature_symlink_and_traversal_denied(self):
        wire=self.wire();wire['payload']['version']=3
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,wire)
        (self.root/'link').symlink_to(self.root/'app')
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())
        (self.root/'link').unlink();self.payload['files']={'../outside':'0'*64}
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())

    def test_expiry_during_independent_approval_denied(self):
        def slow(*_):self.now=1100;return True
        self.approval_action=slow
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())

    def test_clock_rollback_during_independent_approval_denied(self):
        def rollback(*_):self.now=999;return True
        self.approval_action=rollback
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())

    def test_caller_manifest_mutation_does_not_replace_verified_identity(self):
        wire=self.wire()
        def mutate(*_):wire['payload']['release']='b'*64;return True
        self.approval_action=mutate
        self.assertEqual(self.verifier.verify(self.root,wire)['release'],'a'*64)

    def test_file_change_during_independent_approval_denied(self):
        def mutate(*_):(self.root/'app').write_bytes(b'changed after first hash');return True
        self.approval_action=mutate
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())

    def test_file_added_during_independent_approval_denied(self):
        def mutate(*_):(self.root/'extra').write_bytes(b'new');return True
        self.approval_action=mutate
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())

    def test_same_content_inode_replacement_during_approval_denied(self):
        def replace(*_):
            target=self.root/'replacement';target.write_bytes(b'synthetic release');os.replace(target,self.root/'app');return True
        self.approval_action=replace
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())

    def test_hardlinked_release_file_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            os.link(self.root/'app',Path(directory)/'outside-alias')
            with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())

    def test_release_authority_rebinding_denied(self):
        self.verifier.current=lambda *_:True
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())

    def test_invalid_clock_after_independent_approval_denied(self):
        def invalid(*_):self.now=True;return True
        self.approval_action=invalid
        with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())

    def test_symlink_replacement_at_file_open_is_not_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            outside=Path(directory)/'outside';outside.write_bytes(b'synthetic release')
            original=os.open;flags_seen=[]
            def replace(path,flags,*args,**kwargs):
                flags_seen.append(flags)
                if Path(path)==self.root/'app':
                    (self.root/'app').unlink();(self.root/'app').symlink_to(outside)
                return original(path,flags,*args,**kwargs)
            with patch('imortal_custody.release_manifest.os.open',side_effect=replace):
                with self.assertRaises(CustodyDenied):self.verifier.verify(self.root,self.wire())
            self.assertTrue(flags_seen);self.assertTrue(all(flags&os.O_NOFOLLOW for flags in flags_seen))

class ChannelTests(unittest.TestCase):
    def setUp(self):
        self.now=1000;key=ed25519.Ed25519PrivateKey.generate();name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'test')]);dt=datetime.datetime.now(datetime.timezone.utc)
        self.cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(dt-datetime.timedelta(minutes=1)).not_valid_after(dt+datetime.timedelta(hours=1)).sign(key,None)).public_bytes(serialization.Encoding.DER)
        class FixtureVendor:
            def verify(_,token,binding,*,now,issued_at):
                if token!='FIXTURE':raise CustodyDenied('FIXTURE_DENIED')
                return {'platform':'amd-sev-snp','binding_digest':digest(binding),'expires_at':issued_at+120}
        self.channel=AttestedChannelVerifier(attestation=FixtureVendor(),clock=lambda:self.now,origin='https://example.invalid',policy_digest='a'*64,workload_digest='b'*64,release_digest='c'*64,platform='amd-sev-snp')
    def test_exact_channel_and_single_use(self):
        b=self.channel.challenge(self.cert);self.channel.verify(b,'FIXTURE',self.cert)
        with self.assertRaises(CustodyDenied):self.channel.verify(b,'FIXTURE',self.cert)
    def test_changed_binding_and_expiry_denied(self):
        b=self.channel.challenge(self.cert);b['origin']='https://attacker.invalid'
        with self.assertRaises(CustodyDenied):self.channel.verify(b,'FIXTURE',self.cert)
        b=self.channel.challenge(self.cert);self.now=1120
        with self.assertRaises(CustodyDenied):self.channel.verify(b,'FIXTURE',self.cert)
    def test_no_token_bypass_and_no_automatic_retry(self):
        b=self.channel.challenge(self.cert)
        with self.assertRaises(CustodyDenied):self.channel.verify(b,'no proof',self.cert)
        with self.assertRaises(CustodyDenied):self.channel.verify(b,'FIXTURE',self.cert)
    def test_vendor_cannot_change_verified_binding(self):
        binding=self.channel.challenge(self.cert)
        def changed(token,request,**kwargs):
            request['origin']='https://attacker.invalid'
            return dict(platform='amd-sev-snp',binding_digest=digest(request),expires_at=1100)
        self.channel.vendor.verify=changed
        with self.assertRaises(CustodyDenied):self.channel.verify(binding,'FIXTURE',self.cert)
        self.assertEqual(binding['origin'],'https://example.invalid')
    def test_expiry_during_vendor_verification_is_denied(self):
        binding=self.channel.challenge(self.cert);original=self.channel.vendor.verify
        def slow(*args,**kwargs):
            result=original(*args,**kwargs);self.now+=120;return result
        self.channel.vendor.verify=slow
        with self.assertRaises(CustodyDenied):self.channel.verify(binding,'FIXTURE',self.cert)
    def test_no_implicit_or_unbounded_challenges(self):
        for _ in range(32):self.channel.challenge(self.cert)
        with self.assertRaises(CustodyDenied):self.channel.challenge(self.cert)
        self.now=1120;self.channel.challenge(self.cert)
