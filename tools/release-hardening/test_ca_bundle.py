from datetime import datetime,timedelta,timezone
import importlib.util
import io
from pathlib import Path
import tarfile
import unittest
from types import SimpleNamespace
from cryptography.exceptions import InvalidSignature
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec,rsa,padding
from cryptography.hazmat.primitives.serialization import Encoding

spec=importlib.util.spec_from_file_location('ca_bundle',Path(__file__).with_name('ca_bundle.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        self.at=datetime(2026,10,30,tzinfo=timezone.utc)
    def cert(self,ca=True,expired=False):
        key=ec.generate_private_key(ec.SECP256R1());name=x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME,'synthetic test CA')])
        cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(self.at-timedelta(days=2)).not_valid_after(self.at+timedelta(days=-1 if expired else 2)).add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True).sign(key,hashes.SHA256())
        return cert.public_bytes(Encoding.PEM)
    def archive(self,rows,license=True):
        output=io.BytesIO()
        with tarfile.open(fileobj=output,mode='w') as tar:
            for name,raw,link in rows:
                item=tarfile.TarInfo(name);item.size=len(raw)
                if link:item.type=tarfile.SYMTYPE;item.linkname='/outside'
                tar.addfile(item,io.BytesIO(raw))
            if license:
                raw=b'Synthetic fixture license';item=tarfile.TarInfo('usr/share/doc/ca-certificates/copyright');item.size=len(raw);tar.addfile(item,io.BytesIO(raw))
        return output.getvalue()
    def test_valid_ca_corpus_and_license(self):
        raw=self.cert();bundle,pins,license=m.assemble(self.archive([('usr/share/ca-certificates/mozilla/test.crt',raw,False)]),self.at)
        self.assertEqual(bundle,raw);self.assertEqual(len(pins),1);self.assertTrue(license)
    def test_leaf_certificate_cannot_become_ca(self):
        with self.assertRaisesRegex(ValueError,'CA_CONSTRAINT_REQUIRED'):
            m.assemble(self.archive([('usr/share/ca-certificates/mozilla/test.crt',self.cert(ca=False),False)]),self.at)
    def test_expired_ca_needs_review(self):
        with self.assertRaisesRegex(ValueError,'CA_VALIDITY_REVIEW_REQUIRED'):
            m.assemble(self.archive([('usr/share/ca-certificates/mozilla/test.crt',self.cert(expired=True),False)]),self.at)
    def test_linked_certificate_denied(self):
        with self.assertRaisesRegex(ValueError,'REGULAR_PUBLIC_CA_FILE_REQUIRED'):
            m.assemble(self.archive([('usr/share/ca-certificates/mozilla/test.crt',b'',True)]),self.at)
    def test_duplicate_der_with_different_filename_denied(self):
        raw=self.cert()
        with self.assertRaisesRegex(ValueError,'DUPLICATE_CA_CERTIFICATE'):
            m.assemble(self.archive([('usr/share/ca-certificates/mozilla/'+n+'.crt',raw,False) for n in ('a','b')]),self.at)
    def test_private_or_extra_material_cannot_enter_bundle(self):
        with self.assertRaisesRegex(ValueError,'UNIQUE_PUBLIC_CERTIFICATE_REQUIRED'):
            m.assemble(self.archive([('usr/share/ca-certificates/mozilla/test.crt',self.cert()+b'unexpected data',False)]),self.at)
    def test_missing_license_denied(self):
        with self.assertRaisesRegex(ValueError,'COMPLETE_CA_CORPUS_AND_LICENSE_REQUIRED'):
            m.assemble(self.archive([('usr/share/ca-certificates/mozilla/test.crt',self.cert(),False)],license=False),self.at)
    def legacy_root(self):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        data=b'synthetic root self-signature fixture; never a wallet key'
        return SimpleNamespace(subject='fixture',issuer='fixture',
            signature_algorithm_oid=x509.oid.SignatureAlgorithmOID.RSA_WITH_SHA1,
            public_key=key.public_key,tbs_certificate_bytes=data,
            signature=key.sign(data,padding.PKCS1v15(),hashes.SHA1()))
    def test_legacy_root_signature_verified_without_peer_policy_change(self):
        m.verify_root_signature(self.legacy_root())
    def test_invalid_legacy_signature_is_rejected(self):
        cert=self.legacy_root();cert.signature=bytes([cert.signature[0]^1])+cert.signature[1:]
        with self.assertRaises(InvalidSignature):m.verify_root_signature(cert)
    def test_non_self_issued_root_is_rejected(self):
        cert=self.legacy_root();cert.issuer='another issuer'
        with self.assertRaisesRegex(ValueError,'SELF_ISSUED_CA_REQUIRED'):m.verify_root_signature(cert)
    def test_unrecognized_corpus_entry_is_not_silently_omitted(self):
        with self.assertRaisesRegex(ValueError,'UNEXPECTED_CA_CORPUS_ENTRY'):
            m.assemble(self.archive([('usr/share/ca-certificates/mozilla/unknown.pem',self.cert(),False)]),self.at)
    def test_unicode_package_filename_is_preserved(self):
        name='NetLock_Arany_=Class_Gold=_Főtanúsítvány.crt'
        bundle,pins,_=m.assemble(self.archive([('usr/share/ca-certificates/mozilla/'+name,self.cert(),False)]),self.at)
        self.assertEqual(set(pins),{name});self.assertTrue(bundle)

if __name__=='__main__':unittest.main()
