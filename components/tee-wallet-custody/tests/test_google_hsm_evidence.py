"""Public real attestation regression fixture; no private key or live KMS access.

Fixture validates offline bindings only, not fresh/production workload authority.
"""
from pathlib import Path
import copy
from datetime import datetime,timezone
import gzip,hashlib,io,json,struct,unittest,zipfile
from cryptography.hazmat.primitives import serialization
from imortal_custody.common import CustodyDenied
from imortal_custody.google_hsm_evidence import (inspect_archive,inspect_attributes,
    normalize_spki,parse_single_object,ROLES,PREFIX)
BASE=Path(__file__).resolve().parent
BUNDLE=(BASE/'fixtures/google-hsm-public-evidence.zip').read_bytes()
ROOT=(BASE.parents[2]/'deployment/google-hsm/trust/google-hawksbill-root-v1.pem').read_bytes()
NOW=datetime(2026,10,17,tzinfo=timezone.utc)

def mutate(name,transform):
 with zipfile.ZipFile(io.BytesIO(BUNDLE)) as source:
  output=io.BytesIO()
  with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as target:
   for n in source.namelist():target.writestr(n,transform(source.read(n)) if n==name else source.read(n))
 return output.getvalue()

class EvidenceTests(unittest.TestCase):
 def inspect(self,raw=BUNDLE,**kwargs):return inspect_archive(raw,owner_root_pem=ROOT,now=NOW,**kwargs)
 def test_all_real_key_bindings_without_activation(self):
  report=self.inspect();self.assertEqual(len(report['keys']),6)
  self.assertTrue(all(k['key_version_binding_verified'] and k['generated_sensitive_never_extractable_attributes_verified'] and k['owner_chain_signature_and_certificate_time_verified'] for k in report['keys']))
  self.assertTrue(all(k['public_key_binding_verified'] for k in report['keys'] if k['role']!='record-wrapping'))
  for field in ('production_ready','live_signing_enabled','hardware_acceptance_complete','certificate_revocation_verified','approved_workload_access_verified'):self.assertFalse(report[field])
  self.assertTrue(all(not k['manufacturer_chain_independently_verified'] for k in report['keys']))
 def test_pem_secp_files_normalized_before_pinning(self):
  with zipfile.ZipFile(io.BytesIO(BUNDLE)) as archive:
   for role in ['gateway','agent-fee']:
    raw=archive.read(role+'-public.der');self.assertTrue(raw.startswith(b'-----'))
    key,der=normalize_spki(raw);self.assertEqual(key.curve.name,'secp256k1');self.assertNotEqual(hashlib.sha256(raw).digest(),hashlib.sha256(der).digest())
    self.assertEqual(normalize_spki(der)[1],der)
    with self.assertRaises(ValueError):normalize_spki(raw+raw)
    with self.assertRaises(ValueError):normalize_spki(der+b'junk')
 def test_tampered_signature_and_attribute_bytes_rejected(self):
  for offset in [-1,48,100,500]:
   def change(raw):
    b=bytearray(gzip.decompress(raw));b[offset]^=1;return gzip.compress(bytes(b))
   with self.subTest(offset=offset),self.assertRaises(CustodyDenied):self.inspect(mutate('root-receipt.attestation',change))
 def test_wrong_metadata_version_algorithm_import_origin_rejected(self):
  for field,value in [('name',PREFIX+'release/cryptoKeyVersions/1'),('protectionLevel','SOFTWARE'),('algorithm','EC_SIGN_ED25519'),('state','DISABLED'),('importJob','unapproved'),('generateTime',None)]:
   def change(raw):
    v=json.loads(raw);v[field]=value;return json.dumps(v).encode()
   with self.subTest(field=field),self.assertRaises(CustodyDenied):self.inspect(mutate('root-receipt-metadata.json',change))
 def test_duplicate_json_and_swapped_public_key_rejected(self):
  with self.assertRaises(CustodyDenied):self.inspect(mutate('root-receipt-metadata.json',lambda _:b'{"name":"a","name":"b"}'))
  with zipfile.ZipFile(io.BytesIO(BUNDLE)) as z:wrong=z.read('release-public.der')
  with self.assertRaises(CustodyDenied):self.inspect(mutate('root-receipt-public.der',lambda _:wrong))
 def test_no_attacker_root_or_expired_cert_acceptance(self):
  with self.assertRaises(CustodyDenied):inspect_archive(BUNDLE,owner_root_pem=ROOT+b' ',now=NOW)
  for now in [datetime(2017,1,1,tzinfo=timezone.utc),datetime(2036,1,1,tzinfo=timezone.utc)]:
   with self.assertRaises(CustodyDenied):inspect_archive(BUNDLE,owner_root_pem=ROOT,now=now)
  with self.assertRaises(CustodyDenied):self.inspect(manufacturer_root_pem=ROOT)
 def test_duplicate_zip_missing_entry_and_oversize_rejected(self):
  for mode in ['duplicate','missing','oversize','path']:
   out=io.BytesIO()
   with zipfile.ZipFile(io.BytesIO(BUNDLE)) as source,zipfile.ZipFile(out,'w') as target:
    for n in source.namelist():
     if mode=='missing' and n=='release-public.der':continue
     target.writestr(n,b'x'*262145 if mode=='oversize' and n=='release-public.der' else source.read(n))
    if mode=='duplicate':target.writestr('root-receipt-public.der',b'wrong')
    if mode=='path':target.writestr('../unexpected',b'wrong')
   with self.subTest(mode=mode),self.assertRaises(CustodyDenied):self.inspect(out.getvalue())
 def test_strict_tlv_sizes_duplicate_tags_and_trailing_bytes(self):
  with zipfile.ZipFile(io.BytesIO(BUNDLE)) as z:raw=gzip.decompress(z.read('root-receipt.attestation'))
  self.assertEqual(len(parse_single_object(raw)),35)
  for offset,value in [(0,1),(4,0),(8,len(raw)+1),(12,0),(16,0),(32,999),(36,999),(44,999999),(49,0)]:
   b=bytearray(raw);struct.pack_into('>I',b,offset,value)
   with self.subTest(offset=offset),self.assertRaises(ValueError):parse_single_object(bytes(b))
  with self.assertRaises(ValueError):parse_single_object(raw+b'junk')
 def test_protected_attributes_cannot_be_relaxed(self):
  # Inspect attribute policy separately from signature validation; mutants are
  # intentionally not signed and never used as a positive chain fixture.
  with zipfile.ZipFile(io.BytesIO(BUNDLE)) as z:
   raw=gzip.decompress(z.read('root-receipt.attestation'));meta=json.loads(z.read('root-receipt-metadata.json'));pub=z.read('root-receipt-public.der')
  for attribute in [0x163,0x103,0x162,0x164,0x165,0x10c,0x108]:
   b=bytearray(raw);pos=40
   while pos<len(b)-256:
    tag,n=struct.unpack_from('>II',b,pos);pos+=8
    if tag==attribute:b[pos]^=1;break
    pos+=n
   with self.subTest(attribute=attribute),self.assertRaises(ValueError):inspect_attributes(bytes(b),meta,'root-receipt',pub)

 def test_official_mirror_expired_manufacturer_candidate_is_not_accepted(self):
  candidate=(BASE.parents[2]/'deployment/google-hsm/trust/marvell-liquidsecurity-root.expired-candidate.pem').read_bytes()
  with self.assertRaises(CustodyDenied):self.inspect(manufacturer_root_pem=candidate)
