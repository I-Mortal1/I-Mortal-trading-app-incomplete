import base64,importlib.util,io,json,stat,unittest,zipfile
import hashlib,subprocess,sys,tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
spec=importlib.util.spec_from_file_location('apk',Path(__file__).with_name('android_archive.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def apk(extra=()):
 out=io.BytesIO()
 with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as archive:
  archive.writestr('AndroidManifest.xml',b'SYNTHETIC BINARY MANIFEST');archive.writestr('classes.dex',b'dex\nSYNTHETIC ONLY')
  for name,data in extra:archive.writestr(name,data)
 return out.getvalue()
class Tests(unittest.TestCase):
 def test_cli_hash_failure_leaves_no_report(self):
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);source=root/'input.apk';source.write_bytes(apk());report=root/'report.json'
   command=[sys.executable,'-I','-B','-X','pycache_prefix='+str(root/'cache'),str(Path(__file__).with_name('audit-android-apk.py')),'--apk',str(source),'--expected-sha256','0'*64,'--report',str(report)]
   result=subprocess.run(command,capture_output=True,text=True,timeout=20)
   self.assertNotEqual(result.returncode,0);self.assertIn('APK_HASH_MISMATCH',result.stderr);self.assertFalse(report.exists())
 def test_cli_success_never_overwrites_its_report(self):
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);source=root/'input.apk';raw=apk();source.write_bytes(raw);report=root/'report.json'
   command=[sys.executable,'-I','-B','-X','pycache_prefix='+str(root/'cache'),str(Path(__file__).with_name('audit-android-apk.py')),'--apk',str(source),'--expected-sha256',hashlib.sha256(raw).hexdigest(),'--report',str(report)]
   result=subprocess.run(command,capture_output=True,text=True,timeout=20);self.assertEqual(result.returncode,0,result.stderr);before=report.read_bytes()
   result=subprocess.run(command,capture_output=True,text=True,timeout=20);self.assertNotEqual(result.returncode,0);self.assertIn('FRESH_REPORT_REQUIRED',result.stderr);self.assertEqual(before,report.read_bytes())
 def test_minimal_archive_reports_only_bounded_acceptance(self):
  r=m.inspect_apk(apk());self.assertEqual(r['files_checked'],2);self.assertFalse(r['r8_verified']);self.assertFalse(r['signature_verified']);self.assertFalse(r['universal_secret_absence_proven'])
 def test_private_der_hidden_in_binary_named_asset_is_rejected(self):
  key=ed25519.Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
  with self.assertRaisesRegex(ValueError,'ENCODED_PRIVATE_MATERIAL_IN_RELEASE'):m.inspect_apk(apk([('assets/ordinary.bin',base64.b64encode(key))]))
 def test_private_encoded_jwk_is_rejected_without_values(self):
  with self.assertRaises(ValueError) as caught:m.inspect_apk(apk([('assets/ordinary.json',json.dumps({'ordinary':base64.b64encode(b'{"kty":"OKP","d":"SENSITIVE_TEST_CANARY"}').decode()}))]))
  self.assertNotIn('SENSITIVE_TEST_CANARY',str(caught.exception))
 def test_public_verification_key_is_allowed(self):
  key=ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
  self.assertTrue(m.inspect_apk(apk([('assets/verification.der',key)]))['archive_content_checks_passed'])
 def test_unsafe_paths_are_rejected(self):
  for name in ('../escape','/absolute','assets/./file','assets//file','assets\\file'):
   with self.assertRaisesRegex(ValueError,'APK_MEMBER_PATH_INVALID'):
    if '\\' in name:
     normalized=name.replace('\\','/');raw=apk([(normalized,b'public')])
     self.assertEqual(raw.count(normalized.encode()),2)
     raw=raw.replace(normalized.encode(),name.encode())
    else:raw=apk([(name,b'public')])
    m.inspect_apk(raw)
 def test_android_case_distinct_resources_are_scanned_without_extraction(self):
  r=m.inspect_apk(apk([('res/a.png',b'public'),('res/A.png',b'public')]))
  self.assertEqual(r['case_distinct_paths'],1);self.assertFalse(r['archive_extracted']);self.assertEqual(r['files_checked'],4)
 def test_exact_duplicate_entry_is_rejected(self):
  import warnings
  with warnings.catch_warnings():
   warnings.simplefilter('ignore',UserWarning)
   raw=apk([('classes.dex',b'public')])
  with self.assertRaisesRegex(ValueError,'APK_MEMBER_PATH_INVALID'):m.inspect_apk(raw)
 def test_source_keys_and_mappings_are_rejected(self):
  for name in ('assets/worker.kt','assets/mapping.txt','assets/user.key','assets/private.p12','assets/.env.production','assets/credentials.json'):
   with self.assertRaisesRegex(ValueError,'APK_PRIVATE_OR_SOURCE_MEMBER_REJECTED'):m.inspect_apk(apk([(name,b'public')]))
 def test_special_member_is_rejected(self):
  row=zipfile.ZipInfo('assets/link');row.create_system=3;row.external_attr=(stat.S_IFLNK|0o777)<<16
  with self.assertRaisesRegex(ValueError,'APK_SPECIAL_MEMBER_REJECTED'):m.inspect_apk(apk([(row,b'target')]))
 def test_expansion_and_incomplete_scan_are_rejected(self):
  with self.assertRaisesRegex(ValueError,'APK_MEMBER_BOUNDS'):m.inspect_apk(apk([('assets/padding.bin',b' '* (8*1024*1024+1))]))
  with self.assertRaisesRegex(ValueError,'RELEASE_CONTENT_SCAN_INCOMPLETE'):m.inspect_apk(apk([('assets/nested.bin',b'['*65+b'0'+b']'*65)]))
 def test_invalid_or_non_apk_zip_is_rejected(self):
  for raw in (b'not-zip',b'PK\x03\x04'):
   with self.assertRaisesRegex(ValueError,'APK_ARCHIVE_INVALID'):m.inspect_apk(raw)
  out=io.BytesIO()
  with zipfile.ZipFile(out,'w') as z:z.writestr('public.txt','public')
  with self.assertRaisesRegex(ValueError,'APK_MANIFEST_AND_DEX_REQUIRED'):m.inspect_apk(out.getvalue())
if __name__=='__main__':unittest.main()
