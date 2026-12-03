"""Public compiled fixtures test publication, not runtime admission."""
import hashlib,subprocess,tempfile,unittest
from pathlib import Path
import candidate_probe as policy

class Tests(unittest.TestCase):
 def binary(self,root,forbidden=False):
  raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
  source=root/'fixture.c';binary=root/'fixture.so'
  source.write_text('extern void EVP_PKEY_get_raw_private_key(void);void fixture(void){EVP_PKEY_get_raw_private_key();}' if forbidden else 'int public_fixture(void){return 1;}')
  subprocess.run(['/usr/bin/cc','-shared','-fPIC',str(source),'-o',str(binary)],capture_output=True,check=True)
  subprocess.run(['/usr/bin/strip','--strip-unneeded',str(binary)],capture_output=True,check=True)
  raw=binary.read_bytes();return raw,hashlib.sha256(raw).hexdigest()
 @unittest.skip('Compiled fixture held pending build admission')
 def test_exact_copy_hash_and_mode_without_approval(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);raw,digest=self.binary(root);out=root/'output';out.mkdir()
   report=policy.publish_probe(out,raw,digest);target=out/'native-process-guard-probe'
   self.assertEqual(target.read_bytes(),raw);self.assertEqual(target.stat().st_mode&0o777,0o500)
   self.assertFalse(report['production_ready']);self.assertFalse(report['hardware_non_exportability_proven'])
 @unittest.skip('Compiled fixture held pending build admission')
 def test_forbidden_api_denies_before_copy(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);raw,digest=self.binary(root,True);out=root/'output';out.mkdir()
   with self.assertRaises(ValueError):policy.publish_probe(out,raw,digest)
   self.assertFalse((out/'native-process-guard-probe').exists())
 @unittest.skip('Compiled fixture held pending build admission')
 def test_wrong_hash_denies_before_copy(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);raw,_=self.binary(root);out=root/'output';out.mkdir()
   with self.assertRaises(ValueError):policy.publish_probe(out,raw,'0'*64)
   self.assertFalse((out/'native-process-guard-probe').exists())
 @unittest.skip('Compiled fixture held pending build admission')
 def test_existing_destination_is_not_overwritten(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);raw,digest=self.binary(root);out=root/'output';out.mkdir();target=out/'native-process-guard-probe';target.write_bytes(b'PRIOR_PUBLIC_FIXTURE')
   with self.assertRaises(FileExistsError):policy.publish_probe(out,raw,digest)
   self.assertEqual(target.read_bytes(),b'PRIOR_PUBLIC_FIXTURE')
 def test_archive_or_truncated_bytes_deny(self):
  for raw in (b'!<arch>\n',b'\x7fELF',b'PUBLIC_FIXTURE'):
   with self.subTest(size=len(raw)),self.assertRaises(ValueError):policy.inspect_probe(raw,hashlib.sha256(raw).hexdigest())
 @unittest.skip('Compiled fixture held pending build admission')
 def test_linked_output_directory_denies(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);raw,digest=self.binary(root);out=root/'output';out.mkdir();alias=root/'alias';alias.symlink_to(out,target_is_directory=True)
   with self.assertRaises(ValueError):policy.publish_probe(alias,raw,digest)
   self.assertFalse((out/'native-process-guard-probe').exists())

if __name__=='__main__':unittest.main()
