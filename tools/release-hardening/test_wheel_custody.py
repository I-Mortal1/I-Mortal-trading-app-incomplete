"""Synthetic archive payloads; never native/hardware acceptance fixtures."""
import base64,csv,hashlib,importlib.util,io,stat,tempfile,unittest,warnings,zipfile
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('wheel_custody',Path(__file__).with_name('wheel_custody.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
PREFIX='imortal_linux_host-0.1.0.dist-info/'
NATIVE='imortal_host.fixture.so';PAYLOAD=b'PUBLIC_NATIVE_BYTES_FIXTURE'
class Tests(unittest.TestCase):
 def wheel(self,root,updates=None,*,duplicate=False,record_change=None,symlink=False):
  files={NATIVE:PAYLOAD,PREFIX+'METADATA':b'Name: imortal-linux-host\nVersion: 0.1.0\n',PREFIX+'WHEEL':b'Root-Is-Purelib: false\n',PREFIX+'entry_points.txt':b'[console_scripts]\nimortal-linux-host = imortal_host:run_cli\n',PREFIX+'top_level.txt':b'imortal_host\n'}
  if updates:files.update(updates)
  stream=io.StringIO(newline='');writer=csv.writer(stream)
  for key,data in files.items():writer.writerow((key,'sha256='+base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('='),str(len(data))))
  writer.writerow((PREFIX+'RECORD','',''));record=stream.getvalue().encode()
  files[PREFIX+'RECORD']=record_change(record) if record_change else record
  path=root/'fixture.whl'
  with warnings.catch_warnings():
   warnings.simplefilter('ignore',UserWarning)
   with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as archive:
    for key,data in files.items():
     if symlink and key==NATIVE:
      info=zipfile.ZipInfo(key);info.external_attr=(stat.S_IFLNK|0o777)<<16;archive.writestr(info,data)
     else:archive.writestr(key,data)
    if duplicate:archive.writestr(NATIVE,PAYLOAD)
  return path,{NATIVE:dict(no_known_forbidden_symbols=True,artifact_sha256=hashlib.sha256(PAYLOAD).hexdigest())}
 def test_closed_wheel_verified_without_approval(self):
  with tempfile.TemporaryDirectory() as d:
   path,reports=self.wheel(Path(d));review=m.verify(path,reports)
   self.assertEqual(review['files_verified'],6);self.assertTrue(review['record_verified'])
   self.assertFalse(review['production_ready']);m.verify_snapshot(path,review)
 def test_changed_native_bytes_deny_even_with_consistent_record(self):
  with tempfile.TemporaryDirectory() as d:
   path,reports=self.wheel(Path(d),{NATIVE:b'CHANGED_PUBLIC_BYTES'})
   with self.assertRaises(ValueError):m.verify(path,reports)
 def test_extra_source_secret_path_and_traversal_members_deny(self):
  for key in ('unexpected.py','.env','../escape','nested/extra.so'):
   with self.subTest(key=key),tempfile.TemporaryDirectory() as d:
    path,reports=self.wheel(Path(d),{key:b'PUBLIC_UNEXPECTED_FIXTURE'})
    with self.assertRaises(ValueError):m.verify(path,reports)
 def test_duplicate_and_link_members_deny(self):
  for option in ('duplicate','symlink'):
   with self.subTest(option=option),tempfile.TemporaryDirectory() as d:
    path,reports=self.wheel(Path(d),**{option:True})
    with self.assertRaises(ValueError):m.verify(path,reports)
 def test_incomplete_wrong_and_duplicate_record_deny(self):
  for change in (lambda raw:raw.split(b'\r\n',1)[1],lambda raw:raw.replace(b'sha256=',b'sha512=',1),lambda raw:raw+raw.split(b'\r\n',1)[0]+b'\r\n'):
   with tempfile.TemporaryDirectory() as d:
    path,reports=self.wheel(Path(d),record_change=change)
    with self.assertRaises(ValueError):m.verify(path,reports)
 def test_entrypoint_substitution_denies(self):
  with tempfile.TemporaryDirectory() as d:
   path,reports=self.wheel(Path(d),{PREFIX+'entry_points.txt':b'[console_scripts]\nimortal-linux-host = other:run\n'})
   with self.assertRaises(ValueError):m.verify(path,reports)
 def test_member_expansion_limit_denies(self):
  with tempfile.TemporaryDirectory() as d:
   path,reports=self.wheel(Path(d))
   with patch.object(m,'MEMBER_LIMIT',4),self.assertRaises(ValueError):m.verify(path,reports)
 def test_missing_or_unapproved_native_report_denies(self):
  with tempfile.TemporaryDirectory() as d:
   path,reports=self.wheel(Path(d))
   with self.assertRaises(ValueError):m.verify(path,{})
   reports[NATIVE]['no_known_forbidden_symbols']=False
   with self.assertRaises(ValueError):m.verify(path,reports)
 def test_post_review_wheel_change_denies(self):
  with tempfile.TemporaryDirectory() as d:
   path,reports=self.wheel(Path(d));review=m.verify(path,reports);path.write_bytes(b'CHANGED_FIXTURE')
   with self.assertRaises(ValueError):m.verify_snapshot(path,review)
if __name__=='__main__':unittest.main()
