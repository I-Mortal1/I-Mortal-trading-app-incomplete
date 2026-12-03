import importlib.util,io,json,tempfile,unittest,zipfile
from types import SimpleNamespace
from unittest.mock import Mock,patch
from pathlib import Path
spec=importlib.util.spec_from_file_location('batch',Path(__file__).with_name('audit-android-build-output.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def apk(extra=()):
 out=io.BytesIO()
 with zipfile.ZipFile(out,'w') as z:
  z.writestr('AndroidManifest.xml','SYNTHETIC');z.writestr('classes.dex','SYNTHETIC')
  for name,data in extra:z.writestr(name,data)
 return out.getvalue()
class Tests(unittest.TestCase):
 def portable_os(self,**changes):
  values={name:getattr(m.os,name)for name in ('O_RDONLY','open','fstat','fdopen','dup','close')}
  values['O_BINARY']=getattr(m.os,'O_BINARY',0);values.update(changes)
  return SimpleNamespace(**values)
 def test_regular_snapshot_without_posix_only_flags(self):
  with tempfile.TemporaryDirectory()as d:
   path=Path(d).resolve()/'public.apk';raw=apk();path.write_bytes(raw)
   with patch.object(m,'os',self.portable_os()):self.assertEqual(m.read_apk(path),raw)
 def test_named_path_identity_drift_denied(self):
  with tempfile.TemporaryDirectory()as d:
   path=Path(d).resolve()/'public.apk';path.write_bytes(apk())
   original=Path.lstat;original_fstat=m.os.fstat;calls=0
   def fstat(fd):
    nonlocal calls
    calls+=1;return original_fstat(fd)
   def lstat(candidate,*args,**kwargs):
    value=original(candidate,*args,**kwargs)
    if candidate==path and calls>=2:
     fields={name:getattr(value,name)for name in ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')}
     fields['st_birthtime_ns']=getattr(value,'st_birthtime_ns',None)
     fields['st_ino']+=1;return SimpleNamespace(**fields)
    return value
   with patch.object(m,'os',self.portable_os(fstat=fstat)),patch.object(Path,'lstat',lstat):
    with self.assertRaisesRegex(ValueError,'APK_OUTPUT_CHANGED'):m.read_apk(path)
 def test_hardlinked_apk_denied_before_open(self):
  import os
  with tempfile.TemporaryDirectory()as d:
   path=Path(d).resolve()/'public.apk';path.write_bytes(apk());os.link(path,path.with_name('alias.apk'))
   opened=Mock(side_effect=AssertionError('must deny before open'))
   with patch.object(m,'os',self.portable_os(open=opened)):
    with self.assertRaisesRegex(ValueError,'BOUNDED_REGULAR_APK_REQUIRED'):m.read_apk(path)
   opened.assert_not_called()
 def windows_timestamp_case(self,change=None):
  with tempfile.TemporaryDirectory()as d:
   path=Path(d).resolve()/'public.apk';raw=apk();path.write_bytes(raw)
   original=Path.lstat;metadata=original(path);calls=0
   def row(ctime):
    fields={name:getattr(metadata,name)for name in ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns')}
    fields.update(st_ctime_ns=ctime,st_birthtime_ns=300);return SimpleNamespace(**fields)
   def fstat(fd):
    nonlocal calls
    calls+=1;return row(101 if change=='descriptor'and calls>=2 else 100)
   def lstat(candidate,*args,**kwargs):
    if candidate==path:return row(201 if change=='named'and calls>=2 else 200)
    return original(candidate,*args,**kwargs)
   with patch.object(m,'os',self.portable_os(fstat=fstat)),patch.object(m,'sys',SimpleNamespace(platform='win32')),patch.object(Path,'lstat',lstat):
    if change:
     with self.assertRaisesRegex(ValueError,'APK_OUTPUT_CHANGED'):m.read_apk(path)
    else:self.assertEqual(m.read_apk(path),raw)
 def test_windows_distinct_named_and_descriptor_ctimes_use_birthtime(self):self.windows_timestamp_case()
 def test_windows_descriptor_ctime_drift_still_denies(self):self.windows_timestamp_case('descriptor')
 def test_windows_named_ctime_drift_still_denies(self):self.windows_timestamp_case('named')
 def batch_drift_case(self,action):
  with tempfile.TemporaryDirectory()as d:
   root=Path(d).resolve();inputs=root/'apks';inputs.mkdir();reports=root/'reports';reports.mkdir()
   first=inputs/'a.apk';first.write_bytes(apk());(inputs/'b.apk').write_bytes(apk())
   original=m.guard.inspect_apk;calls=0
   def inspect(raw):
    nonlocal calls
    calls+=1;result=original(raw)
    if calls==2:
     if action=='mutate':first.write_bytes(apk([('assets/public.txt',b'changed')]))
     elif action=='add':(inputs/'c.apk').write_bytes(apk())
     else:first.unlink()
    return result
   with patch.object(m.guard,'inspect_apk',side_effect=inspect):
    with self.assertRaisesRegex(ValueError,'APK_OUTPUT_(SET_)?CHANGED'):m.audit(inputs,reports)
   self.assertFalse((reports/'completed.json').exists())
 def test_earlier_split_changed_during_later_scan_cannot_complete(self):self.batch_drift_case('mutate')
 def test_added_split_cannot_escape_batch_inventory(self):self.batch_drift_case('add')
 def test_removed_split_cannot_complete_batch(self):self.batch_drift_case('remove')
 def test_replacing_input_root_with_identical_apk_denies_completion(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d).resolve();inputs=root/'apks';inputs.mkdir();reports=root/'reports';reports.mkdir()
   (inputs/'base.apk').write_bytes(apk())
   original=m.guard.inspect_apk
   def scan(raw):
    result=original(raw)
    inputs.rename(root/'prior')
    inputs.mkdir()
    (inputs/'base.apk').write_bytes(raw)
    return result
   with patch.object(m.guard,'inspect_apk',side_effect=scan):
    with self.assertRaisesRegex(ValueError,'^APK_OUTPUT_SET_CHANGED$'):
     m.audit(inputs,reports)
   self.assertFalse((reports/'completed.json').exists())

 def test_every_split_checked(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);inputs=root/'apks';inputs.mkdir();reports=root/'reports';reports.mkdir()
   for name in ('base.apk','arm64.apk'):(inputs/name).write_bytes(apk())
   result=m.audit(inputs,reports);self.assertEqual(len(result['apks']),2);self.assertTrue((reports/'completed.json').is_file())
 def test_completion_report_is_published_only_after_full_write(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d).resolve();inputs=root/'apks';inputs.mkdir();reports=root/'reports';reports.mkdir()
   (inputs/'base.apk').write_bytes(apk())
   original_link=m.os.link
   def reject_publication(source,destination):
    if destination.name!='completed.json':return original_link(source,destination)
    self.assertFalse(destination.exists())
    self.assertIn(b'"all_apks_checked": true',source.read_bytes())
    raise OSError('public fixture publication failure')
   with patch.object(m.os,'link',side_effect=reject_publication):
    with self.assertRaisesRegex(OSError,'public fixture publication failure'):
     m.audit(inputs,reports)
   self.assertEqual({path.name for path in reports.iterdir()},{'0.json'})
 def test_any_bad_split_prevents_batch_completion(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);inputs=root/'apks';inputs.mkdir();reports=root/'reports';reports.mkdir()
   (inputs/'a.apk').write_bytes(apk());(inputs/'z.apk').write_bytes(apk([('assets/private.key','SYNTHETIC')]))
   with self.assertRaises(ValueError):m.audit(inputs,reports)
   self.assertFalse((reports/'completed.json').exists());self.assertTrue((reports/'0.json').exists())
 def test_missing_apks_and_reused_reports_fail(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);inputs=root/'apks';inputs.mkdir();reports=root/'reports';reports.mkdir()
   with self.assertRaisesRegex(ValueError,'APK_OUTPUT_REQUIRED'):m.audit(inputs,reports)
   (reports/'existing').write_text('preserve')
   with self.assertRaisesRegex(ValueError,'EMPTY_REPORT_DIRECTORY_REQUIRED'):m.audit(inputs,reports)
   self.assertEqual((reports/'existing').read_text(),'preserve')
 def test_link_and_overlap_fail(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);inputs=root/'apks';inputs.mkdir();reports=root/'reports';reports.mkdir();target=root/'target';target.write_bytes(apk())
   with self.assertRaisesRegex(ValueError,'SEPARATE_REPORTS_REQUIRED'):m.audit(inputs,inputs/'reports')
   try:(inputs/'link.apk').symlink_to(target)
   except OSError as error:
    if getattr(error,'winerror',None)!=1314:raise
    self.skipTest('Windows process lacks symlink creation privilege')
   with self.assertRaises(ValueError):m.audit(inputs,reports)
 def test_harness_and_application_template_have_same_guard(self):
  root=Path(__file__).resolve().parents[2];blocks=[]
  for name in ('signing-release-check/build.gradle.kts','imortal-app-release.gradle.kts.example'):
   text=(root/'components/android'/name).read_text();block=text.split('// IMORTAL_APK_CONTENT_GUARD_BEGIN')[1].split('// IMORTAL_APK_CONTENT_GUARD_END')[0];blocks.append(block)
   self.assertIn('SingleArtifact.APK',block);self.assertIn('dependsOn(archiveAudit)',block);self.assertIn('outputs.upToDateWhen { false }',block)
  self.assertEqual(*blocks)
if __name__=='__main__':unittest.main()
