import contextlib
import importlib.util
import io
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent

def load(name,file):
 spec=importlib.util.spec_from_file_location(name,HERE/file)
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
check=load('distribution','check-apple-preview-distribution.py')
prepare=load('project','prepare-apple-wallet-project.py')

class AppleReleaseBoundary(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.temp=tempfile.TemporaryDirectory();cls.base=Path(cls.temp.name)
  resources=cls.base/'resources';resources.mkdir()
  (resources/'index.html').write_text('synthetic offline fixture')
  (resources/'native-preview.js').write_text('/* synthetic fixture */')
  cls.fixture=prepare.prepare(cls.base/'fixture',resources)
 @classmethod
 def tearDownClass(cls):cls.temp.cleanup()
 def setUp(self):
  self.temp_case=tempfile.TemporaryDirectory();self.addCleanup(self.temp_case.cleanup)
  self.root=Path(self.temp_case.name)/'app';shutil.copytree(self.fixture,self.root)
  self.project=self.root/'I-MortalWalletPreview.xcodeproj/project.pbxproj'
 def settings(self,platform):return check.release_settings(self.project.read_text(),platform)
 def test_both_platform_release_profiles(self):
  for platform in ('iOS','macOS'):
   self.assertEqual(self.settings(platform)['STRIP_SWIFT_SYMBOLS'],'YES')
  with contextlib.redirect_stdout(io.StringIO()):check.check(self.root)
 def test_each_required_setting_is_enforced_per_target(self):
  original=self.project.read_text()
  for platform in ('iOS','macOS'):
   for key,value in check.RELEASE_POLICY.items():
    with self.subTest(platform=platform,key=key):
     lines=original.splitlines()
     sdk='iphoneos' if platform=='iOS' else 'macosx'
     for i,line in enumerate(lines):
      if 'isa = XCBuildConfiguration; name = Release;' in line and f'SDKROOT = {sdk};' in line:
       import re
       lines[i]=re.sub(r'(?<![A-Z_])'+key+r' = [^;]+;',key+' = BROKEN;',line)
     with self.assertRaises(ValueError):check.release_settings('\n'.join(lines),platform)
 def test_duplicate_setting_rejected(self):
  text=self.project.read_text().replace('STRIP_SWIFT_SYMBOLS = YES;','STRIP_SWIFT_SYMBOLS = YES; STRIP_SWIFT_SYMBOLS = NO;')
  with self.assertRaises(ValueError):check.release_settings(text,'iOS')
 def test_unreferenced_good_configuration_does_not_mask_bad_release(self):
  text=self.project.read_text();line=next(v for v in text.splitlines() if 'name = Release;' in v and 'SDKROOT = iphoneos;' in v)
  extra=line.replace(line[:24],'FFFFFFFFFFFFFFFFFFFFFFFF')
  text=text.replace(line,line.replace('ENABLE_TESTABILITY = NO;','ENABLE_TESTABILITY = YES;'))+'\n'+extra
  with self.assertRaises(ValueError):check.release_settings(text,'iOS')
 def test_missing_target_rejected(self):
  with self.assertRaises(ValueError):check.release_settings(self.project.read_text().replace('I-MortalWalletPreview (iOS)','unexpected'),'iOS')
 def test_wrong_sdk_rejected(self):
  with self.assertRaises(ValueError):check.release_settings(self.project.read_text().replace('SDKROOT = iphoneos;','SDKROOT = macosx;'),'iOS')
 def test_missing_strip_setting_rejected(self):
  with self.assertRaises(ValueError):check.release_settings(self.project.read_text().replace('STRIP_SWIFT_SYMBOLS = YES;',''),'macOS')
 def test_macos_sandbox_setting_required(self):
  with self.assertRaises(ValueError):check.release_settings(self.project.read_text().replace('ENABLE_APP_SANDBOX = YES;','ENABLE_APP_SANDBOX = NO;'),'macOS')
 def run_optimized(self):
  return subprocess.run([sys.executable,'-O','-B',str(HERE/'check-apple-preview-distribution.py'),str(self.root)],capture_output=True,text=True,timeout=30)
 def test_optimized_python_valid_profile(self):self.assertEqual(self.run_optimized().returncode,0)
 def test_optimized_python_cannot_skip_hardening(self):
  self.project.write_text(self.project.read_text().replace('SWIFT_OPTIMIZATION_LEVEL = "-O";','SWIFT_OPTIMIZATION_LEVEL = "-Onone";'))
  self.assertNotEqual(self.run_optimized().returncode,0)
 def test_optimized_python_cannot_skip_sandbox(self):
  (self.root/'WalletPreview-macOS.entitlements').write_bytes(plistlib.dumps({'com.apple.security.app-sandbox':False}))
  self.assertNotEqual(self.run_optimized().returncode,0)
 def test_shared_swift_profile_matches_release_policy(self):
  text=(prepare.ROOT/'components/apple/ReleaseHardening.xcconfig').read_text()
  for key,value in check.RELEASE_POLICY.items():self.assertIn(key+' = '+value,text)

if __name__=='__main__':unittest.main()
