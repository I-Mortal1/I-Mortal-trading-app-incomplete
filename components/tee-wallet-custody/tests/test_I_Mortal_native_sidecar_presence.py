"""I_Mortal five-platform sidecar SOURCE checks; not native app acceptance."""
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
 def source(self,path):return (ROOT/path).read_text()
 def desktop(self):return self.source('components/native-session-storage/PrivateNativeStoragePath.cs')
 def optional(self):return self.desktop().split('private static bool OptionalFilePresent(',1)[1].split('internal static void ValidateOpenedFile(',1)[0]
 def test_desktop_no_exists_error_suppression(self):
  source=self.desktop()
  self.assertNotIn('Path.Exists(',source)
  self.assertIn('if (OptionalFilePresent(path + suffix))',source)
 def test_only_explicit_missing_is_absence_with_parent_recheck(self):
  source=self.optional()
  self.assertIn('if (error != 2) throw new CryptographicException(',source)
  self.assertLess(source.index('ValidateDirectory(Path.GetDirectoryName(path)!)'),source.index('return false;'))
 def test_linux_no_follow_metadata_and_errno_capture(self):
  source=self.optional()
  self.assertIn('statx(-100, path, 0x100, 0x7ff, out _)',source)
  self.assertIn('error = Marshal.GetLastPInvokeError();',source)
 def test_windows_metadata_only_open_no_follow_and_error_capture(self):
  source=self.optional()
  self.assertIn('OpenWindowsMetadata(path, 0, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)',source)
  branch=source.split('else if (OperatingSystem.IsWindows())',1)[1]
  self.assertLess(branch.index('Marshal.GetLastPInvokeError()'),branch.index('if (!handle.IsInvalid)'))
 def test_present_sidecars_keep_complete_validation(self):
  self.assertIn('{ NoLinks(path + suffix); ValidateOne(path + suffix, false); }',self.desktop())
 def test_apple_missing_leaf_rechecks_directory_without_profile_callback(self):
  source=self.source('components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift')
  self.assertIn('guard errno == ENOENT else { throw Failure.unavailable }\n                try validateDirectoryMetadata()\n                continue',source)
  helper=source.split('private func validateDirectoryMetadata()',1)[1].split('private func validateSidecars()',1)[0]
  for token in ('lstat(directory.path','mode_t(S_IFDIR)','info.st_uid==geteuid()','info.st_mode & 0o077==0'):
   self.assertIn(token,helper)
  self.assertNotIn('currentContext()',helper)
 def test_android_missing_leaf_rechecks_directory_without_recursion(self):
  source=self.source('components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt')
  self.assertIn('if(failure.errno==OsConstants.ENOENT) { checkDirectoryMetadata();continue } else throw failure',source)
  helper=source.split('private fun checkDirectoryMetadata()',1)[1].split('private fun checkPath()',1)[0]
  self.assertIn('Os.lstat(directory.path)',helper)
  self.assertIn('OsConstants.S_ISDIR(dir.st_mode)',helper)
  self.assertIn('dir.st_mode and 63==0',helper)
  self.assertNotIn('checkPath()',helper)
 def test_no_new_public_file_operation_ports(self):
  self.assertIn('private static bool OptionalFilePresent(',self.desktop())
  self.assertNotIn('File.ReadAll',self.optional())
  self.assertNotIn('File.WriteAll',self.optional())
if __name__=='__main__':unittest.main()
