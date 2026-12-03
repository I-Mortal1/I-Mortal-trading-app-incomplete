"""I_Mortal native source checks only, not syscall/device execution."""
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
    def source(self,path):return (ROOT/path).read_text()
    def apple(self):return self.source('components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift')
    def test_apple_close_attempted_once_before_joint_result_check(self):
        helper=self.apple().split('private static func syncAndCloseDescriptor(',1)[1].split('private func transaction',1)[0]
        self.assertEqual(helper.count('Darwin.fsync(descriptor)'),1)
        self.assertEqual(helper.count('Darwin.close(descriptor)'),1)
        self.assertLess(helper.index('Darwin.fsync(descriptor)'),helper.index('Darwin.close(descriptor)'))
        self.assertLess(helper.index('Darwin.close(descriptor)'),helper.index('guard synced == 0, closed == 0'))
        self.assertNotIn('defer',helper)
    def test_all_apple_sync_completion_sites_use_guarded_helper(self):
        source=self.apple()
        self.assertEqual(source.count('try Self.syncAndCloseDescriptor('),3)
        self.assertEqual(source.count('fsync('),1)
        self.assertNotIn('let synced = fsync(fd); close(fd)',source)
    def test_android_file_and_directory_close_in_finally(self):
        source=self.source('components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt')
        self.assertIn('try { Os.fsync(descriptor) } finally { Os.close(descriptor) }',source)
        self.assertIn('Os.fsync(fd) } finally { Os.close(fd) }',source)
    def test_desktop_flush_is_inside_disposal_scope(self):
        source=self.source('components/native-session-storage/DurableNativeSessionStore.cs')
        self.assertIn('using (var file = new FileStream(store.path, options)) file.Flush(true);',source)
        self.assertIn('Native store creation failed or uncertain; do not reset or retry.',source)
if __name__=='__main__':unittest.main()
