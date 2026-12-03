"""I_Mortal enrollment action-boundary source checks, not revocation runtime proof."""
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
    def source(self,path):return (ROOT/path).read_text()
    def test_windows_linux_rechecks_after_metadata_before_creation(self):
        source=self.source('components/native-session-storage/DurableNativeSessionStore.cs')
        create=source.split('public static DurableNativeSessionStore CreateForAuthorizedEnrollment(',1)[1].split('public static DurableNativeSessionStore OpenExisting(',1)[0]
        boundary=create.split('RequireNoEnrollmentSidecars(store.path);',1)[1].split('new FileStream(store.path, options)',1)[0]
        self.assertIn('store.Check();',boundary)
        self.assertLess(create.index('store.CheckAfterClose(completedAt)'),create.index('return store;'))
    def test_android_rechecks_after_metadata_before_creation(self):
        source=self.source('components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt')
        create=source.split('fun createForAuthorizedEnrollment(',1)[1].split('fun openExisting(',1)[0]
        boundary=create.split('store.requireNoEnrollmentSidecars()',1)[1].split('val descriptor=Os.open(',1)[0]
        self.assertIn('profile.check()',boundary)
        self.assertIn('store.inspectStage();return store',create)
    def test_ios_macos_rechecks_after_metadata_before_creation(self):
        source=self.source('components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift')
        create=source.split('/// Creates a fresh directory and database only.',1)[1].split('public static func openExisting(',1)[0]
        boundary=create.split('try store.requireNoEnrollmentSidecars()',1)[1].split('let fd = open(',1)[0]
        self.assertIn('try store.activationProfile?.check()',boundary)
        self.assertIn('guard store.currentContext() else { throw Failure.unavailable }',boundary)
        self.assertLess(create.index('try store.validate(); try store.validateSidecars()'),create.index('return store'))
if __name__=='__main__':unittest.main()
