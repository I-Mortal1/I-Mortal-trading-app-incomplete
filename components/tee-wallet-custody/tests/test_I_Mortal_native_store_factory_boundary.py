"""I_Mortal five-platform factory publication SOURCE checks, not native tests."""
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
 def source(self,path):return (ROOT/path).read_text(encoding='utf-8')
 def desktop(self):return self.source('components/native-session-storage/DurableNativeSessionStore.cs')
 def apple(self):return self.source('components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift')
 def android(self):return self.source('components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt')
 def test_desktop_factory_validates_after_resource_scope_before_publication(self):
  factory=self.desktop().split('public static DurableNativeSessionStore CreateForAuthorizedEnrollment(',1)[1].split('public static DurableNativeSessionStore OpenExisting(',1)[0]
  self.assertIn('using (var connection = store.Connect(false))',factory)
  self.assertIn('using (var transaction = connection.BeginTransaction(deferred: false))',factory)
  self.assertIn('completedAt = record.Updated;\n            }\n            store.CheckAfterClose(completedAt);',factory)
  self.assertLess(factory.index('store.CheckAfterClose(completedAt)'),factory.index('return store;'))
  self.assertIn('Interlocked.Exchange(ref store.poisoned, 1)',factory)
 def test_desktop_inspection_does_not_publish_before_cleanup_and_context_check(self):
  inspect=self.desktop().split('public NativeCredentialStatus Inspect()',1)[1].split('public Task<bool> StagePendingAsync(',1)[0]
  self.assertIn('using (var record = Load(connection, transaction))',inspect)
  self.assertIn('}\n            CheckAfterClose(completedAt);\n            return status;',inspect)
  self.assertIn('catch { Interlocked.Exchange(ref poisoned, 1);',inspect)
 def test_desktop_final_check_revalidates_metadata_context_and_time(self):
  check=self.desktop().split('private void CheckAfterClose(',1)[1].split('private long Now()',1)[0]
  for token in ('PrivateNativeStoragePath.ValidateDirectory(', 'PrivateNativeStoragePath.ValidateFile(path);','Check();','Now() < lastUpdated'):
   self.assertIn(token,check)
  self.assertNotIn('poisoned, 0',check)
 def test_apple_factory_rechecks_after_parent_sync_before_return(self):
  factory=self.apple().split('public static func createForAuthorizedEnrollment(directory: URL, profileDigest:',1)[1].split('public static func openExisting(directory: URL, profileDigest:',1)[0]
  self.assertIn('guard parentSynced == 0 else { throw Failure.unavailable }\n        try store.validate(); try store.validateSidecars()\n        return store',factory)
 def test_android_factory_keeps_post_close_inspection_before_return(self):
  factory=self.android().split('fun createForAuthorizedEnrollment(',1)[1].split('fun openExisting(',1)[0]
  self.assertIn('syncDirectory(dir);syncDirectory(dir.parentFile!!)\n            store.inspectStage();return store',factory)
  guard=self.source('components/android/src/main/kotlin/com/imortal/auth/NativeStoreTransactionGuard.kt')
  self.assertIn('val result = open().use { operation(it) }\n        afterClose()\n        result',guard)
 def test_all_existing_store_factories_inspect_without_reset(self):
  desktop=self.desktop().split('public static DurableNativeSessionStore OpenExisting(',1)[1].split('internal void RequireMatchingProfile(',1)[0]
  apple=self.apple().split('public static func openExisting(directory: URL, profileDigest:',1)[1].split('private func validate()',1)[0]
  android=self.android().split('fun openExisting(',1)[1]
  self.assertIn('_ = store.Inspect(); return store;',desktop)
  self.assertIn('try store.transaction { _ = try store.identity($0) }; return store',apple)
  self.assertIn('.also { it.inspectStage() }',android)
  for source in (desktop,apple,android):
   for forbidden in ('CREATE TABLE','DELETE FROM','DROP TABLE','File.Delete','deleteDatabase','poisoned = false'):
    self.assertNotIn(forbidden,source)
if __name__=='__main__':unittest.main()
