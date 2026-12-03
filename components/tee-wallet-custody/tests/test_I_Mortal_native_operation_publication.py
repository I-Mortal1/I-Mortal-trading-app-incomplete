"""I_Mortal closed-resource publication SOURCE checks; no native execution."""
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[3]
class Tests(unittest.TestCase):
 def source(self,name):return (ROOT/'components/native-session-storage'/name).read_text()
 def main(self):return self.source('DurableNativeSessionStore.cs')
 def test_ordinary_changed_and_unchanged_results_follow_closed_scope(self):
  source=self.main().split('private Task<bool> Run(',1)[1].split('private byte[] Encrypt(',1)[0]
  self.assertIn('Task<bool> ExecuteClosedTransition()',source)
  self.assertIn('if (!change(record)) { completedAt = record.Updated; return Task.FromResult(false); }',source)
  self.assertIn('var result = ExecuteClosedTransition();\n            CheckAfterClose(completedAt);\n            ct.ThrowIfCancellationRequested();\n            return result;',source)
  self.assertIn('using var record = Load(connection, transaction);',source)
 def test_staging_result_rechecks_after_candidate_and_database_cleanup(self):
  source=self.main().split('internal Task StageAsync(',1)[1].split('private static void Empty(',1)[0]
  self.assertIn('Task ExecuteClosedStaging()',source)
  self.assertIn('completedAt = Math.Max(active.Updated, candidate.Updated);',source)
  self.assertIn('var result = ExecuteClosedStaging();\n                store.CheckAfterClose(completedAt);\n                CheckOpen(); ct.ThrowIfCancellationRequested();\n                return result;',source)
  self.assertIn('using var candidate = new NativeStoredRecord',source)
 def test_logout_and_replacement_handles_follow_closed_read_scope(self):
  source=self.main()
  for method in ('ReadClosedLogout','ReadClosedReplacement'):
   self.assertIn('var result = '+method+'();\n            CheckAfterClose(completedAt);\n            return result;',source)
 def test_acknowledgement_result_and_receipt_have_post_close_checks(self):
  source=self.source('NativeReplacementAcknowledgement.cs')
  self.assertIn('var result = PrepareClosedAcknowledgement();\n            CheckAfterClose(completedAt);\n            return result;',source)
  self.assertIn('store.CheckAfterClose(candidate.Updated);\n                        ct.ThrowIfCancellationRequested(); Window();\n                        return new(candidate.Request!',source)
 def test_failed_activation_preparation_disposes_unreturned_private_candidate(self):
  source=self.source('NativeReplacementActivation.cs')
  preparation=source.split('private ReplacementActivationOperation PrepareReplacementActivationAttempt(',1)[1].split('internal sealed class ReplacementActivationOperation',1)[0]
  self.assertIn('ReplacementActivationOperation? prepared = null;',preparation)
  self.assertIn('prepared = new(this,',preparation)
  self.assertIn('var result = PrepareClosedActivation();\n            CheckAfterClose(completedAt);\n            return result;',preparation)
  self.assertIn('prepared?.Dispose();',preparation.split('catch',1)[1])
 def test_activation_constructor_request_and_promotion_recheck_after_close(self):
  source=self.source('NativeReplacementActivation.cs')
  self.assertIn('store.CheckAfterClose(decoded.Updated);\n                candidate=decoded;',source)
  self.assertIn('store.CheckAfterClose(completedAt);\n                var bytes=verifier.GetRequestBytes();Window();return bytes;',source)
  self.assertIn('var result = ExecuteClosedPromotion();\n                store.CheckAfterClose(completedAt);\n                Window();ct.ThrowIfCancellationRequested();store.profile.Verify(candidate,store.Now(),true);\n                return result;',source)
 def test_other_three_targets_keep_closed_resource_publication(self):
  apple=(ROOT/'components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift').read_text()
  transaction=apple.split('private func transaction<T>',1)[1].split('private func generation(',1)[0]
  self.assertLess(transaction.index('sqlite3_close(connection)'),transaction.index('return result'))
  self.assertIn('try validate(); try validateSidecars(); return result',transaction)
  android=(ROOT/'components/android/src/main/kotlin/com/imortal/auth/NativeStoreTransactionGuard.kt').read_text()
  self.assertIn('val result = open().use { operation(it) }\n        afterClose()\n        result',android)
if __name__=='__main__':unittest.main()
