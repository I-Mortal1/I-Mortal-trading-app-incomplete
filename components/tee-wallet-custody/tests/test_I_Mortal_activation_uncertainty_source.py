"""I_Mortal source-only activation uncertainty parity; no native DB execution."""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class ActivationUncertaintySource(unittest.TestCase):
    def src(self,p):return (ROOT/p).read_text(encoding='utf-8')
    def test_shared_ios_macos_attempted_promotion_poison_on_final_failure(self):
        s=self.src('components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift')
        start=s.index('    public func beginActivation(');end=s.index('    public func prepareLocalLogout()',start);s=s[start:end]
        self.assertIn('var attempted = false',s)
        self.assertRegex(s,r'guard try store.identity\(db\) == identity else \{ throw Failure.unavailable \}\s*attempted = true\s*try store.exec\(db, "UPDATE credential SET stage=')
        self.assertRegex(s,r'\} catch \{\s*if attempted \{ store.lock.lock\(\); store.poisoned = true; store.lock.unlock\(\) \}\s*throw Failure.unavailable')
    def test_android_attempted_write_failure_marks_store_uncertain(self):
        s=self.src('components/android/src/main/kotlin/com/imortal/auth/DurableNativeSessionStore.kt')
        start=s.index('    inner class ActivationOperation');end=s.index('    fun clearPending',start);s=s[start:end]
        self.assertIn('same(db,snapshot);attempted=true',s)
        self.assertIn('if(attempted)poisoned.set(true)',s)
    def test_windows_linux_shared_write_failure_marks_store_uncertain(self):
        s=self.src('components/native-session-storage/DurableNativeSessionStore.cs')
        run=s.split('private Task<bool> Run(',1)[1].split('private byte[] Encrypt(',1)[0]
        self.assertIn('if (writeAttempted || storageEntered) Interlocked.Exchange(ref poisoned, 1);',run)
        self.assertRegex(run,r'writeAttempted = true;[\s\S]*CommitChecked\(connection, transaction\);[\s\S]*if \(writeAttempted \|\| storageEntered\)')
        helper=s.split('private static void CommitChecked(',1)[1]
        self.assertLess(helper.index('VerifySchema(connection, transaction)'),helper.index('transaction.Commit()'))
    def test_apple_transaction_failure_fences_even_before_commit_attempt(self):
        source=self.src('components/apple/Sources/IMortalBiometricLogin/DurableNativeSessionStore.swift')
        transaction=source.split('private func transaction<T>',1)[1].split('private func generation(',1)[0]
        self.assertNotIn('var attempted',transaction)
        self.assertNotIn('if attempted',transaction)
        self.assertRegex(transaction,r'\} catch \{[\s\S]*poisoned = true\s*throw Failure.unavailable')
        self.assertLess(transaction.index('sqlite3_close(connection)'),transaction.index('return result'))
        sync=source.split('private static func syncAndCloseDescriptor',1)[1].split('private func transaction<T>',1)[0]
        self.assertIn('guard synced == 0, closed == 0 else',sync)
        self.assertLess(sync.index('Darwin.fsync(descriptor)'),sync.index('Darwin.close(descriptor)'))
        self.assertLess(transaction.index('try Self.syncAndCloseDescriptor(fd)'),transaction.index('return result'))
    def test_desktop_early_input_cancellation_precedes_storage_entry(self):
        source=self.src('components/native-session-storage/DurableNativeSessionStore.cs')
        run=source.split('private Task<bool> Run(',1)[1].split('private byte[] Encrypt(',1)[0]
        self.assertLess(run.index('ct.ThrowIfCancellationRequested(); Check();'),run.index('storageEntered = true;'))
        self.assertLess(run.index('storageEntered = true;'),run.index('using var connection = Connect();'))
        stage=source.split('internal Task StageAsync(',1)[1].split('private static void Empty(',1)[0]
        self.assertLess(stage.index('token.Length != 32'),stage.index('storageEntered = true;'))
        self.assertIn('if (attempted || storageEntered) Interlocked.Exchange(ref store.poisoned, 1);',stage)
    def test_desktop_inspect_logout_and_replacement_preparation_failures_fence(self):
        source=self.src('components/native-session-storage/DurableNativeSessionStore.cs')
        for message in ('Native store unavailable.','Native logout preparation unavailable.','Native replacement preparation unavailable.'):
            self.assertIn('catch { Interlocked.Exchange(ref poisoned, 1); throw new CryptographicException("'+message+'"); }',source)
    def test_desktop_replacement_read_and_cleanup_failures_fence(self):
        ack=self.src('components/native-session-storage/NativeReplacementAcknowledgement.cs')
        self.assertIn('if (attempted || storageEntered) Interlocked.Exchange(ref store.poisoned,1);',ack)
        complete=ack.split('internal NativeSessionDeliveryReceipt Complete(',1)[1]
        self.assertLess(complete.index('storageEntered=true;'),complete.index('using (var c=store.Connect())'))
        activation=self.src('components/native-session-storage/NativeReplacementActivation.cs')
        self.assertIn('catch{Interlocked.Exchange(ref store.poisoned,1);verifier?.Dispose();decoded?.Dispose();throw;}',activation)
        self.assertIn('if(attempted || storageEntered)Interlocked.Exchange(ref poisoned,1);',activation)
        self.assertIn('catch{if(storageEntered)Interlocked.Exchange(ref store.poisoned,1);Dispose();',activation)
        self.assertIn('catch{if(attempted || storageEntered)Interlocked.Exchange(ref store.poisoned,1);',activation)
    def test_android_fences_all_resource_failure_and_publishes_only_after_close(self):
        source=self.src('components/android/src/main/kotlin/com/imortal/auth/NativeStoreTransactionGuard.kt')
        self.assertRegex(source,r'catch \(failure: Throwable\) \{[\s\S]*unavailable = true\s*throw failure')
        closed=source.split('fun <R: AutoCloseable, T> runClosedResource(',1)[1]
        self.assertLess(closed.index('open().use { operation(it) }'),closed.index('afterClose()'))
        self.assertLess(closed.index('afterClose()'),closed.index('\n        result'))
if __name__=='__main__':unittest.main(verbosity=2)
