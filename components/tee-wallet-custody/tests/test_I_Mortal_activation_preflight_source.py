"""I_Mortal five-platform activation preflight SOURCE checks, no native execution."""
from pathlib import Path
import unittest,re
ROOT=Path(__file__).resolve().parents[3]
class ActivationPreflightSource(unittest.TestCase):
    def src(self,p):return (ROOT/p).read_text(encoding='utf-8')
    def test_windows_linux_bound_before_one_use_and_context(self):
        s=self.src('components/native-device-session/NativeSessionActivation.cs')
        self.assertRegex(s,r'IProtectedSessionActivationStore store,CancellationToken ct=default\)\s*\{\s*if\(payload.Length is <1 or >4096 \|\| signature.Length!=64\)\s*throw new CryptographicException\("Native activation denied or uncertain."\);\s*if\(Interlocked.Exchange')
    def test_android_bound_before_one_use_and_context(self):
        s=self.src('components/android/src/main/kotlin/com/imortal/auth/NativeSessionActivation.kt')
        self.assertRegex(s,r'fun accept\(payload: ByteArray,signature: ByteArray\): Verified \{\s*require\(payload.size in 1..4096 && signature.size==64\) \{ "Native session activation denied or uncertain" \}\s*check\(used.compareAndSet')
    def test_ios_macos_bound_before_lock_hash_or_context(self):
        s=self.src('components/apple/Sources/IMortalBiometricLogin/NativeSessionActivation.swift')
        self.assertRegex(s,r'func accept\(payload: Data, signature: Data\) throws -> Verified \{\s*guard \(1...4096\).contains\(payload.count\), signature.count == 64 else \{\s*throw DurableNativeSessionStore.Failure.unavailable\s*\}\s*lock.lock\(\)')
if __name__=='__main__':unittest.main(verbosity=2)
