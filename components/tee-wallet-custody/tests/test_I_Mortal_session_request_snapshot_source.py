"""I_Mortal native request ownership SOURCE checks only; no key generation."""
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[3]
class SessionRequestSnapshotSource(unittest.TestCase):
    def src(self,p):return (ROOT/p).read_text(encoding='utf-8')
    def test_windows_linux_verified_request_owns_inputs_and_copies_outputs(self):
        s=self.src('components/native-device-session/VerifiedDeviceSessionRequest.cs')
        for text in ['publicKeyBytes=publicKey.ToArray()','messageBytes=message.ToArray()','private readonly byte[] publicKeyBytes, messageBytes;','internal byte[] PublicKey=>publicKeyBytes.ToArray()','internal byte[] Message=>messageBytes.ToArray()','GetPublicKeySpki()=>publicKeyBytes.ToArray()','GetMessage()=>messageBytes.ToArray()']:self.assertIn(text,s)
        self.assertNotIn('PublicKey=publicKey;',s);self.assertNotIn('Message=message;',s)
    def test_android_captured_subject_before_callbacks_and_key_generation(self):
        s=self.src('components/android/src/main/kotlin/com/imortal/auth/RecipientProofState.kt');s=s[s.index('        fun create(subject:'):]
        self.assertLess(s.index('val capturedSubject = subject.toMap()'),s.index('val now = seconds()'))
        self.assertLess(s.index('val capturedSubject = subject.toMap()'),s.index('KeyPairGenerator.getInstance'))
        self.assertIn('capturedSubject.keys == names.toSet()',s)
        self.assertIn('${capturedSubject.getValue(it)}',s)
        self.assertIn('RecipientProofState(pair,request,fingerprint,capturedSubject,expiry',s)
        self.assertNotIn('${subject.getValue(it)}',s)
    def test_ios_macos_request_has_value_semantic_storage(self):
        s=self.src('components/apple/Sources/IMortalBiometricLogin/NativeSessionRecipient.swift')
        self.assertIn('private let request: Data',s)
        self.assertNotIn('private var request:',s)
        self.assertIn('public func requestBytes() throws -> Data',s)
if __name__=='__main__':unittest.main(verbosity=2)
