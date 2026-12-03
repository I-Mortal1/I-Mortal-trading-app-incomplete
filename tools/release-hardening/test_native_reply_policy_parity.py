"""Source contract drift checks supplement, never replace, native execution."""
from pathlib import Path
import re
import json
import unittest

ROOT = Path(__file__).resolve().parents[2]

class NativeReplyPolicyContractTests(unittest.TestCase):
    def test_provider_suffix_pattern_is_identical_and_used_on_all_platforms(self):
        vectors=json.loads((ROOT/'components/local-trading-agent/tests/native-reply-field-vectors.json').read_text(encoding='utf-8'))
        for name,marker in [
            ('components/local-trading-agent/src/public-native-reply.mjs','secretReplySuffix.test(normalized)'),
            ('components/linux-device-host/host.py','_SECRET_REPLY_SUFFIX.search(normalized)'),
            ('components/windows-device-host/NativeWorker.cs','SecretSuffix.IsMatch(normalized)'),
            ('components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt','secretSuffix.containsMatchIn(normalized)'),
            ('components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift','secretSuffix.firstMatch(in: normalized'),
        ]:
            with self.subTest(source=name):
                text=(ROOT/name).read_text(encoding='utf-8');self.assertIn(vectors['secretSuffix'],text);self.assertIn(marker,text)
    def test_deny_field_contract_is_consistent_in_all_platform_sources(self):
        sources = [
            ('components/local-trading-agent/src/public-native-reply.mjs', 'const secretReplyFields=new Set([', ']);'),
            ('components/linux-device-host/host.py', '_SECRET_REPLY_FIELDS = frozenset((', '))'),
            ('components/windows-device-host/NativeWorker.cs', 'HashSet<string> SecretFields = new(StringComparer.Ordinal) {', '};'),
            ('components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt', 'private val secretFields = setOf(', ')'),
            ('components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift', 'private static let secretFields: Set<String> = [', ']'),
        ]
        vectors=json.loads((ROOT/'components/local-trading-agent/tests/native-reply-field-vectors.json').read_text(encoding='utf-8'))
        expected=set(vectors['secretFields'])
        self.assertTrue({'apikey','encryptedprivatekey','taskkeyshare','thresholdshare'} <= expected)
        self.assertTrue(all(term in vectors['secretSuffix'] for term in ('policy','policies','policycontent','policydecisiontrace')))
        for path, start, end in sources:
            with self.subTest(platform_source=path):
                text=(ROOT/path).read_text(encoding='utf-8').split(start,1)[1].split(end,1)[0]
                fields=set(re.findall(r'[\'"]([a-z]+)[\'"]',text))
                self.assertEqual(fields,expected)

    def test_every_native_bridge_invokes_reply_validation(self):
        for path, marker in [
            ('components/local-trading-agent/src/native-bridge.mjs', 'publicTradingReply(reply,'),
            ('components/local-trading-agent/src/native-worker.mjs', 'publicReply(response)'),
            ('components/windows-device-host/NativeWorker.cs', 'NativeReplyPolicy.RequirePublic(reply.RootElement);'),
            ('components/linux-device-host/host.py', 'require_public_reply(response)'),
            ('components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt', 'NativeReplyPolicy.parse(response)'),
            ('components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift', 'NativeReplyPolicy.allows(reply)'),
        ]:
            with self.subTest(platform_source=path):self.assertIn(marker,(ROOT/path).read_text(encoding='utf-8'))

    def test_trading_wrapper_checks_public_snapshot_before_envelope(self):
        source=(ROOT/'components/local-trading-agent/src/public-native-reply.mjs').read_text(encoding='utf-8')
        self.assertLess(source.index('const snapshot=snapshotPublicReply(value,'),source.index('tradingReplyEnvelope(snapshot,'))
        self.assertEqual((ROOT/'components/local-trading-agent/tests/native-reply-field-vectors.json').read_bytes(),
                         (ROOT/'components/apple/Tests/IMortalBiometricLoginTests/Fixtures/native-reply-field-vectors.json').read_bytes())

if __name__ == '__main__':unittest.main()
