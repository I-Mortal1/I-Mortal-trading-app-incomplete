"""Five-client source-contract regressions; not native runtime/device acceptance."""
from pathlib import Path
import json
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
POLICIES = {
    'windows': 'components/local-trading-agent/src/native-signing-route-policy.mjs',
    'linux': 'components/local-trading-agent/src/native-signing-route-policy.mjs',
    'android': 'components/android/web-host/src/main/kotlin/com/imortal/auth/NativeSigningRoutePolicy.kt',
    'ios': 'components/apple/Sources/IMortalBiometricLogin/NativeSigningRoutePolicy.swift',
    'macos': 'components/apple/Sources/IMortalBiometricLogin/NativeSigningRoutePolicy.swift',
}
METHODS = {'chat-transaction-prepare', 'chat-transaction-execute', 'agent-start', 'chat-agent-start'}

class SigningContractTests(unittest.TestCase):
    def text(self, path):
        return (ROOT/path).read_text(encoding='utf-8')

    def test_all_five_platform_routes_cover_exact_protected_methods(self):
        self.assertEqual(set(POLICIES), {'windows','linux','android','ios','macos'})
        for platform,path in POLICIES.items():
            with self.subTest(platform=platform):
                source=self.text(path)
                if path.endswith('.mjs'): route=source.split('export const nativeSigningRoute',1)[0]
                elif path.endswith('.kt'): route=source.split('fun route(',1)[1].split('fun allows(',1)[0]
                else: route=source.split('func route(',1)[1].split('func allows(',1)[0]
                self.assertEqual(set(re.findall(r'[\'\"]([a-z]+(?:-[a-z]+)+)[\'\"]',route))-{'manual-tee-hsm','agent-1claw-tee'},METHODS)
                self.assertIn('manual-tee-hsm',source)
                self.assertIn('agent-1claw-tee',source)

    def test_manual_and_agent_route_assignments_cannot_be_swapped(self):
        expected={'chat-transaction-prepare':'manual','chat-transaction-execute':'manual','agent-start':'agent','chat-agent-start':'agent'}
        for platform,path in POLICIES.items():
            with self.subTest(platform=platform):
                source=self.text(path); actual={}
                if path.endswith('.mjs'):
                    route_table=source.split('const routes=new Map([',1)[1].split(']);',1)[0]
                    for method,route in re.findall(r"\['([^']+)','([^']+)'\]",route_table):
                        actual[method]={'manual-tee-hsm':'manual','agent-1claw-tee':'agent'}[route]
                elif path.endswith('.kt'):
                    section=source.split('fun route(',1)[1].split('fun allows(',1)[0]
                    for methods,route in re.findall(r'([^\n]+)-> NativeSigningRoute\.(MANUAL_GATEWAY|AGENT_ONECLAW)',section):
                        for method in re.findall(r'"([a-z-]+)"',methods):actual[method]='manual' if route=='MANUAL_GATEWAY' else 'agent'
                else:
                    section=source.split('func route(',1)[1].split('func allows(',1)[0]
                    for methods,route in re.findall(r'case ([^\n]+): return \.(manualGateway|agentOneClaw)',section):
                        for method in re.findall(r'"([a-z-]+)"',methods):actual[method]='manual' if route=='manualGateway' else 'agent'
                self.assertEqual(actual,expected)

    def test_action_and_intent_field_allowlists_match_on_all_five(self):
        expected={'action','network','asset','amount','recipient','outputAsset','exchangeId'}
        for platform,path in POLICIES.items():
            with self.subTest(platform=platform):
                source=self.text(path)
                groups=[set(re.findall(r'[\'\"]([A-Za-z]+)[\'\"]',group)) for group in re.findall(r'\[([^\[\]]+)\]|setOf\(([^()]*)\)',source) for group in group if group]
                self.assertIn({'swap','sell','send','buy'},groups)
                self.assertIn(expected,groups)

    def test_mobile_signing_requires_typed_backend_before_dispatch(self):
        android=self.text('components/android/web-host/src/main/kotlin/com/imortal/auth/NativeTradingWebView.kt')
        for platform in ('ios','macos'):
            with self.subTest(platform=platform):
                apple=self.text('components/apple/Sources/IMortalBiometricLogin/NativeTradingWebView.swift')
                self.assertLess(apple.index('NativeSigningRoutePolicy.allows('),apple.index('signingBackend.handleSigning('))
                self.assertLess(apple.index('guard signingRoute == nil || backend is NativeSigningBackend'),apple.index('signingBackend.handleSigning('))
                self.assertIn('route: signingRoute',apple)
        self.assertIn('target as? NativeSigningBackend ?: throw',android)
        self.assertIn('signing.handleSigning(raw, source, route, cancellation, complete)',android)
        self.assertIn('NativeSigningRoutePolicy.route(method) != null && backend !is NativeSigningBackend',android)

    def test_desktop_guard_precedes_every_service_dispatch(self):
        source=self.text('components/local-trading-agent/src/native-bridge.mjs')
        self.assertLess(source.index('allowsNativeSigningRequest(message.method,message.payload)'),source.index('await service.'))
        for platform in ('windows','linux'):
            with self.subTest(platform=platform):
                self.assertEqual(POLICIES[platform], 'components/local-trading-agent/src/native-signing-route-policy.mjs')

    def test_apple_fixture_matches_shared_vectors_exactly(self):
        shared=ROOT/'components/local-trading-agent/tests/signing-route-vectors.json'
        apple=ROOT/'components/apple/Tests/IMortalBiometricLoginTests/Fixtures/signing-route-vectors.json'
        self.assertEqual(shared.read_bytes(),apple.read_bytes())
        rows=json.loads(shared.read_bytes())['cases']
        self.assertEqual({r['method'] for r in rows if r['route'] is not None},METHODS)
        self.assertTrue(any(not r['allowed'] for r in rows))

if __name__=='__main__': unittest.main()
