import hashlib
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
import zipfile


_spec = importlib.util.spec_from_file_location('project_outputs', Path(__file__).with_name('project_outputs.py'))
outputs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(outputs)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class BrokerDependencyTests(unittest.TestCase):
    preflight_files = ('src/swap-preflight.mjs', 'src/session-swap-preflight.mjs',
                       'src/I_Mortal-evm-history-wire.mjs', 'src/pinned-gateway.mjs')

    def setUp(self):
        self.root = Path(__file__).resolve().parents[2]
        self.agent_root = Path('/synthetic-broker')
        self.pins = json.loads((self.root / outputs.BROKER_DEPENDENCY_PINS).read_bytes())
        self.generated = {
            'src/session-swap-preflight.mjs': b"import{x}from'./dependencies/dex-session-deployment.mjs';"
                b"import{snapshotWireRecord}from'./I_Mortal-evm-history-wire.mjs';"
                b"import{pinGateway}from'./pinned-gateway.mjs';",
            'src/swap-preflight.mjs': b"import{snapshotWireRecord}from'./I_Mortal-evm-history-wire.mjs';"
                b"import{pinGateway}from'./pinned-gateway.mjs';",
            'src/I_Mortal-evm-history-wire.mjs': b'export const snapshotWireRecord=x=>x;',
            'src/pinned-gateway.mjs': b'export const pinGateway=x=>x;',
            'src/official-cli-market.mjs': b'import p from "./dependencies/tool-pins.json" with {type:"json"};',
            'src/dependencies/dex-session-deployment.mjs':
                b'import{x}from"./dex-session.mjs";import{y}from"./eravm-code-review.mjs";',
            'src/dependencies/dex-session.mjs': b'export const x=1;',
            'src/dependencies/eravm-code-review.mjs': b'export const y=2;',
            'src/dependencies/tool-pins.json':
                (self.root / 'components/exchange-cli-tools/tool-pins.json').read_bytes(),
        }
        self.report = {
            'files': {name: digest(raw) for name, raw in self.generated.items()},
            'sources': {'src/dependencies/' + name: expected for name, expected in self.pins.items()},
        }
        source_root = self.root / 'components/local-trading-agent'
        self.report['sources'].update({
            name: digest((source_root / name).read_bytes()) for name in self.preflight_files
        })

    def verify(self):
        outputs.verify_broker_dependencies(
            self.root, self.agent_root, self.report,
            lambda root, name, limit: (root / name).read_bytes(),
            lambda path: self.generated[path.relative_to(self.agent_root).as_posix()],
        )

    def test_exact_pins_and_local_imports(self):
        self.verify()

    def test_missing_or_extra_members_fail(self):
        self.report['files']['src/dependencies/extra.mjs'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'BROKER_DEPENDENCY_ROSTER_REQUIRED'):
            self.verify()
        del self.report['files']['src/dependencies/extra.mjs']
        del self.report['files']['src/dependencies/eravm-code-review.mjs']
        with self.assertRaisesRegex(ValueError, 'BROKER_DEPENDENCY_ROSTER_REQUIRED'):
            self.verify()

    def test_source_and_data_substitution_fail(self):
        member = 'src/dependencies/tool-pins.json'
        original = self.report['sources'][member]
        self.report['sources'][member] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'BROKER_DEPENDENCY_SOURCE_MISMATCH'):
            self.verify()
        self.report['sources'][member] = original
        self.report['files'][member] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'BROKER_DEPENDENCY_DATA_MISMATCH'):
            self.verify()

    def test_stale_original_and_missing_transitive_imports_fail(self):
        for path, target in (
            ('src/session-swap-preflight.mjs', b'../../wallet-contracts/custody/dex-session-deployment.mjs'),
            ('src/dependencies/dex-session-deployment.mjs', b'./dex-session.mjs'),
        ):
            with self.subTest(path=path):
                original = self.generated[path]
                self.generated[path] = b'import{x}from"' + target + b'";'
                self.report['files'][path] = digest(self.generated[path])
                with self.assertRaisesRegex(ValueError, 'BROKER_DEPENDENCY_IMPORT_MISMATCH'):
                    self.verify()
                self.generated[path] = original
                self.report['files'][path] = digest(original)

    def test_changed_generated_bytes_fail(self):
        self.generated['src/official-cli-market.mjs'] += b'\n'
        with self.assertRaisesRegex(ValueError, 'GENERATED_FILE_HASH_MISMATCH'):
            self.verify()

    def test_relocated_cli_dependency_in_comment_does_not_count(self):
        path = 'src/official-cli-market.mjs'
        self.generated[path] = b'/* import p from "./dependencies/tool-pins.json" with {type:"json"}; */'
        self.report['files'][path] = digest(self.generated[path])
        with self.assertRaisesRegex(ValueError, 'BROKER_DEPENDENCY_IMPORT_MISMATCH'):
            self.verify()

    def test_preflight_dependencies_must_be_present(self):
        for name in ('src/swap-preflight.mjs', 'src/I_Mortal-evm-history-wire.mjs', 'src/pinned-gateway.mjs'):
            with self.subTest(name=name):
                original = self.report['files'].pop(name)
                try:
                    with self.assertRaisesRegex(ValueError, 'BROKER_PREFLIGHT_DEPENDENCY_REQUIRED'):
                        self.verify()
                finally:
                    self.report['files'][name] = original

    def test_preflight_source_pins_must_match_current_source(self):
        name = 'src/swap-preflight.mjs'
        self.report['sources'][name] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'BROKER_PREFLIGHT_SOURCE_MISMATCH'):
            self.verify()

    def test_preflight_imports_must_target_the_local_validators(self):
        for name, imported in (('src/swap-preflight.mjs', b'pinned-gateway.mjs'),
                               ('src/session-swap-preflight.mjs', b'I_Mortal-evm-history-wire.mjs')):
            with self.subTest(name=name):
                original = self.generated[name]
                self.generated[name] = original.replace(b'./' + imported, b'./old/' + imported)
                self.report['files'][name] = digest(self.generated[name])
                try:
                    with self.assertRaisesRegex(ValueError, 'BROKER_PREFLIGHT_IMPORT_MISMATCH'):
                        self.verify()
                finally:
                    self.generated[name] = original
                    self.report['files'][name] = digest(original)


class BrokerWebrootDependencyTests(unittest.TestCase):
    def setUp(self):
        self.broker=Path('/fixture/components/local-trading-agent')
        self.web=Path('/fixture/components/account-authentication-host/wwwroot')
        self.files={}
        self.agent_hashes={}
        self.web_hashes={}
        for base,hashes,imports,prefix in (
            (self.broker,self.agent_hashes,outputs.BROKER_WEBROOT_IMPORTS,
             '../../account-authentication-host/wwwroot/'),
            (self.web,self.web_hashes,outputs.BROKER_WEBROOT_TRANSITIVE_IMPORTS,'./'),
        ):
            for name,targets in imports.items():
                for target in targets:
                    self.web_hashes.setdefault(target,digest(b'export const x=1;'))
                raw=''.join(f'import{{x as x{i}}}from"{prefix}{target}";' for i,target in enumerate(targets)).encode()
                self.files[base/name]=raw
                hashes[name]=digest(raw)

    def verify(self):
        outputs.verify_broker_webroot_dependencies(
            self.broker,self.web,self.agent_hashes,self.web_hashes,self.files.__getitem__,
        )

    def test_paired_inventories_preserve_reviewed_paths(self):
        self.assertEqual(len(self.web_hashes),9)
        self.verify()

    def test_missing_direct_or_transitive_member_is_denied(self):
        for name in ('signing-jit-gate.mjs','trade-expiry.mjs'):
            with self.subTest(name=name):
                previous=self.web_hashes.pop(name)
                with self.assertRaisesRegex(ValueError,'BROKER_WEBROOT_DEPENDENCY_REQUIRED'):
                    self.verify()
                self.web_hashes[name]=previous

    def test_relocated_import_is_denied_even_with_matching_hash(self):
        name='src/I_Mortal-transaction-record.mjs'
        raw=self.files[self.broker/name].replace(b'../../account-authentication-host/wwwroot/',b'./')
        self.files[self.broker/name]=raw
        self.agent_hashes[name]=digest(raw)
        with self.assertRaisesRegex(ValueError,'BROKER_WEBROOT_IMPORT_MISMATCH'):
            self.verify()

    def test_transformed_importer_drift_is_denied(self):
        self.files[self.web/'bankr-chat-intents.mjs']+=b'\n'
        with self.assertRaisesRegex(ValueError,'GENERATED_FILE_HASH_MISMATCH'):
            self.verify()

    def test_broker_shared_import_in_line_comment_does_not_count(self):
        name = 'src/I_Mortal-transaction-record.mjs'
        raw = b'// ' + self.files[self.broker/name]
        self.files[self.broker/name] = raw
        self.agent_hashes[name] = digest(raw)
        with self.assertRaisesRegex(ValueError, 'BROKER_WEBROOT_IMPORT_MISMATCH'):
            self.verify()

    def test_transitive_shared_import_in_string_does_not_count(self):
        name = 'bankr-chat-intents.mjs'
        raw = b"""const note='import {x} from "./trade-expiry.mjs";';"""
        self.files[self.web/name] = raw
        self.web_hashes[name] = digest(raw)
        with self.assertRaisesRegex(ValueError, 'BROKER_WEBROOT_IMPORT_MISMATCH'):
            self.verify()

    def test_current_source_paths_match_the_paired_output_contract(self):
        root=Path(__file__).resolve().parents[2]
        broker=root/'components/local-trading-agent'
        web=root/'components/account-authentication-host/wwwroot'
        agent={name:digest((broker/name).read_bytes()) for name in outputs.BROKER_WEBROOT_IMPORTS}
        shared={name:digest((web/name).read_bytes()) for name in self.web_hashes}
        outputs.verify_broker_webroot_dependencies(broker,web,agent,shared,Path.read_bytes)


class WalletStopDependencyTests(unittest.TestCase):
    def setUp(self):
        self.web = Path('/fixture/wwwroot')
        self.files = {
            'wallet.html': b'<dd id="agent-trade-principal"></dd><dd id="agent-trade-pnl"></dd>'
                           b'<p id="agent-trade-feed-status"></p>'
                           b'<script type="module" src="/bankr-chat.js?v=fixture"></script>'
                           b'<script src="/exchange-scanner.js" type="module"></script>'
                           b'<script type="module" src="/agent-trade-dashboard.js"></script>'
                           b'<script type="module" src="/wallet.js?v=fixture"></script>',
            'agent-trade-dashboard.js': b'import {x} from "./native-trading-bridge.mjs";'
                                        b'import {y} from "./wallet-preferences.mjs";'
                                        b'import {z} from "./agent-trade-performance.mjs";',
            'wallet-preferences.mjs': b'export const y=1;',
            'wallet.js': b'import {bindRouteQuote} from "./wallet-route-quote.mjs";'
                         b'import "./wallet-transactions.js?v=fixture";',
            'wallet-route-quote.mjs': b'import {canonicalNetwork} from "./network-directory.mjs";'
                                      b'import {verifiedReceiveAddress} from "./wallet-execution.mjs";',
            'wallet-execution.mjs': b'import {x} from "./bankr-chat-intents.mjs";'
                                    b'import {canonicalNetwork} from "./network-directory.mjs";',
            'network-directory.mjs': b'export const canonicalNetwork=x=>x;',
            'bankr-chat-intents.mjs': b'import {x} from "./trade-expiry.mjs";',
            'trade-expiry.mjs': b'export const x=1;',
            'wallet-transactions.js': b'import {a} from "./wallet-api.mjs";'
                                      b'import {b} from "./wallet-preferences.mjs";'
                                      b'import {c} from "./transaction-view.mjs";'
                                      b'import {d} from "./transaction-history-model.mjs";'
                                      b'import {e} from "./native-trading-bridge.mjs?v=fixture";',
            'wallet-api.mjs': b'export const a=1;',
            'transaction-view.mjs': b'export const c=1;',
            'transaction-history-model.mjs': b'import {x} from "./transaction-explorer.mjs";',
            'transaction-explorer.mjs': b'export const x=1;',
        }
        self.wallet_source = self.files['wallet.html']
        for importer, targets in outputs.WALLET_STOP_IMPORTS.items():
            if importer != 'agent-trade-dashboard.js':
                self.files[importer] = ''.join(
                    f'import{{x as x{i}}}from"./{target}";' for i, target in enumerate(targets)
                ).encode()
            for target in targets:
                self.files.setdefault(target, b'export const x=1;')
        self.hashes = {name: digest(raw) for name, raw in self.files.items()}

    def verify(self):
        outputs.verify_wallet_stop_dependencies(
            self.web, self.hashes, lambda path: self.files[path.relative_to(self.web).as_posix()],
        )

    def replace(self, name, raw):
        self.files[name] = raw
        self.hashes[name] = digest(raw)

    def test_exact_wallet_stop_graph_passes(self):
        self.verify()

    def test_missing_stop_helper_or_bridge_dependency_denies(self):
        for name in ('agent-trade-stop.mjs', 'native-trading-transport.mjs',
                     'trading-public-errors.mjs'):
            with self.subTest(name=name):
                old = self.hashes.pop(name)
                with self.assertRaisesRegex(ValueError, 'WALLET_STOP_DEPENDENCY_REQUIRED'):
                    self.verify()
                self.hashes[name] = old

    def test_inactive_or_duplicate_wallet_script_denies(self):
        original = self.files['wallet.html']
        for data in (
            original.replace(b'<script type="module" src="/bankr-chat.js?v=fixture"></script>',
                             b'<!-- <script type="module" src="/bankr-chat.js"></script> -->'),
            original.replace(b'src="/exchange-scanner.js"', b'src="/old/exchange-scanner.js"'),
            original + b'<script type="module" src="/bankr-chat.js"></script>',
        ):
            with self.subTest(data=data):
                self.replace('wallet.html', data)
                with self.assertRaisesRegex(ValueError, 'WALLET_STOP_ENTRYPOINT_REQUIRED'):
                    self.verify()

    def test_wrong_stop_import_denies_even_with_matching_hash(self):
        self.replace('bankr-chat.js', self.files['bankr-chat.js'].replace(
            b'./agent-trade-stop.mjs', b'./old/agent-trade-stop.mjs',
        ))
        with self.assertRaisesRegex(ValueError, 'WALLET_STOP_IMPORT_MISMATCH'):
            self.verify()

    def test_changed_wallet_or_bridge_bytes_deny(self):
        for name in ('wallet.html', 'native-trading-bridge.mjs'):
            with self.subTest(name=name):
                raw = self.files[name]
                self.files[name] += b'\n'
                with self.assertRaisesRegex(ValueError, 'GENERATED_FILE_HASH_MISMATCH'):
                    self.verify()
                self.files[name] = raw

    def test_actual_wallet_source_matches_the_release_contract(self):
        web = Path(__file__).resolve().parents[2] / 'components/account-authentication-host/wwwroot'
        hashes = {name: digest((web / name).read_bytes()) for name in self.hashes}
        outputs.verify_wallet_stop_dependencies(web, hashes, Path.read_bytes)

    def verify_paired_output(self):
        dependency_fixture = BrokerDependencyTests()
        dependency_fixture.setUp()
        shared_fixture = BrokerWebrootDependencyTests()
        shared_fixture.setUp()
        agent_files = dict(dependency_fixture.generated)
        agent_files['package.json'] = b'{"scripts":{}}'
        web_files = dict(self.files)
        for path, data in shared_fixture.files.items():
            if path.is_relative_to(shared_fixture.broker):
                agent_files[path.relative_to(shared_fixture.broker).as_posix()] = data
            else:
                web_files.setdefault(path.relative_to(shared_fixture.web).as_posix(), data)
        for name in shared_fixture.web_hashes:
            web_files.setdefault(name, b'export const x=1;')

        def encode(value):
            return json.dumps(value, sort_keys=True).encode()

        def web_inventory(files):
            scripts = sorted(n for n in files if n.endswith(('.js', '.mjs')))
            return encode({
                'protocol': 'imortal-web-hardening-inventory-v2',
                'tool': {'name': 'esbuild', 'version': '0.28.2'},
                'obfuscator': {'name': 'javascript-obfuscator', 'version': '5.9.0'},
                'obfuscatedFiles': scripts,
                'transformedFiles': len(scripts),
                'files': {name: digest(data) for name, data in files.items()},
                **dict.fromkeys(('sourceMapsPublished', 'signingPerformed', 'workloadAttested',
                                 'productionReady', 'liveSigningEnabled'), False),
            })

        broker_inventory = encode({
            'scope': 'offline-node-runtime-obfuscation-candidate',
            'tool': 'javascript-obfuscator',
            'version': '5.9.0',
            'runtimeRole': 'protected-broker',
            'files': {name: digest(data) for name, data in agent_files.items()},
            'sources': dependency_fixture.report['sources'],
            'transformed': sorted(n for n in agent_files if n.endswith(('.js', '.mjs'))),
            **dict.fromkeys(('agentOrModelMountAllowed', 'operativePolicyExclusionVerified',
                             'independentRuntimeAdmissionAccepted', 'operatorPythonScriptsIncluded',
                             'operatorDiagnosticScriptsIncluded', 'packageCommandHooksIncluded',
                             'dependenciesIncluded', 'runtimeTestsPassed', 'releaseApproved',
                             'productionReady', 'liveSigningEnabled'), False),
        })
        demo = {'index.html': b'<p>Local fixture</p>'}
        demo_files = {
            'dist/index.html': demo['index.html'],
            'web-hardening-inventory.json': web_inventory(demo),
        }
        demo_files['export-manifest.json'] = encode({
            'demo_only': True,
            'live_recovery_enabled': False,
            'offline_javascript_obfuscation_applied': True,
            'release_approved': False,
            'files': {name: digest(data) for name, data in demo_files.items()},
        })

        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            output = root / 'output'
            browser = 'components/account-authentication-host/'
            broker = 'components/local-trading-agent/'
            fixture = {
                outputs.BROKER_DEPENDENCY_PINS: encode(dependency_fixture.pins),
                browser + 'wwwroot/wallet.html': self.wallet_source,
                'output/' + browser + 'hardening-inventory.json': web_inventory(web_files),
                'output/' + broker + 'obfuscation-inventory.json': broker_inventory,
                **{'output/' + browser + 'wwwroot/' + name: raw for name, raw in web_files.items()},
                **{'output/' + broker + name: raw for name, raw in agent_files.items()},
                **{'output/connected-demo/' + name: raw for name, raw in demo_files.items()},
            }
            for name in dependency_fixture.pins:
                directory = 'exchange-cli-tools' if name == 'tool-pins.json' else 'wallet-contracts/custody'
                source = f'components/{directory}/{name}'
                fixture[source] = (dependency_fixture.root / source).read_bytes()
            for name in dependency_fixture.preflight_files:
                source = broker + name
                fixture[source] = (dependency_fixture.root / source).read_bytes()
            for name, data in fixture.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            archive = output / 'I-Mortal-obfuscated-demo.zip'
            with zipfile.ZipFile(archive, 'w') as package:
                for name, raw in demo_files.items():
                    package.writestr(name, raw)

            def read_fixture(base, name, limit):
                data = (base / name).read_bytes()
                self.assertLessEqual(len(data), limit)
                return data

            verified = outputs.verify_generated(root, output, SimpleNamespace(public_file=read_fixture))
            expected = {name.removeprefix('output/'): digest(raw)
                        for name, raw in fixture.items() if name.startswith('output/')}
            expected[archive.name] = digest(archive.read_bytes())
            self.assertEqual(verified, expected)

    def test_paired_release_verifier_accepts_complete_fixture(self):
        self.verify_paired_output()

    def test_paired_release_verifier_rejects_missing_wallet_stop_helper(self):
        del self.files['agent-trade-stop.mjs']
        with self.assertRaisesRegex(ValueError, 'WALLET_STOP_DEPENDENCY_REQUIRED'):
            self.verify_paired_output()

    def test_paired_release_verifier_rejects_missing_dashboard_dependencies(self):
        for name in ('agent-trade-dashboard.js', 'wallet-preferences.mjs'):
            with self.subTest(name=name):
                original = self.files.pop(name)
                try:
                    with self.assertRaisesRegex(ValueError, 'WALLET_STOP_DEPENDENCY_REQUIRED'):
                        self.verify_paired_output()
                finally:
                    self.files[name] = original

    def test_paired_release_verifier_rejects_unwired_dashboard(self):
        name = 'wallet.html'
        self.files[name] = self.files[name].replace(
            b'<script type="module" src="/agent-trade-dashboard.js"></script>', b'',
        )
        with self.assertRaisesRegex(ValueError, 'WALLET_STOP_ENTRYPOINT_REQUIRED'):
            self.verify_paired_output()

    def test_paired_release_verifier_rejects_dashboard_markup_drift(self):
        target = b'<dd id="agent-trade-pnl"></dd>'
        for replacement in (b'', target * 2):
            with self.subTest(replacement=replacement):
                self.files['wallet.html'] = self.wallet_source.replace(target, replacement)
                with self.assertRaisesRegex(ValueError, 'GENERATED_WALLET_MARKUP_MISMATCH'):
                    self.verify_paired_output()

    def test_paired_release_verifier_rejects_missing_history_model(self):
        del self.files['transaction-history-model.mjs']
        with self.assertRaisesRegex(ValueError, 'WALLET_HISTORY_DEPENDENCY_REQUIRED'):
            self.verify_paired_output()

    def test_paired_release_verifier_rejects_missing_quote_dependency(self):
        for name in ('wallet-route-quote.mjs', 'network-directory.mjs',
                     'wallet-execution.mjs'):
            with self.subTest(name=name):
                original = self.files.pop(name)
                try:
                    with self.assertRaisesRegex(ValueError, 'WALLET_QUOTE_DEPENDENCY_REQUIRED'):
                        self.verify_paired_output()
                finally:
                    self.files[name] = original

    def test_paired_release_verifier_rejects_unwired_quote(self):
        for import_line in (b'', b'import "./wallet-route-quote.mjs";',
                            b'// import {bindRouteQuote} from "./wallet-route-quote.mjs";\n'):
            with self.subTest(import_line=import_line):
                self.files['wallet.js'] = import_line + b'import "./wallet-transactions.js";'
                with self.assertRaisesRegex(ValueError, 'WALLET_QUOTE_IMPORT_MISMATCH'):
                    self.verify_paired_output()

    def test_paired_release_verifier_rejects_quote_import_substitution(self):
        for name, dependency in (('wallet-route-quote.mjs', b'wallet-execution.mjs'),
                                 ('wallet-execution.mjs', b'bankr-chat-intents.mjs')):
            with self.subTest(name=name):
                original = self.files[name]
                self.files[name] = original.replace(b'./' + dependency, b'./old/' + dependency)
                try:
                    with self.assertRaisesRegex(ValueError, 'WALLET_QUOTE_IMPORT_MISMATCH'):
                        self.verify_paired_output()
                finally:
                    self.files[name] = original

    def test_paired_release_verifier_rejects_unwired_history(self):
        self.files['wallet.js'] = b'export const noHistory=1;'
        with self.assertRaisesRegex(ValueError, 'WALLET_HISTORY_IMPORT_MISMATCH'):
            self.verify_paired_output()

    def test_paired_release_verifier_rejects_history_import_substitution(self):
        name = 'transaction-history-model.mjs'
        self.files[name] = self.files[name].replace(b'./transaction-explorer.mjs', b'./old/transaction-explorer.mjs')
        with self.assertRaisesRegex(ValueError, 'WALLET_HISTORY_IMPORT_MISMATCH'):
            self.verify_paired_output()

    def test_paired_release_verifier_rejects_history_in_nested_template(self):
        entry = b'<script type="module" src="/wallet.js?v=fixture"></script>'
        self.wallet_source = self.wallet_source.replace(entry, b'<template><template>' + entry + b'</template></template>')
        self.files['wallet.html'] = self.wallet_source
        with self.assertRaisesRegex(ValueError, 'WALLET_HISTORY_ENTRYPOINT_REQUIRED'):
            self.verify_paired_output()

    def test_paired_release_verifier_rejects_dashboard_in_noscript(self):
        entry = b'<script type="module" src="/agent-trade-dashboard.js"></script>'
        self.wallet_source = self.wallet_source.replace(entry, b'<noscript>' + entry + b'</noscript>')
        self.files['wallet.html'] = self.wallet_source
        with self.assertRaisesRegex(ValueError, 'WALLET_STOP_ENTRYPOINT_REQUIRED'):
            self.verify_paired_output()

    def test_paired_release_verifier_rejects_history_after_template_start_slash(self):
        entry = b'<script type="module" src="/wallet.js?v=fixture"></script>'
        self.wallet_source = self.wallet_source.replace(entry, b'<template/>' + entry + b'</template>')
        self.files['wallet.html'] = self.wallet_source
        with self.assertRaisesRegex(ValueError, 'WALLET_HISTORY_ENTRYPOINT_REQUIRED'):
            self.verify_paired_output()

    def test_paired_release_verifier_rejects_history_import_in_line_comment(self):
        self.files['wallet.js'] = b'// import "./wallet-transactions.js";\nexport const x=1;'
        with self.assertRaisesRegex(ValueError, 'WALLET_HISTORY_IMPORT_MISMATCH'):
            self.verify_paired_output()

    def test_paired_release_verifier_rejects_explorer_import_in_block_comment(self):
        self.files['transaction-history-model.mjs'] = b'/* import {x} from "./transaction-explorer.mjs"; */'
        with self.assertRaisesRegex(ValueError, 'WALLET_HISTORY_IMPORT_MISMATCH'):
            self.verify_paired_output()

    def test_paired_release_verifier_rejects_stop_import_in_string(self):
        name = 'bankr-chat.js'
        self.files[name] = (
            self.files[name].replace(b'./agent-trade-stop.mjs', b'./unused.mjs')
            + b"""const note='import {x} from "./agent-trade-stop.mjs";';"""
        )
        with self.assertRaisesRegex(ValueError, 'WALLET_STOP_IMPORT_MISMATCH'):
            self.verify_paired_output()


if __name__ == '__main__':
    unittest.main()
