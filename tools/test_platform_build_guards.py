"""I_Mortal source/guard-prefix checks; no SDK, build, shell or cloud actions."""
from pathlib import Path
import ast,json,unittest
ROOT=Path(__file__).resolve().parents[1]
CODE='I_Mortal_PREBUILD_SECURITY_DENIED'
class Guards(unittest.TestCase):
    def test_shared_contract_compiler_denies_before_tool_loading_or_source_reads(self):
        text=(ROOT/'components/wallet-contracts/evm/compile.mjs').read_text()
        start=text.index('export function compile(extra={}){')
        guard=text.index("throw new Error('"+CODE+"');",start)
        load=text.index("createRequire(import.meta.url)('solc')",start)
        self.assertLess(guard,load)
        self.assertLess(guard,text.index('const sources=',start))
        self.assertNotIn("import solc",text)
        self.assertNotIn('process.env',text)
    def test_direct_swift_package_denies_ios_and_macos_before_products(self):
        text=(ROOT/'components/apple/Package.swift').read_text()
        guard='fatalError("'+CODE+': native runtime isolation and production acceptance remain unverified")'
        self.assertIn(guard,text)
        self.assertLess(text.index(guard),text.index('let package = Package('))
        self.assertIn('.iOS(',text);self.assertIn('.macOS(',text)
        self.assertNotIn('ProcessInfo',text);self.assertNotIn('getenv(',text)
    def test_python_guard_prefixes(self):
        paths={'scripts/build-apple-wallet-preview.py':['build'],'scripts/build-safari-extension.py':['build'],
               'scripts/apple-native-ci.py':['main','run_checks'],'tools/build-provider-runtime-image.py':['main'],
               'tools/verify-analysis-bootstrap-image-v2.py':['main']}
        for path,names in paths.items():
            tree=ast.parse((ROOT/path).read_text())
            for name in names:
                with self.subTest(path=path,function=name):
                    fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name)
                    self.assertIsInstance(fn.body[0],ast.Raise)
                    self.assertEqual(ast.literal_eval(fn.body[0].exc.args[0]),CODE)
                    # Execute only the actual deny statement, not imports/assets
                    # or the remainder of any builder function.
                    prefix=ast.Module(body=[fn.body[0]],type_ignores=[])
                    with self.assertRaisesRegex(SystemExit,'^'+CODE+'$'):
                        exec(compile(prefix,path,'exec'),{})
    def test_windows_denial_precedes_path_resolution_and_compiler(self):
        text=(ROOT/'tools/release-hardening/build-windows-private-store.ps1').read_text()
        guard=text.index("throw '"+CODE+"'")
        for marker in ('$headers=','New-Item','lib.exe','cl.exe'):self.assertLess(guard,text.index(marker))
    def test_android_denial_precedes_dependency_and_project_configuration(self):
        text=(ROOT/'components/android/settings.gradle.kts').read_text()
        guard=text.index('throw GradleException("'+CODE+'")')
        self.assertLess(text.index('pluginManagement'),guard)
        self.assertLess(guard,text.index('dependencyResolutionManagement'));self.assertLess(guard,text.index('include('))
    def test_local_workflow_first_step_denies_before_checkout(self):
        for path in ('.github/workflows/apple-native-checks.yml','.github/workflows/android-native-checks.yml'):
            text=(ROOT/path).read_text();first=text.index('    steps:')
            self.assertLess(text.index(CODE,first),text.index('uses: actions/checkout',first))
            self.assertIn('          exit 1',text[first:text.index('uses: actions/checkout',first)])
            # Workflow steps must retain the default success-only condition.
            for bypass in ('continue-on-error:', 'if:'):
                self.assertNotRegex(text[first:], rf'(?m)^\s*(?:-\s*)?{bypass}')
            self.assertEqual(text.count('    steps:'), 1)
    def test_reviewed_packages_deny_packaging_in_default_npm_lifecycle(self):
        for name in (
            'components/exchange-cli-tools/package.json',
            'components/local-trading-agent/package.json',
            'components/wallet-contracts/package.json',
            'components/wallet-provisioning/package.json',
            'components/wallet-ui-tests/package.json',
            'tools/release-hardening/package.json',
        ):
            with self.subTest(package=name):
                manifest = json.loads((ROOT / name).read_text())
                self.assertIs(manifest['private'], True)
                self.assertEqual(manifest['scripts']['prepack'],
                                 f'node -e "console.error(\'{CODE}\'); process.exitCode = 1"')

    def test_go_deployment_entrypoints_contain_unconditional_compile_denial(self):
        for path in ('deployment/google-sev-snp/coming-soon/server/main.go',
                     'deployment/google-sev-snp/launch-diagnostic/main.go'):
            with self.subTest(path=path):
                source = (ROOT / path).read_text()
                self.assertEqual(source.count(CODE), 1)
                guard = 'var _ = ' + CODE
                self.assertIn(guard, source.splitlines())
                self.assertLess(source.index(guard), source.index('func main()'))

    def test_go_launch_diagnostic_wrapper_denies_before_toolchain_or_network_setup(self):
        for name in ('deployment/google-sev-snp/launch-diagnostic/build.sh',
                     'deployment/google-sev-snp/launch-diagnostic/run-saved-report.sh'):
            with self.subTest(wrapper=name):
                path = ROOT / name
                lines = [line.strip() for line in path.read_text().splitlines()
                         if line.strip() and not line.lstrip().startswith('#')]
                self.assertEqual(lines[:2], ["printf '%s\\n' '" + CODE + "' >&2", 'exit 2'])

    def test_local_xcode_postclone_exits_before_preparation(self):
        text=(ROOT/'components/apple/DeviceTestApp/ci_scripts/ci_post_clone.sh').read_text()
        self.assertEqual(text.splitlines()[:3],['#!/bin/sh',"printf '%s\\n' '"+CODE+"'",'exit 1'])
    def test_remote_build_all_modes_are_denial_only(self):
        text=(ROOT/'scripts/Invoke-MacinCloudAppleBuild.ps1').read_text()
        self.assertEqual(text.splitlines()[-1], "throw '"+CODE+"'")
        self.assertNotIn('if (',text)
        for forbidden in ('& ssh','& scp','Get-FileHash','ReadAllText','New-Item','FromBase64String'):
            self.assertNotIn(forbidden,text)
    def test_remote_python_has_no_importable_execution_helpers(self):
        tree=ast.parse((ROOT/'scripts/macincloud-apple-remote.py').read_text())
        self.assertFalse(any(isinstance(node,(ast.Import,ast.ImportFrom)) for node in ast.walk(tree)))
        functions=[node for node in tree.body if isinstance(node,ast.FunctionDef)]
        self.assertEqual([node.name for node in functions],['main'])
        self.assertEqual(len(functions[0].body),1)
        self.assertIsInstance(functions[0].body[0],ast.Raise)
        self.assertEqual(ast.literal_eval(functions[0].body[0].exc.args[0]),CODE)
if __name__=='__main__':unittest.main()
