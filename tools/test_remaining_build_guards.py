"""I_Mortal guard-prefix checks; no builder imports, transforms or compilers."""
from pathlib import Path
import ast,hashlib,json,re,unittest
ROOT=Path(__file__).resolve().parents[1]
REPORT=ROOT/'artifacts/I_Mortal-build-candidate-classification-20261106/review.json'
CURRENT=ROOT/'artifacts/I_Mortal-platform-source-reconciliation-20261126/build-entrypoint-source-pins-r7.json'
CURRENT_SHA256='a03361a5a6b9ae5ed950788a8a93d245a96180525f53aecc59c2fe4ed9a47067'
CODE='I_Mortal_PREBUILD_SECURITY_DENIED'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
class Remaining(unittest.TestCase):
    def setUp(self):self.rows=json.loads(REPORT.read_text())['files']
    def test_all_candidates_classified_without_claiming_complete_inventory(self):
        r=json.loads(REPORT.read_text());self.assertEqual(len(self.rows),40);self.assertEqual(r['newly_guarded_builders'],27)
        self.assertFalse(r['all_build_entrypoints_wired']);self.assertFalse(r['build_performed'])
    def test_python_module_guards_precede_imports_or_other_code(self):
        for path,row in self.rows.items():
            if row['guard_mode']!='python-module-before-imports':continue
            with self.subTest(path=path):
                tree=ast.parse((ROOT/path).read_text());i=1 if isinstance(tree.body[0],ast.Expr) and isinstance(tree.body[0].value,ast.Constant) and type(tree.body[0].value.value) is str else 0
                self.check_raise(tree.body[i],path)
    def check_raise(self,node,path):
        self.assertIsInstance(node,ast.Raise);self.assertEqual(ast.literal_eval(node.exc.args[0]),CODE)
        with self.assertRaisesRegex(SystemExit,'^'+CODE+'$'):
            exec(compile(ast.Module(body=[node],type_ignores=[]),path,'exec'),{})
    def test_python_function_guards_precede_function_work(self):
        for path,row in self.rows.items():
            mode=row['guard_mode'] or ''
            if not mode.startswith('python-function:'):continue
            tree=ast.parse((ROOT/path).read_text());fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==mode.split(':')[1])
            self.check_raise(fn.body[0],path)
    def test_javascript_function_denies_before_build_validation(self):
        text=(ROOT/'tools/release-hardening/build-model-receiver.mjs').read_text()
        self.assertIn("export async function buildModelReceiver({root,output,target,channel=false}){\n throw Error('"+CODE+"');",text)
    def test_brand_guard_precedes_asset_work(self):
        text=(ROOT/'scripts/build-imortal-brand-assets.ps1').read_text()
        self.assertLess(text.index("throw '"+CODE+"'"),text.index('$source ='))
    def test_native_reply_verifier_denies_before_sdk_loading_or_output(self):
        text=(ROOT/'tools/verify-native-reply-fields.mjs').read_text(encoding='utf-8')
        guard=text.index("throw Error('"+CODE+"');")
        self.assertLess(guard,text.index("await import('./release-hardening/obfuscate-javascript.mjs')"))
        self.assertLess(guard,text.index('await mkdir(output)'))
        self.assertNotIn('obfuscate-javascript.mjs',text[:guard])
        self.assertTrue(all(line.startswith('//') or line.startswith('import ') or not line
                            for line in text[:guard].splitlines()))
    def test_native_reply_verifier_preserves_relative_dependency_layout(self):
        source=(ROOT/'tools/verify-native-reply-fields.mjs').read_text(encoding='utf-8')
        def roster(name):
            group=re.search(r'const '+name+r'=\[([^\]]+)\];',source)
            self.assertIsNotNone(group)
            return re.findall(r"'([^']+)'",group[1])
        native='components/local-trading-agent/src/'
        web='components/account-authentication-host/wwwroot/'
        paths={ROOT/(native+name) for name in roster('nativeSources')}
        paths.update(ROOT/(web+name) for name in roster('webSources'))
        pending=[ROOT/(native+'public-native-reply.mjs')]
        visited=set()
        while pending:
            path=pending.pop()
            if path in visited:
                continue
            self.assertIn(path,paths)
            visited.add(path)
            if path.suffix=='.mjs':
                text=path.read_text(encoding='utf-8')
                for name in re.findall(r"^import [^\n]*? from ['\x22](\.[^'\x22]+)['\x22]",text,re.M):
                    pending.append((path.parent/name).resolve())
        self.assertEqual(visited,paths)
        self.assertIn('const destination=resolve(output,name);',source)
        self.assertIn("resolve(output,base+'public-native-reply.mjs')",source)
    def test_receiver_verification_launchers_deny_before_tool_loading_or_children(self):
        launchers=('verify-model-receiver-principal-binding.mjs','verify-packaged-model-receiver.mjs')
        for name in launchers:
            with self.subTest(launcher=name):
                text=(ROOT/'tools'/name).read_text(encoding='utf-8')
                guard=text.index("throw Error('"+CODE+"');")
                self.assertLess(guard,text.index('await import('))
                self.assertLess(guard,text.index('await mkdir('))
                self.assertLess(guard,text.index('spawnSync('))
                prefix=text[:guard].splitlines()
                self.assertTrue(all(line.startswith('//') or line.startswith('import ') or not line for line in prefix))
                self.assertNotIn('./release-hardening/',text[:guard])
    def test_direct_xcode_target_denies_before_source_phase(self):
        app=ROOT/'components/apple/DeviceTestApp'
        project=(app/'IMortalDeviceTest.xcodeproj/project.pbxproj').read_text(encoding='utf-8')
        targets=re.findall(r'isa = PBXNativeTarget;[^\n]*?buildPhases = \(([^)]*)\)',project)
        self.assertEqual(len(targets),1)
        phases=[phase.strip() for phase in targets[0].split(',')]
        self.assertGreaterEqual(len(phases),2)
        guard=re.search(r'^\s*'+re.escape(phases[0])+r' = \{([^\n]*)\};$',project,re.M)
        sources=re.search(r'^\s*'+re.escape(phases[1])+r' = \{([^\n]*)\};$',project,re.M)
        self.assertIsNotNone(guard)
        self.assertIsNotNone(sources)
        self.assertIn('isa = PBXSourcesBuildPhase;',sources[1])
        for field in ('isa = PBXShellScriptBuildPhase;', 'alwaysOutOfDate = 1;',
                      'runOnlyForDeploymentPostprocessing = 0;', 'shellPath = /bin/sh;'):
            self.assertIn(field,guard[1])
        script=re.search(r'shellScript = ("(?:\\.|[^"\\])*");',guard[1])
        self.assertIsNotNone(script)
        self.assertEqual(json.loads(script[1]).splitlines(),[
            r"printf '%s\n' '"+CODE+"' >&2",'exit 2'])
        source=(app/'IMortalDeviceTestApp.swift').read_text(encoding='utf-8')
        self.assertEqual(source.splitlines()[0],'#error("'+CODE+'")')
    def test_current_source_pins_and_historical_originals(self):
        self.assertEqual(sha(CURRENT),CURRENT_SHA256)
        current=json.loads(CURRENT.read_bytes())
        self.assertEqual(current['scope'],'reviewed-entrypoint-source-only')
        self.assertFalse(current['all_build_entrypoints_wired'])
        self.assertFalse(current['build_authorized'])
        self.assertEqual(current['historical_review_sha256'],sha(REPORT))
        self.assertEqual(current['previous_current_inventory_sha256'],
                         sha(CURRENT.with_name('build-entrypoint-source-pins-r6.json')))
        pins=current['source_sha256']
        self.assertEqual(set(pins),set(self.rows))
        originals=REPORT.parent/'original'
        for path,row in self.rows.items():
            with self.subTest(path=path):
                self.assertEqual(sha(ROOT/path),pins[path])
                if row['guard_mode'] is None:
                    self.assertEqual(row['current_sha256'],row['previous_sha256'])
                else:
                    self.assertEqual(sha(originals/path),row['previous_sha256'])
if __name__=='__main__':unittest.main()
