import importlib.util
from pathlib import Path
import unittest
import contextlib
import io
import json
import os
import tempfile
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('appleci',Path(__file__).with_name('apple-native-ci.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class SimulatorSelection(unittest.TestCase):
    def test_available_iphone_selected(self):
        identifier='11111111-2222-3333-4444-555555555555'
        self.assertEqual(module.simulator_id({'devices':{'com.apple.CoreSimulator.SimRuntime.iOS-18-0':[
            {'name':'iPhone synthetic','udid':identifier,'isAvailable':True}]}}),identifier)
    def test_no_unavailable_or_physical_fallback(self):
        with self.assertRaises(ValueError):module.simulator_id({'devices':{}})
        with self.assertRaises(ValueError):module.simulator_id({'devices':{'iOS-18':[
            {'name':'iPhone synthetic','udid':'11111111-2222-3333-4444-555555555555','isAvailable':False}]}})
    def test_malformed_identifier_rejected(self):
        with self.assertRaises(ValueError):module.simulator_id({'devices':{'com.apple.CoreSimulator.SimRuntime.iOS-18':[
            {'name':'iPhone synthetic','udid':'not-an-identifier','isAvailable':True}]}})
    def test_ipad_does_not_silently_replace_iphone(self):
        with self.assertRaises(ValueError):module.simulator_id({'devices':{'com.apple.CoreSimulator.SimRuntime.iOS-18':[
            {'name':'iPad synthetic','udid':'11111111-2222-3333-4444-555555555555','isAvailable':True}]}})
    def test_package_scheme_is_explicit(self):
        self.assertEqual(module.package_scheme({'workspace':{'schemes':['IMortalBiometricLogin']}}),'IMortalBiometricLogin')
        with self.assertRaises(ValueError):module.package_scheme({'project':{'schemes':['UnrelatedApp']}})
class ReportChecks(unittest.TestCase):
    def test_non_mac_is_blocked_not_passed(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(module.platform,'system',return_value='Linux'), patch.object(module,'run_checks') as run:
            path=Path(directory).resolve()/'report.json'
            with contextlib.redirect_stdout(io.StringIO()):result=module.main(['--report',str(path)])
            value=json.loads(path.read_text());self.assertEqual(result,2);run.assert_not_called()
            self.assertEqual(value['status'],'blocked');self.assertFalse(value['requested_software_checks_passed'])
            self.assertFalse(value['registration_activated']);self.assertFalse(value['production_ready'])
            self.assertTrue(value['source_sha256'])
    def test_mocked_success_never_claims_hardware(self):
        with patch.object(module.platform,'system',return_value='Darwin'), patch.object(module,'run_checks') as run:
            output=io.StringIO()
            with contextlib.redirect_stdout(output):self.assertEqual(module.main(['--phase','ios']),0)
            run.assert_called_once_with('ios');value=json.loads(output.getvalue())
            self.assertTrue(value['requested_software_checks_passed'])
            for name in ('physical_device_tested','hardware_attestation_verified','production_ready','registration_activated'):
                self.assertFalse(value[name])
    def test_failure_is_redacted(self):
        with patch.object(module.platform,'system',return_value='Darwin'), patch.object(module,'run_checks',side_effect=RuntimeError('private fixture detail')):
            output=io.StringIO()
            with contextlib.redirect_stdout(output):self.assertEqual(module.main([]),1)
            self.assertNotIn('private fixture detail',output.getvalue())
            self.assertEqual(json.loads(output.getvalue())['status'],'failed')
    def test_changed_sources_cannot_pass(self):
        with patch.object(module.platform,'system',return_value='Darwin'), patch.object(module,'run_checks'), patch.object(module,'source_inventory',side_effect=[{'file':'old'},{'file':'new'}]):
            output=io.StringIO()
            with contextlib.redirect_stdout(output):self.assertEqual(module.main([]),1)
            self.assertFalse(json.loads(output.getvalue())['requested_software_checks_passed'])
    def test_existing_report_never_replaced(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(module,'run_checks') as run:
            path=Path(directory).resolve()/'report.json';path.write_text('existing')
            with self.assertRaises(SystemExit):module.main(['--report',str(path)])
            self.assertEqual(path.read_text(),'existing');run.assert_not_called()
    def test_linked_report_rejected(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(module,'run_checks') as run:
            root=Path(directory).resolve();target=root/'target';target.write_text('existing')
            link=root/'report.json';link.symlink_to(target)
            with self.assertRaises(SystemExit):module.main(['--report',str(link)])
            self.assertEqual(target.read_text(),'existing');run.assert_not_called()
    def test_inventory_rejects_source_links_and_tracks_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);package=root/'components/apple'
            for name in ('Sources','Tests'):(package/name).mkdir(parents=True)
            (root/'scripts').mkdir();(root/'scripts/apple-native-ci.py').write_text('# fixture')
            for name in ('build-safari-extension.py','test-safari-companion.py'):(root/'scripts'/name).write_text('# fixture')
            png=root/'tools/release-hardening/png_structure.py';png.parent.mkdir(parents=True);png.write_text('# fixture')
            (package/'BrandAssets.provenance.json').write_text('{}')
            (package/'BrandAssets.xcassets').mkdir()
            (package/'SafariCompanion').mkdir();(package/'SafariCompanion/SafariWebExtensionHandler.swift').write_text('// fixture')
            (root/'components/browser-extension').mkdir()
            (package/'Package.swift').write_text('// fixture');source=package/'Sources/A.swift';source.write_text('// first')
            (package/'ReleaseHardening.xcconfig').write_text('ENABLE_TESTABILITY = NO\n')
            (package/'Tests/A.swift').write_text('// test')
            workflow=root/'.github/workflows/apple-native-checks.yml';workflow.parent.mkdir(parents=True);workflow.write_text('# manual fixture')
            for name in module.DIAGNOSTIC_INPUTS:
                file=package/'DeviceTestApp'/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_text('public synthetic project fixture')
            before=module.source_inventory(root);source.write_text('// second')
            self.assertNotEqual(before,module.source_inventory(root))
            before=module.source_inventory(root)
            (package/'ReleaseHardening.xcconfig').write_text('ENABLE_TESTABILITY = YES\n')
            self.assertNotEqual(before,module.source_inventory(root))
            source.unlink();source.symlink_to(package/'Package.swift')
            with self.assertRaises(ValueError):module.source_inventory(root)

class DiagnosticBuild(unittest.TestCase):
    def test_unsigned_diagnostic_is_built_in_temporary_copy(self):
        from types import SimpleNamespace
        commands=[];before=module.source_inventory(module.ROOT)
        identifier='11111111-2222-3333-4444-555555555555'
        def command(args,**kw):
            commands.append(args)
            if args[:3]==['xcrun','simctl','list']:
                return SimpleNamespace(stdout=json.dumps({'devices':{'com.apple.CoreSimulator.SimRuntime.iOS-18-0':[{'name':'iPhone fixture','udid':identifier,'isAvailable':True}]}}))
            if args==['xcodebuild','-list','-json']:return SimpleNamespace(stdout=json.dumps({'workspace':{'schemes':['IMortalBiometricLogin']}}))
            if '-project' in args:
                project=Path(args[args.index('-project')+1]);self.assertTrue(project.is_dir())
                self.assertFalse(project.is_relative_to(module.ROOT/'components/apple'))
                config=Path(args[args.index('-xcconfig')+1]);self.assertEqual(config.read_bytes(),(module.ROOT/'components/apple/ReleaseHardening.xcconfig').read_bytes())
                self.assertIn('CODE_SIGNING_ALLOWED=NO',args);self.assertIn('CODE_SIGNING_REQUIRED=NO',args)
                self.assertIn('CODE_SIGN_IDENTITY=',args);self.assertNotIn('-allowProvisioningUpdates',args)
                self.assertEqual((project/'project.pbxproj').read_bytes(),(module.ROOT/'components/apple/DeviceTestApp/IMortalDeviceTest.xcodeproj/project.pbxproj').read_bytes())
            if '-showBuildSettings' in args:return SimpleNamespace(stdout=json.dumps([{'target':'IMortalDeviceTest','buildSettings':module.DIAGNOSTIC_RELEASE_SETTINGS}]))
            return SimpleNamespace(stdout='')
        with patch.object(module.platform,'system',return_value='Darwin'),patch.object(module.subprocess,'run',side_effect=command):module.run_checks('ios')
        self.assertEqual(sum('-project' in cmd for cmd in commands),2)
        self.assertLess(next(i for i,c in enumerate(commands) if '-showBuildSettings' in c),next(i for i,c in enumerate(commands) if '-project' in c and c[-1]=='build'))
        self.assertEqual(before,module.source_inventory(module.ROOT))

    def test_diagnostic_and_manual_workflow_are_hash_bound(self):
        inventory=module.source_inventory(module.ROOT)
        self.assertIn('.github/workflows/apple-native-checks.yml',inventory)
        for name in module.DIAGNOSTIC_INPUTS:self.assertIn('components/apple/DeviceTestApp/'+name,inventory)

class BiometricDiagnosticPreflight(unittest.TestCase):
    def fixture(self,folder,info):
        import plistlib
        package=Path(folder)/'components/apple';path=package/'DeviceTestApp/Info.plist'
        path.parent.mkdir(parents=True);path.write_bytes(plistlib.dumps(info));return package
    def test_valid_description_passes(self):
        with tempfile.TemporaryDirectory() as folder:
            module.validate_diagnostic_configuration(self.fixture(folder,{'NSFaceIDUsageDescription':'Verify your device.'}))
    def test_missing_invalid_description_and_transport_exception_denied(self):
        for info in ({},{'NSFaceIDUsageDescription':''},{'NSFaceIDUsageDescription':'  '},{'NSFaceIDUsageDescription':True},{'NSFaceIDUsageDescription':[]},{'NSFaceIDUsageDescription':'Verify','NSAppTransportSecurity':{}}):
            with self.subTest(info=info),tempfile.TemporaryDirectory() as folder:
                with self.assertRaises(ValueError):module.validate_diagnostic_configuration(self.fixture(folder,info))
    def test_bad_configuration_stops_before_compiler_commands(self):
        with tempfile.TemporaryDirectory() as folder:
            self.fixture(folder,{})
            with patch.object(module,'ROOT',Path(folder)),patch.object(module.platform,'system',return_value='Darwin'),patch.object(module.subprocess,'run') as run:
                with self.assertRaises(ValueError):module.run_checks('ios')
                run.assert_not_called()

class EffectiveReleaseSettings(unittest.TestCase):
    def test_invalid_effective_settings_stop_diagnostic_build(self):
        from types import SimpleNamespace
        commands=[];identifier='11111111-2222-3333-4444-555555555555'
        def command(args,**kw):
            commands.append(args)
            if args[:3]==['xcrun','simctl','list']:
                return SimpleNamespace(stdout=json.dumps({'devices':{'com.apple.CoreSimulator.SimRuntime.iOS-18-0':[{'name':'iPhone fixture','udid':identifier,'isAvailable':True}]}}))
            if args==['xcodebuild','-list','-json']:return SimpleNamespace(stdout=json.dumps({'workspace':{'schemes':['IMortalBiometricLogin']}}))
            return SimpleNamespace(stdout='[]' if '-showBuildSettings' in args else '')
        with patch.object(module.platform,'system',return_value='Darwin'),patch.object(module.subprocess,'run',side_effect=command):
            with self.assertRaises(ValueError):module.run_checks('ios')
        self.assertFalse(any('-project' in c and c[-1]=='build' for c in commands))
    def test_exact_unsigned_settings_pass(self):
        module.verify_diagnostic_release_settings([{'target':'IMortalDeviceTest','buildSettings':dict(module.DIAGNOSTIC_RELEASE_SETTINGS)}])
    def test_xcode_omitted_empty_identity_passes_only_with_signing_disabled(self):
        values=dict(module.DIAGNOSTIC_RELEASE_SETTINGS);values.pop('CODE_SIGN_IDENTITY')
        module.verify_diagnostic_release_settings([{'target':'IMortalDeviceTest','buildSettings':values}])
        for name in ('CODE_SIGNING_ALLOWED','CODE_SIGNING_REQUIRED'):
            for actual in (None,'YES'):
                changed=dict(values)
                if actual is None:changed.pop(name)
                else:changed[name]=actual
                with self.subTest(name=name,actual=actual),self.assertRaises(ValueError):
                    module.verify_diagnostic_release_settings([{'target':'IMortalDeviceTest','buildSettings':changed}])
    def test_explicit_null_or_nonempty_signing_identity_denied(self):
        for actual in (None,'Apple Development','-',False):
            values=dict(module.DIAGNOSTIC_RELEASE_SETTINGS);values['CODE_SIGN_IDENTITY']=actual
            with self.subTest(actual=actual),self.assertRaises(ValueError):
                module.verify_diagnostic_release_settings([{'target':'IMortalDeviceTest','buildSettings':values}])
    def test_diagnostic_phase_does_not_repeat_package_tests(self):
        from types import SimpleNamespace
        commands=[]
        def command(args,**kw):
            commands.append(args)
            return SimpleNamespace(stdout=json.dumps([{'target':'IMortalDeviceTest','buildSettings':module.DIAGNOSTIC_RELEASE_SETTINGS}]) if '-showBuildSettings' in args else '')
        with patch.object(module.platform,'system',return_value='Darwin'),patch.object(module.subprocess,'run',side_effect=command):
            result=module.run_checks('diagnostic')
        self.assertTrue(result['unsigned_diagnostic_release_settings_verified'])
        self.assertTrue(any('-project' in c and c[-1]=='build' for c in commands))
        self.assertFalse(any(c[:2]==['swift','test'] or c[:2]==['swift','build'] or c[:2]==['xcrun','simctl'] or c[-1]=='test' for c in commands))
    def test_every_missing_or_changed_setting_denied(self):
        for name in module.DIAGNOSTIC_RELEASE_SETTINGS:
            for missing in (True,False):
                if name=='CODE_SIGN_IDENTITY' and missing:continue
                values=dict(module.DIAGNOSTIC_RELEASE_SETTINGS)
                if missing:values.pop(name)
                else:values[name]='UNREVIEWED'
                with self.subTest(name=name,missing=missing),self.assertRaises(ValueError):module.verify_diagnostic_release_settings([{'target':'IMortalDeviceTest','buildSettings':values}])
    def test_wrong_duplicate_and_missing_target_denied(self):
        entry={'target':'IMortalDeviceTest','buildSettings':dict(module.DIAGNOSTIC_RELEASE_SETTINGS)}
        for value in ({},[],[entry,entry],[{'target':'Other','buildSettings':entry['buildSettings']}],[{'target':'IMortalDeviceTest'}]):
            with self.subTest(value=value),self.assertRaises(ValueError):module.verify_diagnostic_release_settings(value)

class SourceManifestChecks(unittest.TestCase):
    def manifest(self,path):
        value={'scope':'private-apple-native-software-source-handoff-only','source_sha256':module.source_inventory(module.ROOT),'contains_only_public_synthetic_test_key_material':True,'uploaded':False,'apple_build_verified':False,'hardware_verified':False,'registration_activated':False,'production_ready':False}
        path.write_text(json.dumps(value));return value
    def test_matching_manifest_is_verified(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'manifest.json';self.manifest(path);output=io.StringIO()
            with patch.object(module.platform,'system',return_value='Darwin'),patch.object(module,'run_checks'),contextlib.redirect_stdout(output):
                self.assertEqual(module.main(['--expected-manifest',str(path)]),0)
            self.assertTrue(json.loads(output.getvalue())['expected_source_manifest_verified'])
    def test_extracted_package_manifest_is_auto_detected(self):
        with tempfile.TemporaryDirectory() as folder:
            inventory=module.source_inventory(module.ROOT);path=Path(folder)/'apple-native-source-manifest.json';self.manifest(path);output=io.StringIO()
            with patch.object(module,'ROOT',Path(folder)),patch.object(module,'source_inventory',return_value=inventory),patch.object(module.platform,'system',return_value='Darwin'),patch.object(module,'run_checks'),contextlib.redirect_stdout(output):
                self.assertEqual(module.main([]),0)
            self.assertTrue(json.loads(output.getvalue())['expected_source_manifest_verified'])
    def test_mismatch_stops_before_build(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'manifest.json';value=self.manifest(path);name=next(iter(value['source_sha256']));value['source_sha256'][name]='0'*64;path.write_text(json.dumps(value))
            with patch.object(module.platform,'system',return_value='Darwin'),patch.object(module,'run_checks') as run,contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(module.main(['--expected-manifest',str(path)]),1);run.assert_not_called()
    def test_duplicate_fields_and_false_readiness_types_denied(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'manifest.json';value=self.manifest(path);path.write_text(json.dumps(value).replace('"uploaded": false','"uploaded": false, "uploaded": false'))
            with self.assertRaises(ValueError):module.verify_source_manifest(path,module.source_inventory(module.ROOT))
            value['production_ready']=0;path.write_text(json.dumps(value))
            with self.assertRaises(ValueError):module.verify_source_manifest(path,module.source_inventory(module.ROOT))
    def test_manifest_changed_during_checks_cannot_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'manifest.json';self.manifest(path);output=io.StringIO()
            def mutate(phase):path.write_text(path.read_text()+' ')
            with patch.object(module.platform,'system',return_value='Darwin'),patch.object(module,'run_checks',side_effect=mutate),contextlib.redirect_stdout(output):
                self.assertEqual(module.main(['--expected-manifest',str(path)]),1)
            self.assertFalse(json.loads(output.getvalue())['requested_software_checks_passed'])

class AtomicReportPublication(unittest.TestCase):
    def test_complete_report_published_without_staging_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'report.json';value={'status':'blocked','production_ready':False}
            module.write_report(path,value);self.assertEqual(json.loads(path.read_text()),value)
            self.assertEqual(list(Path(folder).iterdir()),[path]);self.assertEqual(path.stat().st_nlink,1)
    @unittest.skipUnless(os.name == 'posix', 'POSIX mode check; Windows ACL acceptance is separate')
    def test_posix_report_permissions_remain_private(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'report.json'
            module.write_report(path,{'status':'blocked','production_ready':False})
            self.assertEqual(path.stat().st_mode&0o777,0o600)
    def test_invalid_json_value_creates_no_output(self):
        for value in ({'invalid':object()},{'invalid':float('nan')}):
            with tempfile.TemporaryDirectory() as folder:
                with self.assertRaises((TypeError,ValueError)):module.write_report(Path(folder)/'report.json',value)
                self.assertEqual(list(Path(folder).iterdir()),[])
    def test_fsync_failure_cleans_staging_without_report(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(module.os,'fsync',side_effect=OSError('synthetic sync failure')):
            with self.assertRaises(OSError):module.write_report(Path(folder)/'report.json',{'status':'blocked'})
            self.assertEqual(list(Path(folder).iterdir()),[])
    def test_publication_failure_cleans_staging_without_report(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(module.os,'link',side_effect=OSError('synthetic publish failure')):
            with self.assertRaises(OSError):module.write_report(Path(folder)/'report.json',{'status':'blocked'})
            self.assertEqual(list(Path(folder).iterdir()),[])
    def test_racing_report_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'report.json';original=module.os.link
            def race(source,destination,**kw):Path(destination).write_text('preserve existing');return original(source,destination,**kw)
            with patch.object(module.os,'link',side_effect=race):
                with self.assertRaises(FileExistsError):module.write_report(path,{'status':'blocked'})
            self.assertEqual(path.read_text(),'preserve existing');self.assertEqual(list(Path(folder).iterdir()),[path])
    def test_symlink_report_target_is_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'target';target.write_text('preserve');path=Path(folder)/'report.json';path.symlink_to(target)
            with self.assertRaises(FileExistsError):module.write_report(path,{'status':'blocked'})
            self.assertTrue(path.is_symlink());self.assertEqual(target.read_text(),'preserve')

if __name__=='__main__':unittest.main()
