"""I_Mortal public path vectors and synthetic package integration only."""
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile
import private_material as policy

HERE=Path(__file__).parent
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,HERE/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

class Tests(unittest.TestCase):
    def setUp(self):self.vectors=json.loads((HERE/'production-member-vectors.json').read_bytes())
    def test_escaped_operator_json_markers_are_denied(self):
        for marker in ('OPERATOR_ORIGIN_BINDING_INVALID',
                       'imortal-operator-instruction-origin-requirements-v1',
                       'I_Mortal operator instruction origin acceptance'):
            escaped = ''.join(chr(92) + f'u{ord(char):04x}' for char in marker)
            content = ('{"value":"' + escaped + '"}').encode('ascii')
            for prefix in (b'', b'\xef\xbb\xbf'):
                with self.subTest(marker=marker, prefix=prefix), self.assertRaisesRegex(
                    ValueError, '^DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE$'
                ):
                    policy.assert_no_diagnostic_content(prefix + content)
        policy.assert_no_diagnostic_content(br'{"value":"\u0061"}')

    def test_allowed_public_names(self):
        for name in self.vectors['allowed']:policy.assert_production_member_name(name)
    def test_diagnostic_names_rejected(self):
        for name in self.vectors['diagnostic']:
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE$'):policy.assert_production_member_name(name)
    def test_unicode_path_limit_counts_utf8_bytes(self):
        segment = chr(0x00e9) * 63 + 'a'
        name = (segment + '/') * 32
        policy.assert_production_member_name(name[:-1] + 'b')
        with self.assertRaisesRegex(ValueError, '^PRODUCTION_MEMBER_PATH_REQUIRED$'):
            policy.assert_production_member_name(name + 'b')
        expanded = 'assets/' + chr(0xfdfa) * 300 + '.js'
        self.assertLess(len(expanded.encode('utf-8')), 4096)
        with self.assertRaisesRegex(ValueError, '^PRODUCTION_MEMBER_PATH_REQUIRED$'):
            policy.assert_production_member_name(expanded)

    def test_ambiguous_paths_rejected(self):
        for name in self.vectors['invalid']:
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'^PRODUCTION_MEMBER_PATH_REQUIRED$'):policy.assert_production_member_name(name)
    def test_apk_and_aab_reject_diagnostic_before_content_scan(self):
        module=load('I_Mortal_production_android','android_archive.py')
        for inspect in (module.inspect_apk,module.inspect_aab):
            data=io.BytesIO()
            with zipfile.ZipFile(data,'w') as archive:archive.writestr('assets/fixtures/public.json','{}')
            with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE$'):inspect(data.getvalue())
    def test_android_compatibility_aliases_conflict_before_payload_scan(self):
        module = load('I_Mortal_android_topology_alias', 'android_archive.py')
        fullwidth_a = chr(0xff41)
        for inspect in (module.inspect_apk, module.inspect_aab):
            for names, reason in (
                (('assets/plain', fullwidth_a + 'ssets/plain'), 'APK_MEMBER_PATH_INVALID'),
                (('assets/plain', fullwidth_a + 'ssets/plain/child'), 'APK_MEMBER_TOPOLOGY_CONFLICT'),
                (('assets//',), 'APK_MEMBER_PATH_INVALID'),
            ):
                data = io.BytesIO()
                with zipfile.ZipFile(data, 'w') as archive:
                    for name in names:
                        archive.writestr(name, '')
                with self.subTest(names=names), mock.patch.object(zipfile.ZipFile, 'open') as read:
                    with self.assertRaisesRegex(ValueError, '^' + reason + '$'):
                        inspect(data.getvalue())
                    read.assert_not_called()

    def test_android_private_path_aliases_fail_before_payload_reads(self):
        module = load('I_Mortal_android_private_alias', 'android_archive.py')
        fullwidth_e = chr(0xff45)
        fullwidth_p = chr(0xff50)
        for inspect in (module.inspect_apk, module.inspect_aab):
            for name in ('assets/.' + fullwidth_e + 'nv/settings',
                         'assets/cr' + fullwidth_e + 'dentials.json',
                         'assets/public.' + fullwidth_p + 'em'):
                data = io.BytesIO()
                with zipfile.ZipFile(data, 'w') as archive:
                    archive.writestr('assets/ordinary.txt', 'public fixture')
                    archive.writestr(name, 'public placeholder')
                with self.subTest(name=name), mock.patch.object(zipfile.ZipFile, 'open') as read:
                    with self.assertRaisesRegex(ValueError, '^APK_PRIVATE_OR_SOURCE_MEMBER_REJECTED$'):
                        inspect(data.getvalue())
                    read.assert_not_called()

    def test_desktop_publish_applies_normalized_private_and_text_names(self):
        module = load('I_Mortal_desktop_aliases', 'dotnet_release_inputs.py')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            alias = root / ('.' + chr(0xff45) + 'nv')
            alias.mkdir()
            with mock.patch.object(module, 'read_regular') as read:
                with self.assertRaisesRegex(ValueError, '^PRIVATE_OR_SOURCE_PUBLISH_FILE$'):
                    module.audit_publish(root)
                read.assert_not_called()
            alias.rmdir()
            alias = root / ('public.' + chr(0xff4a) + 'son')
            alias.write_bytes(b'{}')
            self.assertEqual(module.audit_publish(root)['text_files_checked'], 1)
            (root / 'public.json').write_bytes(b'{}')
            with mock.patch.object(module, 'read_regular') as read:
                with self.assertRaisesRegex(ValueError, '^PUBLISH_BOUNDS_OR_LINK$'):
                    module.audit_publish(root)
                read.assert_not_called()

    def test_desktop_publish_rejects_test_assembly_before_binary_skip(self):
        module=load('I_Mortal_production_dotnet','dotnet_release_inputs.py')
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory);(path/'I_Mortal.Tests.dll').write_bytes(b'public diagnostic placeholder')
            with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE$'):module.audit_publish(path)
    def test_android_rejects_unselected_and_operator_paths_before_content(self):
        module=load('I_Mortal_unselected_android','android_archive.py')
        for name in ('assets/I_Mortal-journal-checkpoint-candidate/binding.py',
                     'assets/artifacts/public.json','assets/run-after-approval.py'):
            for inspect in (module.inspect_apk,module.inspect_aab):
                data=io.BytesIO()
                with zipfile.ZipFile(data,'w') as archive:archive.writestr(name,'{}')
                with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE$'):inspect(data.getvalue())
    def test_desktop_rejects_current_diagnostic_binaries(self):
        module=load('I_Mortal_current_diagnostic_dotnet','dotnet_release_inputs.py')
        for name in ('I_Mortal.CheckpointReceiptDiagnostic.dll','I_Mortal.SqlRoundtripDiagnostic.exe'):
            with tempfile.TemporaryDirectory() as directory:
                path=Path(directory);(path/name).write_bytes(b'public fixture only')
                with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE$'):module.audit_publish(path)
    def test_flattened_clock_candidates_rejected_in_packages(self):
        android=load('I_Mortal_flattened_android','android_archive.py')
        desktop=load('I_Mortal_flattened_dotnet','dotnet_release_inputs.py')
        for name in ('I_Mortal_clock_retirement_channel_receiver.cpython-312-x86_64-linux-gnu.so',
                     'I_MortalClockRetirementChannelClient.dll'):
            data=io.BytesIO()
            with zipfile.ZipFile(data,'w') as archive:archive.writestr('lib/'+name,b'public fixture only')
            for inspect in (android.inspect_apk,android.inspect_aab):
                with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE$'):inspect(data.getvalue())
            with tempfile.TemporaryDirectory() as directory:
                path=Path(directory);(path/name).write_bytes(b'public fixture only')
                with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE$'):desktop.audit_publish(path)
    def test_current_provider_fixtures_rejected_in_android_packages(self):
        android=load('I_Mortal_provider_fixture_android','android_archive.py')
        for name in ('assets/fixture.mjs','base/assets/prior-reader.mjs','assets/deny-private-apis.mjs'):
            data=io.BytesIO()
            with zipfile.ZipFile(data,'w') as archive:archive.writestr(name,b'public fixture only')
            for inspect in (android.inspect_apk,android.inspect_aab):
                with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE$'):inspect(data.getvalue())
    def test_current_provider_fixtures_rejected_in_desktop_publish(self):
        desktop=load('I_Mortal_provider_fixture_dotnet','dotnet_release_inputs.py')
        for name in ('fixture.mjs','prior-options.mjs','public-returning-gate.mjs'):
            with tempfile.TemporaryDirectory() as directory:
                path=Path(directory);(path/name).write_bytes(b'public fixture only')
                with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_MEMBER_IN_PRODUCTION_RELEASE$'):desktop.audit_publish(path)
    def test_renamed_diagnostic_content_rejected_in_all_text_encodings(self):
        vectors=json.loads((HERE/'diagnostic-content-vectors.json').read_bytes())
        for marker in vectors['markers']:
            for encoding in ('utf-8','utf-16-le','utf-16-be'):
                with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE$'):
                    policy.assert_public_content('storage.mjs',('throw Error("'+marker+'");').encode(encoding))
    def test_renamed_diagnostic_content_rejected_in_synthetic_packages(self):
        android=load('I_Mortal_content_android','android_archive.py')
        desktop=load('I_Mortal_content_dotnet','dotnet_release_inputs.py')
        raw=b'export const canonical=()=>{throw Error("STORAGE_DOUBLE_UNUSED");};'
        data=io.BytesIO()
        with zipfile.ZipFile(data,'w') as archive:archive.writestr('assets/storage.mjs',raw)
        for inspect in (android.inspect_apk,android.inspect_aab):
            with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE$'):inspect(data.getvalue())
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory);(path/'storage.mjs').write_bytes(raw)
            with self.assertRaisesRegex(ValueError,'^DIAGNOSTIC_CONTENT_IN_PRODUCTION_RELEASE$'):desktop.audit_publish(path)
    def test_ordinary_public_content_remains_allowed(self):
        vectors=json.loads((HERE/'diagnostic-content-vectors.json').read_bytes())
        for text in vectors['ordinary']:policy.assert_public_content('runtime.mjs',text.encode())
    def test_diagnostic_content_guard_rejects_active_objects_without_coercion(self):
        class Active:
            def __bytes__(self):raise AssertionError('HOOK')
        with self.assertRaisesRegex(ValueError,'^BOUNDED_DIAGNOSTIC_CONTENT_REQUIRED$'):policy.assert_no_diagnostic_content(Active())
    def test_private_handoff_content_checks_do_not_apply_production_name_policy(self):
        policy.assert_public_content('fixtures/public.json',b'{}')
    def test_input_objects_rejected_without_coercion(self):
        class Active:
            def __str__(self):raise AssertionError('COERCION')
        with self.assertRaisesRegex(ValueError,'^PRODUCTION_MEMBER_PATH_REQUIRED$'):policy.assert_production_member_name(Active())

if __name__=='__main__':unittest.main()
