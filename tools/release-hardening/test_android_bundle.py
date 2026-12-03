"""I_Mortal synthetic bundle checks; no key generation, Gradle or app execution."""
import base64,hashlib,importlib.util,io,json,stat,tempfile,unittest,zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
m=load('I_Mortal_aab_tests','audit-android-bundle.py')
single=load('I_Mortal_apk_freshness_tests','audit-android-apk.py')
BASE={'BundleConfig.pb':b'PUBLIC CONFIG FIXTURE','base/manifest/AndroidManifest.xml':b'PUBLIC MANIFEST',
      'base/dex/classes.dex':b'dex\nPUBLIC FIXTURE'}
def bundle(extra=(),omit=()):
    output=io.BytesIO()
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED)as archive:
        for name,raw in BASE.items():
            if name not in omit:archive.writestr(name,raw)
        for name,raw in extra:archive.writestr(name,raw)
    return output.getvalue()
class Tests(unittest.TestCase):
    def test_private_android_audit_paths_deny_before_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            denied = root / ('S' + chr(0xff45) + 'crets.') / 'candidate.apk'
            with patch.object(Path, 'resolve') as resolve:
                for operation, args in (
                    (single.audit, (denied, '0' * 64, root / 'report.json')),
                    (m.audit, (root / 'public.aab', denied.with_suffix('.json'))),
                    (single.reader.read_apk, (denied,)),
                ):
                    with self.subTest(operation=operation.__name__):
                        with self.assertRaisesRegex(ValueError, '^PRIVATE_SOURCE_PATH_DENIED$'):
                            operation(*args)
                resolve.assert_not_called()

    def test_android_linked_parent_denies_before_child_lookup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            linked = root / 'alias'
            child = linked / 'nested' / 'public.apk'
            original = Path.lstat

            def lstat(path):
                if path == linked:
                    return SimpleNamespace(st_mode=stat.S_IFLNK)
                if linked in path.parents:
                    raise AssertionError('looked up a child of the linked path')
                return original(path)

            with patch.object(Path, 'lstat', lstat), patch.object(Path, 'resolve') as resolve:
                with self.assertRaisesRegex(ValueError, '^UNLINKED_INPUT_REQUIRED$'):
                    single.audit(child, '0' * 64, root / 'report.json')
                resolve.assert_not_called()

    def test_android_final_input_and_report_links_deny_before_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            linked = root / 'alias.apk'
            original = Path.lstat

            def lstat(path):
                if path == linked:
                    return SimpleNamespace(st_mode=stat.S_IFLNK)
                return original(path)

            with patch.object(Path, 'lstat', lstat), patch.object(Path, 'resolve') as resolve:
                with self.assertRaisesRegex(ValueError, '^UNLINKED_INPUT_REQUIRED$'):
                    single.audit(linked, '0' * 64, root / 'report.json')
                with self.assertRaisesRegex(ValueError, '^UNLINKED_INPUT_REQUIRED$'):
                    m.audit(root / 'public.aab', linked)
                resolve.assert_not_called()

    def test_batch_inventory_denies_unreadable_subtree_before_apk_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / 'apk'
            reports = root / 'reports'
            blocked = source / 'unreadable'
            blocked.mkdir(parents=True)
            reports.mkdir()
            (source / 'public.apk').write_bytes(b'public placeholder')
            original = single.reader.os.scandir

            def scandir(path):
                if Path(path) == blocked:
                    raise PermissionError('public fixture')
                return original(path)

            with patch.object(single.reader.os, 'scandir', side_effect=scandir):
                with patch.object(single.reader, 'read_apk') as read:
                    with self.assertRaisesRegex(ValueError, '^APK_OUTPUT_ENUMERATION_FAILED$'):
                        single.reader.audit(source, reports)
                    read.assert_not_called()
            self.assertEqual(list(reports.iterdir()), [])

    def test_standalone_reports_refuse_publication_collision(self):
        writer = single.reader.write_json_report
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / 'report.json'
            report.write_bytes(b'prior public report')
            with self.assertRaises(FileExistsError):
                writer(report, {'production_ready': False})
            self.assertEqual(report.read_bytes(), b'prior public report')
            self.assertEqual(list(report.parent.iterdir()), [report])

    def test_report_writer_denies_parent_identity_drift_before_publication(self):
        writer = single.reader
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory).resolve() / 'review.json'
            original = Path.lstat
            first = True

            def lstat(path):
                nonlocal first
                observed = original(path)
                if path != report.parent:
                    return observed
                # After staging closes, change only the explicit parent identity check.
                if not any(path.glob('.android-report-*')):
                    return observed
                if first:
                    first = False
                    return observed
                return SimpleNamespace(st_dev=observed.st_dev, st_ino=observed.st_ino + 1,
                                       st_mode=observed.st_mode)

            with patch.object(Path, 'lstat', lstat), patch.object(writer.os, 'link') as link:
                with self.assertRaisesRegex(ValueError, '^ANDROID_REPORT_DIRECTORY_CHANGED$'):
                    writer.write_json_report(report, {'production_ready': False})
                link.assert_not_called()
            self.assertEqual(list(report.parent.iterdir()), [])

    def test_bundle_report_directory_replaced_during_scan_is_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / 'public.aab'
            source.write_bytes(bundle())
            reports = root / 'reports'
            reports.mkdir()
            original = m.archive.inspect_aab

            def scan(raw):
                result = original(raw)
                reports.rename(root / 'previous-reports')
                reports.mkdir()
                return result

            with patch.object(m.archive, 'inspect_aab', side_effect=scan):
                with self.assertRaisesRegex(ValueError, '^ANDROID_REPORT_DIRECTORY_CHANGED$'):
                    m.audit(source, reports / 'report.json')
            self.assertEqual(list(reports.iterdir()), [])

    def test_replaced_staging_file_cannot_be_published(self):
        writer = single.reader
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            report = root / 'review.json'
            replacement = root / 'replacement'
            replacement.write_bytes(b'other writer')
            original = writer.require_unlinked_path

            def swap(path):
                original(path)
                if path == report and replacement.exists():
                    pending = next(root.glob('.android-report-*'), None)
                    if pending is not None:
                        replacement.replace(pending)

            with patch.object(writer, 'require_unlinked_path', side_effect=swap):
                with patch.object(writer.os, 'link') as link:
                    with self.assertRaisesRegex(ValueError, '^ANDROID_STAGED_REPORT_CHANGED$'):
                        writer.write_json_report(report, {'production_ready': False})
                    link.assert_not_called()
            self.assertFalse(report.exists())
            self.assertEqual(next(root.glob('.android-report-*')).read_bytes(), b'other writer')

    def test_staged_readback_checks_expected_identity_before_open(self):
        writer = single.reader
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / 'review.json'
            fixture = b'public fixture'
            path.write_bytes(fixture)
            observed = path.lstat()
            expected = (observed.st_dev, observed.st_ino + 1)
            with patch.object(writer.os, 'open') as opened:
                with self.assertRaisesRegex(ValueError, '^ANDROID_STAGED_REPORT_CHANGED$'):
                    writer._read_snapshot(path, len(fixture), expected_file=expected)
                opened.assert_not_called()

    def test_same_size_staged_report_change_denies_publication(self):
        writer = single.reader
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            report = root / 'review.json'
            original = writer.require_unlinked_path

            def edit(path):
                original(path)
                if path == report:
                    staged = next(root.glob('.android-report-*'), None)
                    if staged is not None:
                        with staged.open('r+b') as stream:
                            stream.write(b'!')

            with patch.object(writer, 'require_unlinked_path', side_effect=edit):
                with patch.object(writer.os, 'link') as link:
                    with self.assertRaisesRegex(ValueError, '^ANDROID_STAGED_REPORT_CHANGED$'):
                        writer.write_json_report(report, {'production_ready': False})
                    link.assert_not_called()
            self.assertEqual(list(root.iterdir()), [])

    def test_report_cleanup_preserves_replacement_file(self):
        writer = single.reader
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            report = root / 'review.json'
            replacement = root / 'replacement'
            replacement.write_bytes(b'other writer')
            replaced_path = None

            def reject_publication(source, destination):
                nonlocal replaced_path
                replaced_path = source
                replacement.replace(source)
                raise OSError('public fixture publication failure')

            with patch.object(writer.os, 'link', side_effect=reject_publication):
                with self.assertRaisesRegex(OSError, 'public fixture publication failure'):
                    writer.write_json_report(report, {'production_ready': False})
            self.assertFalse(report.exists())
            self.assertEqual(replaced_path.read_bytes(), b'other writer')

    def test_single_apk_changed_during_scan_writes_no_report(self):
        with tempfile.TemporaryDirectory()as name:
            root=Path(name).resolve();source=root/'public.apk';report=root/'report.json'
            output=io.BytesIO()
            with zipfile.ZipFile(output,'w')as archive:
                archive.writestr('AndroidManifest.xml',b'PUBLIC');archive.writestr('classes.dex',b'PUBLIC')
            raw=output.getvalue();source.write_bytes(raw);original=single.scanner.inspect_apk
            def inspect(data):
                result=original(data);source.write_bytes(b'PUBLIC CHANGED FIXTURE');return result
            with patch.object(single.scanner,'inspect_apk',side_effect=inspect):
                with self.assertRaisesRegex(ValueError,'APK_INPUT_CHANGED'):
                    single.audit(source,hashlib.sha256(raw).hexdigest(),report)
            self.assertFalse(report.exists())
    def test_minimal_fixture_scans_all_members_without_claiming_validation(self):
        raw=bundle();result=m.archive.inspect_aab(raw)
        self.assertEqual(result['files_checked'],3);self.assertEqual(result['aab_sha256'],hashlib.sha256(raw).hexdigest())
        for flag in ('protobuf_structure_verified','signature_verified','r8_verified','device_tested','production_ready'):
            self.assertIs(result[flag],False)
    def test_each_required_base_member_is_required(self):
        for name in BASE:
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'AAB_CONFIG_BASE_MANIFEST_AND_DEX_REQUIRED'):
                m.archive.inspect_aab(bundle(omit=(name,)))
    def test_apk_layout_is_not_accepted_as_a_bundle(self):
        with self.assertRaises(ValueError):m.archive.inspect_aab(bundle([('AndroidManifest.xml',b'public'),('classes.dex',b'public')],omit=tuple(BASE)))
    def test_source_keys_and_store_mapping_metadata_are_rejected(self):
        for name in ('base/assets/worker.py','base/assets/.env.production','feature/assets/private.key',
                     'BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map',
                     'BUNDLE-METADATA/com.android.tools.build.debugsymbols/arm64-v8a/libpublic.so.sym'):
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'PRIVATE_OR_SOURCE_MEMBER_REJECTED'):
                m.archive.inspect_aab(bundle([(name,b'PUBLIC REJECTION FIXTURE')]))
    def test_encoded_private_shape_canary_is_rejected_without_real_keys(self):
        raw=base64.b64encode(b'{"kty":"OKP","d":"SENSITIVE_TEST_CANARY"}')
        with self.assertRaisesRegex(ValueError,'ENCODED_PRIVATE_MATERIAL_IN_RELEASE'):
            m.archive.inspect_aab(bundle([('base/assets/ordinary.json',json.dumps({'ordinary':raw.decode()}).encode())]))
    def test_traversal_and_noncanonical_paths_rejected(self):
        for name in ('base/../private','/base/private','base\\private','base//private'):
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'MEMBER_PATH_INVALID'):
                if '\\' in name:
                    # Windows ZipFile normalizes backslashes when *writing*.
                    # Patch both equal-length ZIP names so each host receives
                    # the identical malformed central/local header fixture.
                    raw=bundle([('base/private',b'public')])
                    self.assertEqual(raw.count(b'base/private'),2)
                    raw=raw.replace(b'base/private',b'base\\private')
                else:raw=bundle([(name,b'public')])
                m.archive.inspect_aab(raw)
    def test_duplicate_member_rejected(self):
        with self.assertWarns(UserWarning):raw=bundle([('BundleConfig.pb',b'duplicate')])
        with self.assertRaisesRegex(ValueError,'MEMBER_PATH_INVALID'):m.archive.inspect_aab(raw)
    def test_symlink_and_directory_payload_rejected(self):
        entry=zipfile.ZipInfo('base/assets/link');entry.create_system=3;entry.external_attr=(stat.S_IFLNK|0o777)<<16
        with self.assertRaisesRegex(ValueError,'SPECIAL_MEMBER_REJECTED'):m.archive.inspect_aab(bundle([(entry,b'target')]))
        with self.assertRaisesRegex(ValueError,'DIRECTORY_PAYLOAD_REJECTED'):m.archive.inspect_aab(bundle([('base/assets/',b'payload')]))
    def test_oversized_member_rejected(self):
        with self.assertRaisesRegex(ValueError,'MEMBER_BOUNDS'):m.archive.inspect_aab(bundle([('base/assets/large.bin',b'x'*(8*1024**2+1))]))
    def test_fresh_report_and_hash_binding(self):
        with tempfile.TemporaryDirectory()as name:
            root=Path(name).resolve();source=root/'public.aab';source.write_bytes(bundle());report=root/'report.json'
            result=m.audit(source,report);self.assertEqual(json.loads(report.read_bytes())['aab_sha256'],result['aab_sha256'])
            with self.assertRaisesRegex(ValueError,'FRESH_CANONICAL_AAB_REPORT_REQUIRED'):m.audit(source,report)
    def test_bad_bundle_or_changed_input_writes_no_report(self):
        with tempfile.TemporaryDirectory()as name:
            root=Path(name).resolve();source=root/'public.aab';source.write_bytes(b'not a zip');report=root/'report.json'
            with self.assertRaises(ValueError):m.audit(source,report)
            self.assertFalse(report.exists());source.write_bytes(bundle())
            with patch.object(m.snapshot,'read_apk',side_effect=[bundle(),bundle([('base/assets/public.txt',b'changed')])]):
                with self.assertRaisesRegex(ValueError,'AAB_OUTPUT_CHANGED'):m.audit(source,report)
            self.assertFalse(report.exists())
    def test_harness_and_application_template_have_matching_bundle_hooks(self):
        root=Path(__file__).resolve().parents[2];blocks=[]
        for name in ('signing-release-check/build.gradle.kts','imortal-app-release.gradle.kts.example'):
            raw=(root/'components/android'/name).read_text()
            block=raw.split('// I_Mortal_AAB_CONTENT_GUARD_BEGIN')[1].split('// I_Mortal_AAB_CONTENT_GUARD_END')[0]
            blocks.append(block)
            for required in ('SingleArtifact.BUNDLE','inputs.file(bundleFile)','outputs.upToDateWhen { false }','dependsOn(bundleAudit)'):
                self.assertIn(required,block)
        self.assertEqual(*blocks)
if __name__=='__main__':unittest.main()
