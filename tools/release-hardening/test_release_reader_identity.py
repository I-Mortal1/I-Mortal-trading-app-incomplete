"""I_Mortal public-file release reader tests; no keys/builds/tool execution."""
import importlib.util,os,stat,tempfile,unittest
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('release_reader',Path(__file__).with_name('dotnet_release_inputs.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
FIELDS=('st_dev','st_ino','st_size','st_mtime_ns','st_mode','st_nlink','st_ctime_ns')
def changed(info,field):
    values={name:getattr(info,name) for name in FIELDS};values[field]+=1
    return SimpleNamespace(**values)
class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve();self.path=self.root/'public.bin'
        self.data=b'I_Mortal\r\npublic\x1a\x00\xff';self.path.write_bytes(self.data)
    def test_binary_bytes_and_exact_limit(self):self.assertEqual(m.read_regular(self.path,len(self.data)),self.data)
    def test_source_roster_errors_stop_before_source_reads(self):
        manifest = self.root / 'sources.txt'
        source = self.root / 'fixture.cs'
        for second, code in ((source, 'SOURCE_MANIFEST_INVALID'),
                             (self.root / 'fixture.bin', 'CSHARP_SOURCE_REQUIRED')):
            raw = (str(source) + '\n' + str(second) + '\n').encode()
            with self.subTest(code=code), patch.object(m, 'read_regular', return_value=raw) as reader:
                with self.assertRaisesRegex(ValueError, '^' + code + '$'):
                    m.audit_sources(manifest)
                reader.assert_called_once_with(manifest, 1024 * 1024)

    def test_source_size_budget_is_checked_before_payload_reads(self):
        sources = [self.root / name for name in ('A.cs', 'B.cs')]
        for path in sources:
            path.write_bytes(b'public')
        manifest = self.root / 'sources.txt'
        manifest.write_text('\n'.join(map(str, sources)))
        with patch.object(m, 'MAX_SOURCE_TOTAL_BYTES', 11), patch.object(m, 'read_regular', wraps=m.read_regular) as reader:
            with self.assertRaisesRegex(ValueError, '^SOURCE_TOTAL_BOUNDS$'):
                m.audit_sources(manifest)
            reader.assert_called_once_with(manifest, 1024 * 1024)

    def test_source_roster_and_manifest_drift_deny_after_scan(self):
        manifest = self.root / 'sources.txt'
        source = self.root / 'Fixture.cs'
        for changed in (source, manifest):
            source.write_text('class Fixture {}')
            manifest.write_text(str(source))
            original = m.material.assert_public_content

            def scan(name, data):
                original(name, data)
                with changed.open('ab') as stream:
                    stream.write(b' ')

            with self.subTest(changed=changed.name), patch.object(m.material, 'assert_public_content', side_effect=scan):
                with self.assertRaisesRegex(ValueError, '^SOURCE_INPUTS_CHANGED_DURING_AUDIT$'):
                    m.audit_sources(manifest)

    def test_source_manifest_rejects_invisible_separators_before_reads(self):
        manifest = self.root / 'sources.txt'
        source = str(self.root / 'fixture.cs')
        for character in ('\r', chr(0x85), chr(0x2028), chr(0x2029), chr(0x202e)):
            raw = (source + character + source).encode('utf-8')
            with self.subTest(code=ord(character)), patch.object(m, 'read_regular', return_value=raw) as reader:
                with self.assertRaisesRegex(ValueError, '^SOURCE_MANIFEST_INVALID$'):
                    m.audit_sources(manifest)
                reader.assert_called_once_with(manifest, 1024 * 1024)

    def test_network_and_windows_device_anchors_are_denied_lexically(self):
        backslash = chr(92)
        for name in ('//fixture-host/share/source.cs', '//?/C:/fixture/source.cs',
                     backslash * 2 + '.' + backslash + 'PIPE' + backslash + 'fixture'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, '^LOCAL_RELEASE_PATH_REQUIRED$'):
                m._require_local_path(PureWindowsPath(name))
        m._require_local_path(PureWindowsPath('C:/workspace with spaces/source.cs'))

    def test_final_symlink_denied_before_resolution(self):
        link = SimpleNamespace(st_mode=stat.S_IFLNK)
        original = Path.lstat
        with patch.object(Path, 'lstat', lambda path: link if path == self.path else original(path)), patch.object(Path, 'resolve') as resolve:
            with self.assertRaisesRegex(ValueError, '^UNLINKED_INPUT_REQUIRED$'):
                m.read_regular(self.path, 64)
            resolve.assert_not_called()

    def test_linked_parent_denied_before_child_lookup(self):
        parent = self.root / 'alias'
        child = parent / 'nested' / 'fixture.cs'
        original = Path.lstat

        def lstat(path):
            if path == parent:
                return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
            if parent in path.parents:
                raise AssertionError('looked up child of a linked parent')
            return original(path)

        with patch.object(Path, 'lstat', lstat), patch.object(Path, 'resolve') as resolve:
            with self.assertRaisesRegex(ValueError, '^UNLINKED_INPUT_REQUIRED$'):
                m.read_regular(child, 64)
            resolve.assert_not_called()

    def test_private_source_paths_deny_before_filesystem_lookup(self):
        manifest = self.root / 'sources.txt'
        for directory in ('Protected Security', 'Secrets.', 'cr' + chr(0xff45) + 'dentials'):
            source = self.root / directory / 'fixture.cs'
            raw = str(source).encode('utf-8')
            with self.subTest(directory=directory), patch.object(m, 'read_regular', return_value=raw):
                with patch.object(Path, 'lstat') as lookup, self.assertRaisesRegex(ValueError, '^PRIVATE_SOURCE_PATH_DENIED$'):
                    m.audit_sources(manifest)
                lookup.assert_not_called()

    def test_private_audit_roots_deny_before_lookup(self):
        with patch.object(Path, 'lstat') as lookup, patch.object(m, 'read_regular') as read:
            for operation, path in (
                (m.audit_sources, self.root / 'private-review' / 'sources.txt'),
                (m.audit_publish, self.root / 'Secrets.'),
                (m.audit_sources, self.root / 'sources.txt:stream'),
            ):
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, '^PRIVATE_SOURCE_PATH_DENIED$'):
                    operation(path)
            lookup.assert_not_called()
            read.assert_not_called()

        (self.root / 'credentials').mkdir()
        with patch.object(m, 'read_regular') as read:
            with self.assertRaisesRegex(ValueError, '^PRIVATE_OR_SOURCE_PUBLISH_FILE$'):
                m.audit_publish(self.root)
            read.assert_not_called()


    def test_preflight_identity_mismatch_is_denied_before_open(self):
        expected = m._metadata(self.path.lstat())
        replacement = self.root / 'replacement.bin'
        replacement.write_bytes(self.data)
        replacement.replace(self.path)
        with patch.object(m.os, 'open') as opened:
            with self.assertRaisesRegex(ValueError, 'PUBLISH_TREE_CHANGED_DURING_AUDIT'):
                m.read_regular(self.path, len(self.data), expected_metadata=expected)
            opened.assert_not_called()

    def test_final_path_identity_changes_denied(self):
        original=Path.lstat
        for field in FIELDS[:-1]:
            calls=[]
            def lstat(path,*args,**kwargs):
                value=original(path,*args,**kwargs)
                if path==self.path:
                    calls.append(1)
                    if len(calls)==2:return changed(value,field)
                return value
            with self.subTest(field=field),patch.object(Path,'lstat',lstat):
                with self.assertRaisesRegex(ValueError,'INPUT_CHANGED'):m.read_regular(self.path,64)
    def test_open_handle_changes_denied(self):
        original=m.os.fstat
        for field in FIELDS:
            calls=[]
            def fstat(fd):
                value=original(fd);calls.append(1)
                return changed(value,field) if len(calls)==2 else value
            with self.subTest(field=field),patch.object(m.os,'fstat',fstat):
                with self.assertRaisesRegex(ValueError,'INPUT_CHANGED'):m.read_regular(self.path,64)
    def test_short_read_denied(self):
        original=m.os.fdopen
        class Short:
            def __init__(self,fd,*args):self.stream=original(fd,*args)
            def __enter__(self):return self
            def read(self,count):return self.stream.read(count)[:-1]
            def __exit__(self,*args):self.stream.close()
        with patch.object(m.os,'fdopen',Short):
            with self.assertRaisesRegex(ValueError,'INPUT_CHANGED'):m.read_regular(self.path,64)
    def test_hardlink_and_oversize_denied(self):
        with self.assertRaises(ValueError):m.read_regular(self.path,1)
        os.link(self.path,self.root/'public-link.bin')
        with self.assertRaises(ValueError):m.read_regular(self.path,64)
if __name__=='__main__':unittest.main()
