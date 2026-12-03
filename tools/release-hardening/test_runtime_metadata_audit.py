import importlib.util,json,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('runtime_audit',Path(__file__).with_name('audit-runtime-metadata.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def test_arguments_and_environment_never_appear_in_report(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'project';root.mkdir();proc=Path(d)/'proc';proc.mkdir();p=proc/'123';p.mkdir()
            marker=b'SYNTHETIC_PRIVATE_VALUE_FOR_REDACTION'
            (p/'cmdline').write_bytes(str(root).encode()+b'\0'+marker)
            (p/'environ').write_bytes(b'PRIVATE_KEY='+marker)
            (p/'limits').write_text('Max core file size        0 unlimited bytes\n')
            report=m.audit(root,proc,inspect=lambda raw:['SYNTHETIC_MATCH'] if marker in raw else [])
            self.assertEqual(len(report['processes'][0]['findings']),2)
            self.assertNotIn(marker.decode(),json.dumps(report));self.assertFalse(report['process_memory_inspected'])
            self.assertEqual(report['processes'][0]['gaps'],[])
    def test_unreadable_metadata_and_enabled_core_dumps_are_gaps(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'project';root.mkdir();proc=Path(d)/'proc';proc.mkdir();p=proc/'123';p.mkdir()
            (p/'cmdline').write_bytes(str(root).encode());(p/'limits').write_text('Max core file size unlimited unlimited bytes\n')
            r=m.audit(root,proc,inspect=lambda _:[])
            self.assertEqual(set(r['processes'][0]['gaps']),{'ENVIRONMENT_UNREADABLE_OR_OVER_LIMIT','CORE_DUMP_SOFT_LIMIT_NOT_ZERO'})
            self.assertFalse(r['universal_secret_absence_proven'])
    def test_unrelated_process_environment_is_not_read(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'project';root.mkdir();proc=Path(d)/'proc';proc.mkdir();p=proc/'123';p.mkdir()
            (p/'cmdline').write_bytes(b'unrelated-service')
            self.assertEqual(m.audit(root,proc,inspect=lambda _:self.fail('unrelated scan'))['processes'],[])
