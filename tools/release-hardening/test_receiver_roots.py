"""Adversarial offline assembly policy checks; no deployment or device authority."""
import copy,hashlib,importlib.util,json,os,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('receiver_roots',Path(__file__).with_name('assemble_receiver_roots.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.source=self.root/'public';self.source.write_bytes(b'public fixture')
        self.pin=hashlib.sha256(self.source.read_bytes()).hexdigest();self.entries={}

    def test_separate_roots_keep_distinct_libraries(self):
        second=self.root/'other';second.write_bytes(b'other public library');h=m.sha(second.read_bytes())
        m.add(self.entries,'roots/python/lib/libc.so.6',self.source,self.pin)
        m.add(self.entries,'roots/node/lib/libc.so.6',second,h)
        self.assertEqual(len(self.entries),2)

    def test_same_path_different_content_rejected(self):
        m.add(self.entries,'roots/node/module.mjs',self.source,self.pin)
        other=self.root/'other';other.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'COLLISION'):m.add(self.entries,'roots/node/module.mjs',other,m.sha(other.read_bytes()))

    def test_identical_dependency_deduplication_is_explicit(self):
        self.assertTrue(m.add(self.entries,'roots/node/module.mjs',self.source,self.pin))
        self.assertFalse(m.add(self.entries,'roots/node/module.mjs',self.source,self.pin))

    def test_private_or_operator_paths_cannot_be_image_destinations(self):
        for n in ('../escape','/absolute','C:/absolute','a\\b','roots/node/tests/fixture.mjs','roots/node/.env','roots/python/protected security/model','roots/node/private-review/map','roots/node/node_modules/tool'):
            with self.subTest(n=n),self.assertRaises(ValueError):m.add(self.entries,n,self.source,self.pin)
        self.assertEqual(self.entries,{})

    def test_source_pin_checked_before_stage_exists(self):
        out=self.root/'output'
        with self.assertRaises(ValueError):m.stage({'roots/node/public':(self.source,'0'*64)},out)
        self.assertFalse(out.exists())

    def test_source_change_is_not_silently_copied(self):
        m.add(self.entries,'roots/node/public',self.source,self.pin);self.source.write_bytes(b'changed')
        with self.assertRaises(ValueError):m.stage(self.entries,self.root/'output')

    def test_noncanonical_source_denied(self):
        with self.assertRaises(ValueError):m.read(self.root/'folder/../public')

    def test_manifest_size_mismatch_denied(self):
        self.source.chmod(0o444);self.root.chmod(0o555)
        manifest={'files':{'public':{'sha256':self.pin,'size':99,'mode':0o444}}}
        with self.assertRaises(ValueError):m.inventory(self.root,manifest)
        self.root.chmod(0o755);self.source.chmod(0o644)

    def plan(self):
        return dict(protocol='imortal-receiver-full-image-assembly-pending-v1',enabled=False,production_ready=False,live_signing_enabled=False,credential_enrollment_enabled=False,required_component_candidates={k:dict(artifact='artifacts/public/'+k,sha256=self.pin) for k in m.ROLES})

    def test_exact_six_role_plan_required(self):
        p=self.plan();m.validate_roles(p)
        del p['required_component_candidates']['compiled_projection_issuer']
        with self.assertRaises(ValueError):m.validate_roles(p)

    def test_activation_flags_do_not_promote_assembly(self):
        for k in ('enabled','production_ready','live_signing_enabled','credential_enrollment_enabled'):
            p=self.plan();p[k]=True
            with self.subTest(k=k),self.assertRaises(ValueError):m.validate_roles(p)

    def test_source_or_secret_location_is_not_a_pinned_candidate(self):
        for path in ('components/model.py','artifacts/secrets/key','artifacts/../outside'):
            p=self.plan();p['required_component_candidates']['native_bootstrap_factory_archive']['artifact']=path
            with self.assertRaises(ValueError):m.validate_roles(p)

    def test_noncanonical_hash_denied(self):
        for h in ('A'*64,'0'*63,'0'*65,None):
            with self.assertRaises(ValueError):m.pinned(self.source,h)


class PosixTests(unittest.TestCase):
    setUp=Tests.setUp
    def test_exact_readonly_tree_with_declared_empty_mountpoints(self):
        m.add(self.entries,'roots/node/public',self.source,self.pin);out=self.root/'output'
        rows=m.stage(self.entries,out,['roots/node/proc','roots/node/etc/empty-certs']);m.tree(out,rows,['roots/node/proc','roots/node/etc/empty-certs'])
        self.assertEqual((out/'roots/node/public').stat().st_mode&0o777,0o444)

    def test_unlisted_extra_file_is_rejected(self):
        out=self.root/'output';rows=m.stage({'public':(self.source,self.pin)},out);out.chmod(0o755);(out/'extra').write_bytes(b'extra');out.chmod(0o555)
        with self.assertRaises(ValueError):m.tree(out,rows)

    def test_symlink_source_is_rejected(self):
        link=self.root/'link';link.symlink_to(self.source)
        with self.assertRaises(ValueError):m.read(link)

    def test_existing_output_is_preserved(self):
        out=self.root/'output';out.mkdir();(out/'sentinel').write_bytes(b'preserve')
        with self.assertRaises(FileExistsError):m.stage({'public':(self.source,self.pin)},out)
        self.assertEqual((out/'sentinel').read_bytes(),b'preserve')

if __name__=='__main__':unittest.main()
