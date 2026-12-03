"""Synthetic packaging boundaries only; never runtime or release acceptance."""
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('account_packager',Path(__file__).with_name('package-account-access.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);(self.root/'artifacts').mkdir()
        self.output=self.root/'artifacts/output';self.inject=None;self.transformed_count=1
        raw=b'synthetic public binary fixture';pin=hashlib.sha256(raw).hexdigest()
        self.write('deployment/registration-core/activation/titan-mail.pending.json',dict(software_evidence_report='artifacts/core/verification.json'))
        self.write('artifacts/core/compiled-candidate/inventory.json',dict(profile='all',release_approved=False,artifacts={'fixture.so':pin}))
        self.write('artifacts/core/compiled-candidate/fixture.so',raw)
        self.write('native-plan',dict(software_evidence_report='artifacts/native/verification.json'))
        self.write('artifacts/native/verification.json',dict(transformed_module_sha256=dict.fromkeys(m.base.MANAGED,pin)))
        for name in m.base.MANAGED:self.write('artifacts/native/obfuscated-candidate/'+name,raw)
        self.write('components/account-authentication-host/wwwroot/app.js',b'/* public source fixture */')
        def read(root,name,limit):
            path=root/name
            if path.resolve()!=path or not path.is_file():raise ValueError('REGULAR_FIXTURE_REQUIRED')
            data=path.read_bytes()
            if len(data)>limit:raise ValueError('BOUNDED_FIXTURE_REQUIRED')
            return data
        mail=SimpleNamespace(public_file=read,document=lambda root,name:json.loads(read(root,name,1024*1024)))
        self.review=SimpleNamespace(mail=mail,PLAN='native-plan',check=lambda root:dict(evidence_consistent=True))
    def write(self,name,data):
        path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True)
        data=json.dumps(data).encode() if isinstance(data,dict) else data
        path.write_bytes(data);return hashlib.sha256(data).hexdigest()
    def execute(self,command,**kwargs):
        if command[0]=='node':
            folder=Path(command[command.index('--output')+1]);files={}
            files['app.js']=self.write(str((folder/'wwwroot/app.js').relative_to(self.root)),b'/* synthetic transformed fixture */')
            if self.inject:
                files[self.inject]=self.write(str((folder/'wwwroot'/self.inject).relative_to(self.root)),b'synthetic excluded content')
            row=dict(protocol='imortal-web-hardening-inventory-v2',tool=dict(name='esbuild',version='0.28.2'),
                obfuscator=dict(name='javascript-obfuscator',version='5.9.0'),files=files,obfuscatedFiles=['app.js'],transformedFiles=self.transformed_count)
            for flag in ('sourceMapsPublished','signingPerformed','workloadAttested','productionReady','liveSigningEnabled'):row[flag]=False
            self.write(str((folder/'hardening-inventory.json').relative_to(self.root)),row)
            return SimpleNamespace(returncode=0)
        return SimpleNamespace(returncode=1,stdout='',stderr='This authentication host uses volatile development storage and must not run in production.')
    def package(self):
        # Service provenance has its own compiled-byte tests. This fixture isolates
        # the browser output guard and cannot establish authentic service evidence.
        with patch.object(m.services,'select',return_value=({},{})):
            return m.package(self.root,self.output,self.review,self.execute)
    def test_public_fixture_remains_unapproved(self):
        report=self.package()
        self.assertFalse(report['release_approved']);self.assertFalse(report['production_ready'])
        self.assertFalse(report['registration_activated']);self.assertFalse(report['live_signing_enabled'])
    def test_incomplete_or_boolean_transformation_count_is_denied(self):
        for index,count in enumerate((0,True,2,None)):
            with self.subTest(count=count):
                self.output=self.root/'artifacts'/('bad-count-'+str(index));self.transformed_count=count
                with self.assertRaisesRegex(ValueError,'EXACT_BROWSER_TRANSFORMATION_COUNT_REQUIRED'):self.package()
                self.assertFalse((self.output/'account-access-manifest.json').exists())

    def test_declared_compressed_source_map_is_denied(self):
        self.inject='app.js.map.gz'
        with self.assertRaisesRegex(ValueError,'PRIVATE_OR_SOURCE_ARTIFACT_DENIED'):self.package()
        self.assertFalse((self.output/'account-access-manifest.json').exists())
    def test_declared_environment_file_is_denied(self):
        self.inject='.env.production'
        with self.assertRaisesRegex(ValueError,'PRIVATE_OR_SOURCE_ARTIFACT_DENIED'):self.package()
        self.assertFalse((self.output/'account-access-manifest.json').exists())
    def test_declared_unknown_payload_is_denied(self):
        self.inject='unknown.payload'
        with self.assertRaisesRegex(ValueError,'PRIVATE_OR_SOURCE_ARTIFACT_DENIED'):self.package()
        self.assertFalse((self.output/'account-access-manifest.json').exists())
    def test_declared_java_source_is_denied(self):
        self.inject='worker.java'
        with self.assertRaisesRegex(ValueError,'PRIVATE_OR_SOURCE_ARTIFACT_DENIED'):self.package()
        self.assertFalse((self.output/'account-access-manifest.json').exists())

if __name__=='__main__':unittest.main()
