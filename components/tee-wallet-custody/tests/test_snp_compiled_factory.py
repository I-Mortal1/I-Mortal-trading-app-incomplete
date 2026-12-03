"""Real compiled factory acceptance with software root/TPM fixtures only."""
import base64
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.snp_runtime import SnpTradingRuntime, _factory_implementation
import imortal_custody.snp_runtime as runtime_module
import test_snp_runtime as fixtures


class CompiledFactoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if importlib.util.find_spec('Cython') is None or shutil.which('gcc') is None:
            raise unittest.SkipTest('Cython and GCC required for actual compiled-artifact acceptance')
        fixtures.SnpRuntimeTests.setUpClass()
        cls.build=tempfile.TemporaryDirectory(prefix='imortal-compiled-factory-')
        work=Path(cls.build.name);cls.name='_imortal_wallet_compiled_fixture'
        source=work/(cls.name+'.pyx')
        source.write_text('from contextlib import contextmanager\nworkflow = None\n'
                          'def configure(value):\n    global workflow\n    workflow = value\n'
                          '@contextmanager\ndef factory():\n    yield workflow\n')
        setup=work/'setup.py'
        setup.write_text('from setuptools import setup\nfrom Cython.Build import cythonize\n'
                         "setup(ext_modules=cythonize('"+source.name+"',compiler_directives={'language_level':3,'binding':True}))\n")
        try:
            result=subprocess.run([sys.executable,str(setup),'build_ext','--inplace'],cwd=work,capture_output=True,timeout=90)
            if result.returncode:raise RuntimeError('Compiled fixture build failed')
            cls.binary=next(p for p in work.iterdir() if p.name.startswith(cls.name) and p.suffix=='.so')
            source.unlink()
        except BaseException:
            cls.build.cleanup();raise

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        self.fixture=fixtures.SnpRuntimeTests();self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        target=self.fixture.root/self.binary.name;shutil.copyfile(self.binary,target)
        specification=importlib.util.spec_from_file_location(self.name,target)
        self.module=importlib.util.module_from_spec(specification)
        sys.modules[self.name]=self.module
        self.addCleanup(lambda:sys.modules.pop(self.name,None))
        specification.loader.exec_module(self.module)
        self.module.configure(self.fixture.f.f.workflow)
        self.fixture.arguments['workflow_factory']=self.module.factory
        wire=self.fixture.arguments['release_wire']
        wire['payload']['files'][target.name]=hashlib.sha256(target.read_bytes()).hexdigest()
        wire['signature']=base64.urlsafe_b64encode(self.fixture.release_key.sign(canonical(wire['payload']))).decode().rstrip('=')
        self.target=target

    def test_source_free_factory_executes_only_through_existing_root_and_attestation(self):
        self.assertEqual(_factory_implementation(self.module.factory),self.target)
        runtime=SnpTradingRuntime(**self.fixture.arguments)
        result=runtime.handle(canonical(self.fixture.body),self.fixture.f.fingerprint)
        self.assertEqual(result['result'],{'id':'order-1'})
        with self.assertRaises(CustodyDenied):runtime.handle(canonical(self.fixture.body),self.fixture.f.fingerprint)
        self.assertEqual(self.fixture.f.f.effects,1)

    def test_compiled_artifact_missing_from_signed_manifest_is_denied(self):
        wire=self.fixture.arguments['release_wire']
        del wire['payload']['files'][self.target.name]
        wire['signature']=base64.urlsafe_b64encode(self.fixture.release_key.sign(canonical(wire['payload']))).decode().rstrip('=')
        with self.assertRaises(CustodyDenied):SnpTradingRuntime(**self.fixture.arguments)
        self.assertEqual(self.fixture.f.f.effects,0)

    def test_writable_compiled_artifact_is_denied(self):
        def status(path):
            return types.SimpleNamespace(f_flag=0 if Path(path)==self.target else os.ST_RDONLY)
        with patch.object(runtime_module.os,'statvfs',side_effect=status):
            with self.assertRaises(CustodyDenied):SnpTradingRuntime(**self.fixture.arguments)
        self.assertEqual(self.fixture.f.f.effects,0)

    def test_compiled_artifact_changed_after_construction_is_denied_before_execution(self):
        runtime=SnpTradingRuntime(**self.fixture.arguments)
        with self.target.open('ab') as f:f.write(b'changed-signed-artifact')
        with self.assertRaises(CustodyDenied):runtime.handle(canonical(self.fixture.body),self.fixture.f.fingerprint)
        self.assertEqual(self.fixture.f.f.effects,0)

    def test_unregistered_or_wrong_origin_factory_is_denied(self):
        specification=self.module.__spec__
        original=specification.origin
        specification.origin=str(self.target)+'.other'
        try:
            with self.assertRaises(ValueError):_factory_implementation(self.module.factory)
        finally:specification.origin=original
        factory=self.module.factory;self.module.factory=None
        with self.assertRaises(ValueError):_factory_implementation(factory)
