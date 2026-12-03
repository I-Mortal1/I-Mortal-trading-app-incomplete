"""I_Mortal static rule fixtures are PARSED, never executed or imported."""
from pathlib import Path
import sys,unittest
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'deployment/production-completion'))
from audit_public_preview_capabilities import review_source
class CapabilityAuditTests(unittest.TestCase):
    def check(self,source):return review_source('preview_policy',source.encode())
    def test_known_byte_only_imports_are_source_consistent(self):self.assertFalse(self.check('import json, re\nx=json.loads(b"{}")')['errors'])
    def test_process_environment_and_network_imports_rejected(self):
        for source in ['import os','import subprocess as worker','from socket import socket','from pathlib import Path']:
            self.assertTrue(self.check(source)['errors'])
    def test_dynamic_execution_and_reflection_calls_rejected(self):
        for source in ['eval("public fixture")','__import__("os")','globals()','getattr(object,"x")']:
            self.assertTrue(self.check(source)['errors'])
    def test_file_and_logging_method_ports_rejected(self):
        for source in ['port.read_bytes()','port.write(b"x")','logger.exception("public fixture")','port.getenv("PUBLIC_FIXTURE")']:
            self.assertTrue(self.check(source)['errors'])
    def test_stdlib_alias_cannot_open_file_loader_port(self):self.assertTrue(self.check('import json as codec\ncodec.load(port)')['errors'])
    def test_unknown_wildcard_and_relative_imports_rejected(self):
        for source in ['from json import *','from .preview_http import x','import unexpected_provider']:
            self.assertTrue(self.check(source)['errors'])
    def test_constructor_only_data_initialization_exception(self):
        good='class PublicPreviewHttp:\n def __init__(self):\n  object.__setattr__(self,"x",1)\n'
        self.assertFalse(self.check(good)['errors']);self.assertTrue(self.check('object.__setattr__(object,"x",1)')['errors'])
    def test_clock_callback_is_pending_not_production_acceptance(self):
        value=self.check('def call(clock):\n return clock()\n');self.assertFalse(value['errors']);self.assertEqual(len(value['callbacks']),1);self.assertFalse(value['production_ready'])
if __name__=='__main__':unittest.main(verbosity=2)
