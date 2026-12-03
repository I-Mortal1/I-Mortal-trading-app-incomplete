"""I_Mortal build-input packaging denial-policy tests; no candidate execution."""
import copy
import importlib.util
import unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('bootstrap_builder',Path(__file__).with_name('assemble_analysis_bootstrap_image.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.base={'production_ready':False,'live_signing_enabled':False,'release_approved':False,
            'production_entrypoint':None,'files':{}}
        self.inventory={'production_ready':False,'live_signing_enabled':False,'candidate_code_executed':False,
            'candidate_loader_invoked':False,'objects':{},'phases':{}}
        for source,_ in m.ROLES.values():
            self.inventory['objects'][source]={'sha256':'0'*64,'size':1,'metadata':{'dynamic':True},'inside_selected_image':False}
        for i in range(24):
            name='roots/node/lib/libfixture'+str(i)+'.so'
            self.base['files'][name]={'sha256':'0'*64,'size':1,'mode':365}
            self.inventory['objects'][name]={'sha256':'0'*64,'size':1,'metadata':{},'inside_selected_image':True}
        for i in range(1133):self.base['files']['build-inputs/fixture'+str(i)]={'sha256':'0'*64,'size':1,'mode':292}
        for label in ('bridge_startup','entry_startup','explicit_libnode_load'):
            self.inventory['phases'][label]={'declared_dependencies_present':True,'missing':[],
                'custom_search_paths_require_review':[],'objects':list(self.inventory['objects']),
                'dependency_edges':{}}
        self.library='roots/node/lib/libfixture0.so'
    def reject(self,pattern):
        with self.assertRaisesRegex(ValueError,pattern):m.validate(self.base,self.inventory)
    def test_disabled_complete_input(self):self.assertTrue(m.validate(self.base,self.inventory))
    def test_enabled_base_rejected(self):
        self.base['production_ready']=True;self.reject('DISABLED')
    def test_enabled_inventory_rejected(self):
        self.inventory['live_signing_enabled']=True;self.reject('DISABLED')
    def test_executable_base_entry_rejected(self):
        self.base['production_entrypoint']='/entry';self.reject('UNAPPROVED_BASE')
    def test_approval_flag_not_consumed_as_authority(self):
        self.base['release_approved']=True;self.reject('UNAPPROVED_BASE')
    def test_missing_base_file(self):
        self.base['files'].pop(self.library);self.reject('EXACT_INVENTORY')
    def test_additional_object(self):
        self.inventory['objects']['unexpected']=copy.deepcopy(self.inventory['objects'][self.library]);self.reject('EXACT_INVENTORY')
    def test_replacement_launcher_source_rejected(self):
        source=next(iter(m.ROLES.values()))[0]
        self.inventory['objects']['artifacts/unreviewed-entry']=self.inventory['objects'].pop(source);self.reject('EXACT_LAUNCHERS')
    def test_existing_destination_rejected(self):
        target=next(iter(m.ROLES.values()))[1]
        self.base['files'][target]=self.base['files'].pop('build-inputs/fixture0');self.reject('DESTINATION_COLLISION')
    def test_dependency_hash_mismatch(self):
        self.base['files'][self.library]['sha256']='1'*64;self.reject('BASE_CLOSURE_MISMATCH')
    def test_dependency_size_mismatch(self):
        self.base['files'][self.library]['size']=2;self.reject('BASE_CLOSURE_MISMATCH')
    def test_missing_dependency_declaration(self):
        self.inventory['phases']['entry_startup']['missing']=['libmissing.so'];self.reject('CLOSURE_INCOMPLETE')
    def test_unresolved_dependency_edge(self):
        self.inventory['phases']['entry_startup']['dependency_edges']={'entry':{'libmissing.so':None}};self.reject('CLOSURE_INCOMPLETE')
    def test_custom_search_path(self):
        self.inventory['phases']['entry_startup']['custom_search_paths_require_review']=['entry'];self.reject('CLOSURE_INCOMPLETE')
    def test_executed_inventory_cannot_be_used_as_offline_evidence(self):
        self.inventory['candidate_loader_invoked']=True;self.reject('OFFLINE_INVENTORY')
    def test_malformed_object_pin(self):
        self.inventory['objects'][self.library]['sha256']='not-a-digest';self.reject('EXACT_OBJECT_PIN')

if __name__=='__main__':unittest.main()
