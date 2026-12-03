"""I_Mortal adversarial launcher-attachment contract checks; pure public fixtures."""
import copy
import importlib.util
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parent
def load(name,leaf):
    spec=importlib.util.spec_from_file_location(name,ROOT/leaf);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
m=load('contract','analysis_bootstrap_contract.py')
legacy=load('legacy_packaging','assemble_analysis_bootstrap_image.py')

class ContractTests(unittest.TestCase):
    def setUp(self):
        self.manifest={'protocol':'imortal-analysis-bootstrap-build-input-image-v1','production_ready':False,
            'live_signing_enabled':False,'credential_enrollment_enabled':False,'production_entrypoint':None,
            'release_approved':False,'active_plan_modified':False,'files':{},'startup_object_paths':{},'analysis_bootstrap_roles':{}}
        self.inventory={'production_ready':False,'live_signing_enabled':False,'credential_enrollment_enabled':False,
            'candidate_code_executed':False,'candidate_loader_invoked':False,'objects':{},'phases':{}}
        libraries=['roots/node/lib/x86_64-linux-gnu/libnode.so.127']+[
            'roots/node/lib/x86_64-linux-gnu/libfixture'+str(i)+'.so'for i in range(1,23)]+['roots/node/lib64/ld-linux-x86-64.so.2']
        self.libraries=libraries
        for i,name in enumerate(libraries):self.object(name,name,[Path(libraries[i+1]).name]if i<23 else [],None,True)
        for role,(source,target)in m.ROLES.items():
            self.object(source,target,['libnode.so.127'],'/lib64/ld-linux-x86-64.so.2',False)
            self.manifest['analysis_bootstrap_roles'][role]={'path':target,'sha256':'0'*64,'diagnostic_build_input_only':True}
        for i in range(1133):self.manifest['files']['build-inputs/fixture'+str(i)]={'sha256':'0'*64,'size':1,'mode':292}
        for label,seed in m.PHASES.items():
            names=([seed]if seed not in libraries else [])+libraries
            edges={}
            for name in names:
                meta=self.inventory['objects'][name]['metadata'];needed=list(meta['needed'])
                if meta['interpreter']:needed.append(Path(meta['interpreter']).name)
                edges[name]={library:next(p for p in libraries if Path(p).name==library)for library in needed}
            self.inventory['phases'][label]={'seed':seed,'declared_dependencies_present':True,'missing':[],
                'custom_search_paths_require_review':[],'objects':names,'dependency_edges':edges}
        self.phase=self.inventory['phases']['entry_startup'];self.seed=m.PHASES['entry_startup']
    def object(self,name,target,needed,interpreter,inside):
        self.inventory['objects'][name]={'sha256':'0'*64,'size':1,'inside_selected_image':inside,
            'metadata':{'dynamic':True,'needed':needed,'interpreter':interpreter,'custom_search_path':False}}
        self.manifest['startup_object_paths'][name]=target
        self.manifest['files'][target]={'sha256':'0'*64,'size':1,'mode':365}
    def reject(self,pattern):
        with self.assertRaisesRegex(ValueError,pattern):m.validate(self.manifest,self.inventory)
    def test_consistency_never_grants_launch_or_platform_acceptance(self):
        row=m.validate(self.manifest,self.inventory)
        self.assertTrue(row['packaging_consistent']);self.assertFalse(row['launch_allowed'])
        self.assertEqual(set(row['platform_acceptance']),set(m.PLATFORMS));self.assertFalse(any(row['platform_acceptance'].values()))
    def test_previous_builder_accepts_graph_omission_new_contract_rejects(self):
        self.phase['dependency_edges']={}
        base=copy.deepcopy(self.manifest)
        for _,target in m.ROLES.values():del base['files'][target]
        self.assertTrue(legacy.validate(base,self.inventory));self.reject('EDGE_SET_INCOMPLETE')
    def test_omitted_dependency_edge(self):
        del self.phase['dependency_edges'][self.seed]['libnode.so.127'];self.reject('EDGE_OMITTED')
    def test_substituted_dependency(self):
        self.phase['dependency_edges'][self.seed]['libnode.so.127']=self.libraries[1];self.reject('TARGET_SUBSTITUTED')
    def test_unreachable_phase_object(self):
        extra=m.ROLES['sealed_bridge'][0];self.phase['objects'].append(extra)
        self.phase['dependency_edges'][extra]=copy.deepcopy(self.phase['dependency_edges'][self.seed]);self.reject('UNREACHABLE')
    def test_missing_declared_target(self):
        target=self.libraries[1];self.phase['objects'].remove(target);del self.phase['dependency_edges'][target];self.reject('TARGET_UNDECLARED')
    def test_duplicate_phase_object(self):
        self.phase['objects'].append(self.seed);self.reject('EDGE_SET_INCOMPLETE')
    def test_wrong_phase_seed(self):
        self.phase['seed']=m.ROLES['sealed_bridge'][0];self.reject('PHASE_DECLARATION')
    def test_custom_search_path(self):
        self.inventory['objects'][self.seed]['metadata']['custom_search_path']=True;self.reject('METADATA_REQUIRED')
    def test_path_in_dependency_name(self):
        self.inventory['objects'][self.seed]['metadata']['needed']=['../evil.so'];self.reject('NAMES_INVALID')
    def test_duplicate_dependency_name(self):
        self.inventory['objects'][self.seed]['metadata']['needed']*=2;self.reject('NAMES_INVALID')
    def test_unreviewed_interpreter(self):
        self.inventory['objects'][self.seed]['metadata']['interpreter']='/tmp/loader';self.reject('INTERPRETER_UNREVIEWED')
    def test_role_digest_substitution(self):
        self.manifest['analysis_bootstrap_roles']['sealed_entry']['sha256']='1'*64;self.reject('ROLE_DIGEST')
    def test_runtime_claim_in_diagnostic_role(self):
        self.manifest['analysis_bootstrap_roles']['sealed_entry']['diagnostic_build_input_only']=False;self.reject('ROLE_BINDING')
    def test_writable_object(self):
        target=m.ROLES['sealed_entry'][1];self.manifest['files'][target]['mode']=0o755;self.reject('PACKAGED_OBJECT')
    def test_file_hash_changed(self):
        self.manifest['files'][self.libraries[0]]['sha256']='1'*64;self.reject('PACKAGED_OBJECT')
    def test_object_mapping_substituted(self):
        self.manifest['startup_object_paths'][self.libraries[0]]=self.libraries[1];self.reject('MAPPING_SUBSTITUTED')
    def test_manifest_activation_rejected(self):
        self.manifest['production_ready']=True;self.reject('DISABLED_DOCUMENTS')
    def test_integer_zero_is_not_false(self):
        self.manifest['live_signing_enabled']=0;self.reject('DISABLED_DOCUMENTS')
    def test_credential_enable_rejected(self):
        self.inventory['credential_enrollment_enabled']=True;self.reject('DISABLED_DOCUMENTS')
    def test_active_plan_change_rejected(self):
        self.manifest['active_plan_modified']=True;self.reject('BUILD_INPUT_REQUIRED')
    def test_unapproved_protocol_rejected(self):
        self.manifest['protocol']='production';self.reject('BUILD_INPUT_REQUIRED')
    def test_missing_metadata(self):
        self.inventory['objects'][self.seed]['metadata']['needed']=None;self.reject('NAMES_INVALID')
    def test_oversized_object(self):
        self.inventory['objects'][self.seed]['size']=2**30;self.reject('BOUNDED_OBJECT')
    def test_ambiguous_library_alias(self):
        alias='roots/node/usr/lib/x86_64-linux-gnu/libnode.so.127'
        self.manifest['files'][alias]=self.manifest['files'].pop('build-inputs/fixture0')
        self.manifest['files'][alias]['sha256']='1'*64;self.reject('ALIAS_AMBIGUOUS')
    def test_recorded_missing_dependency(self):
        self.phase['missing']=['libmissing.so'];self.reject('PHASE_DECLARATION')
    def source(self):
        base=copy.deepcopy(self.manifest)
        for _,target in m.ROLES.values():del base['files'][target]
        return base
    def test_source_precheck_is_pure_and_disabled(self):
        base=self.source();before=copy.deepcopy(base)
        self.assertFalse(m.validate_source(base,self.inventory)['launch_allowed']);self.assertEqual(base,before)
    def test_source_precheck_rejects_omitted_edges(self):
        self.phase['dependency_edges']={}
        with self.assertRaisesRegex(ValueError,'EDGE_SET_INCOMPLETE'):m.validate_source(self.source(),self.inventory)
    def test_source_precheck_rejects_collision(self):
        base=self.source();target=m.ROLES['sealed_entry'][1]
        base['files'][target]=base['files'].pop('build-inputs/fixture0')
        with self.assertRaisesRegex(ValueError,'DESTINATION_INVALID'):m.validate_source(base,self.inventory)
    def test_source_precheck_rejects_credentials_enabled(self):
        base=self.source();base['credential_enrollment_enabled']=True
        with self.assertRaisesRegex(ValueError,'DISABLED_SOURCE'):m.validate_source(base,self.inventory)

if __name__=='__main__':unittest.main()
