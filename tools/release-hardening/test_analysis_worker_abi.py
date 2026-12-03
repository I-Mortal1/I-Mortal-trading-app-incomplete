"""I_Mortal Node/native descriptor-role confusion and authority denial tests."""
import copy
import importlib.util
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location('abi',Path(__file__).with_name('analysis_worker_abi.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class AbiTests(unittest.TestCase):
    def setUp(self):self.proposal=m.current_proposal()
    def reject(self,error):
        with self.assertRaisesRegex(ValueError,error):m.review(self.proposal)
    def test_diagnostic_consistency_never_grants_launch(self):
        before=copy.deepcopy(self.proposal);row=m.review(self.proposal)
        self.assertEqual(self.proposal,before);self.assertFalse(row['launch_allowed']);self.assertFalse(row['production_ipc_implemented'])
        self.assertFalse(any(row['platform_acceptance'].values()));self.assertFalse(row['native_authority_channels_may_be_passed_to_node'])
    def test_native_relay_role_rejected(self):
        self.proposal['worker_role']='native-relay';self.reject('ANALYSIS_NODE_ROLE')
    def test_trusted_credential_service_role_rejected(self):
        self.proposal['worker_role']='trusted-model-service';self.reject('ANALYSIS_NODE_ROLE')
    def test_credential_resolver_field_rejected(self):
        self.proposal['resolveCredential']='public-test-canary';self.reject('EXACT_NODE_ABI')
    def test_authority_descriptor3_rejected(self):
        self.proposal['descriptors'].append({'slot':3,'role':'native-authority','kind':'unix-seqpacket','access':'read-write'});self.reject('CHANNEL_INHERITANCE')
    def test_stream_descriptor4_rejected(self):
        self.proposal['descriptors'].append({'slot':4,'role':'native-node-relay','kind':'unix-stream','access':'read-write'});self.reject('CHANNEL_INHERITANCE')
    def test_bootstrap_descriptor5_rejected(self):
        self.proposal['descriptors'].append({'slot':5,'role':'bootstrap','kind':'sealed-file','access':'read-only'});self.reject('CHANNEL_INHERITANCE')
    def test_channel_descriptor6_rejected(self):
        self.proposal['descriptors'].append({'slot':6,'role':'authority','kind':'unix-stream','access':'read-write'});self.reject('CHANNEL_INHERITANCE')
    def test_extra_descriptor_even_with_public_label_rejected(self):
        self.proposal['descriptors'].append({'slot':200,'role':'public','kind':'anonymous-pipe','access':'read-only'});self.reject('CHANNEL_INHERITANCE')
    def test_stdin_message_pipe_rejected_for_current_abi(self):
        self.proposal['descriptors'][0]['kind']='anonymous-pipe';self.reject('STREAM_ROLE')
    def test_writable_stdin_rejected(self):
        self.proposal['descriptors'][0]['access']='read-write';self.reject('STREAM_ROLE')
    def test_stdout_regular_file_rejected(self):
        self.proposal['descriptors'][1]['kind']='regular-file';self.reject('STREAM_ROLE')
    def test_stderr_socket_rejected(self):
        self.proposal['descriptors'][2]['kind']='unix-stream';self.reject('STREAM_ROLE')
    def test_duplicate_descriptor_rejected(self):
        self.proposal['descriptors'][2]=copy.deepcopy(self.proposal['descriptors'][1]);self.reject('SLOT_INVALID')
    def test_boolean_slot_is_not_integer(self):
        self.proposal['descriptors'][0]['slot']=False;self.reject('SLOT_INVALID')
    def test_descriptor_extra_field_rejected(self):
        self.proposal['descriptors'][0]['path']='.env';self.reject('METADATA_REQUIRED')
    def test_api_key_field_rejected(self):
        self.proposal['apiKey']='public-test-canary';self.reject('EXACT_NODE_ABI')
    def test_shell_field_rejected(self):
        self.proposal['shell']='public-test-canary';self.reject('EXACT_NODE_ABI')
    def test_environment_field_rejected(self):
        self.proposal['environment']={};self.reject('EXACT_NODE_ABI')
    def test_false_authority_flag_rejected(self):
        self.proposal['enabled']=True;self.reject('ANALYSIS_NODE_ROLE')
    def test_script_substitution_rejected(self):
        self.proposal['script']='/opt/runtime.mjs';self.reject('SCRIPT_ABI')
    def test_configured_ipc_does_not_override_unimplemented_profile(self):
        self.proposal['ipc_ports']=['public-test-canary'];self.reject('PROFILE_NOT_IMPLEMENTED')

    def test_protocol_objects_never_compared(self):
        self.assert_no_hooks('protocol')
    def test_role_objects_never_compared(self):
        self.assert_no_hooks('worker_role')
    def test_script_objects_never_compared(self):
        self.assert_no_hooks('script')
    def assert_no_hooks(self, field):
        calls=[]
        class Hostile:
            def __eq__(self, other):calls.append('eq');raise AssertionError('hook')
            def __ne__(self, other):calls.append('ne');raise AssertionError('hook')
        self.proposal[field]=Hostile()
        self.reject('EXACT_NODE_ABI_STRING_FIELDS');self.assertEqual(calls,[])
    def test_descriptor_objects_never_compared(self):
        for field in ('role','kind','access'):
            calls=[]
            class Hostile:
                def __eq__(self, other):calls.append('eq');raise AssertionError('hook')
                def __ne__(self, other):calls.append('ne');raise AssertionError('hook')
            self.proposal=m.current_proposal();self.proposal['descriptors'][0][field]=Hostile()
            self.reject('EXACT_DESCRIPTOR_STRING_FIELDS');self.assertEqual(calls,[])
    def test_string_subclasses_denied_before_comparison(self):
        calls=[]
        class Hostile(str):
            def __eq__(self, other):calls.append('eq');raise AssertionError('hook')
            def __ne__(self, other):calls.append('ne');raise AssertionError('hook')
        self.proposal['protocol']=Hostile(self.proposal['protocol'])
        self.reject('EXACT_NODE_ABI_STRING_FIELDS');self.assertEqual(calls,[])
    def test_nonstring_record_keys_denied_without_rehash(self):
        calls=[]
        class Hostile:
            def __hash__(self):calls.append('hash');return 1
            def __eq__(self, other):calls.append('eq');return False
        self.proposal[Hostile()]=self.proposal.pop('script');calls.clear()
        self.reject('EXACT_NODE_ABI_PROPOSAL');self.assertEqual(calls,[])
    def test_nonstring_descriptor_keys_denied_without_rehash(self):
        calls=[]
        class Hostile:
            def __hash__(self):calls.append('hash');return 1
            def __eq__(self, other):calls.append('eq');return False
        row=self.proposal['descriptors'][0];row[Hostile()]=row.pop('role');calls.clear()
        self.reject('EXACT_DESCRIPTOR_METADATA');self.assertEqual(calls,[])
    def test_mapping_subclass_denied_before_iteration(self):
        calls=[]
        class Hostile(dict):
            def __iter__(self):calls.append('iter');raise AssertionError('hook')
            def __len__(self):calls.append('len');raise AssertionError('hook')
        self.proposal=Hostile(self.proposal);self.reject('EXACT_NODE_ABI_PROPOSAL');self.assertEqual(calls,[])

if __name__=='__main__':unittest.main()
