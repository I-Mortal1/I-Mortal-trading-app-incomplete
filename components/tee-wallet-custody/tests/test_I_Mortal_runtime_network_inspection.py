"""I_Mortal fake VM/firewall metadata; no guest or token endpoint access."""
import importlib.util,json,unittest
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location('runtime_network_inspection',ROOT/'scripts/I_Mortal-inspect-runtime-network.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class RuntimeNetworkInspectionTests(unittest.TestCase):
    def test_counts_do_not_reflect_rule_payload(self):
        row=module.summarize_firewalls([{'direction':'EGRESS','action':'allow','description':'PUBLIC_DESCRIPTION_CANARY'},{'direction':'INGRESS','action':'deny'}]);self.assertEqual(row['observed_egress_allow_action_count'],1);self.assertNotIn('PUBLIC_DESCRIPTION_CANARY',json.dumps(row))
    def test_known_wrapper_and_api_allow_fields_supported(self):
        row=module.summarize_firewalls({'firewalls':[{'direction':'EGRESS','allowed':[{'IPProtocol':'tcp'}]}]})
        self.assertEqual(row['response_shape'],'firewalls_wrapper');self.assertEqual(row['observed_egress_allow_action_count'],1);self.assertFalse(row['harness_egress_denial_verified'])
    def test_unknown_policy_wrapper_not_silently_omitted(self):
        with self.assertRaises(ValueError):module.summarize_firewalls({'firewalls':[],'PUBLIC_UNKNOWN_POLICY':[]})
    def test_unknown_directions_not_assumed_egress(self):
        row=module.summarize_firewalls([{'direction':'PUBLIC_UNKNOWN','action':'allow'}]);self.assertEqual(row['direction_counts']['UNKNOWN'],1);self.assertEqual(row['observed_egress_allow_action_count'],0)
    def test_empty_rules_not_metadata_denial(self):
        row=module.summarize_firewalls([]);self.assertFalse(row['vpc_firewall_proves_metadata_blocked']);self.assertFalse(row['harness_egress_denial_verified'])
    def test_malformed_rules_rejected(self):
        for value in [None,{},['bad'],[{}]*513]:
            with self.assertRaises(ValueError):module.summarize_firewalls(value)
    def test_unavailable_vm_is_unknown_and_redacted(self):
        value=module.collect(lambda *args,**kwargs:SimpleNamespace(returncode=1,stdout=b'',stderr=b'PUBLIC_ERROR_CANARY'));self.assertFalse(value['vm_configuration']['available']);self.assertFalse(value['guest_process_isolation_verified']);self.assertNotIn('PUBLIC_ERROR_CANARY',json.dumps(value))
    def test_invalid_interface_name_never_becomes_cli_query(self):
        calls=[]
        def run(args,**kwargs):calls.append(args);return SimpleNamespace(returncode=0,stdout=json.dumps({'name':module.VM,'networkInterfaces':[{'name':'--PUBLIC_BAD_FLAG'}]}).encode())
        value=module.collect(run);self.assertFalse(value['vm_configuration']['available']);self.assertEqual(len(calls),1)
if __name__=='__main__':unittest.main(verbosity=2)
