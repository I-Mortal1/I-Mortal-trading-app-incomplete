"""Portable operator inventory validation; never contacts a VM."""
import copy,importlib.util,json,subprocess,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('guardian_inventory',Path(__file__).with_name('inspect_guardian_host.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def sample():
    return dict(cgroup_mounts=[dict(mountpoint='/sys/fs/cgroup',mount_options='rw,nosuid,nodev,noexec,relatime')],observer_current_group='0::/observer.scope',controllers=['cpu','memory','pids'],systemd_version='systemd 255',operator_can_write_cgroup_root=False,matching_services=[dict(unit='imortal-public-web.service',properties={k:'' for k in ['ActiveState','SubState','ControlGroup','Delegate','User','TasksMax','MemoryMax']})],system_manager_present=True)
class InventoryChecks(unittest.TestCase):
    def test_valid_empty_service_inventory(self):
        v=sample();v['matching_services']=[];self.assertEqual(m.validate(v),v)
    def test_valid_service_inventory(self):self.assertEqual(m.validate(sample()),sample())
    def test_no_unexpected_top_level_fields(self):
        v=sample();v['private_key']='fixture';self.assertRaises(ValueError,m.validate,v)
    def test_no_extra_service_properties(self):
        v=sample();v['matching_services'][0]['properties']['Environment']='fixture';self.assertRaises(ValueError,m.validate,v)
    def test_missing_property_denies(self):
        v=sample();del v['matching_services'][0]['properties']['Delegate'];self.assertRaises(ValueError,m.validate,v)
    def test_bool_not_integer(self):
        v=sample();v['system_manager_present']=1;self.assertRaises(ValueError,m.validate,v)
    def test_bounded_lists_and_text(self):
        for key,bad in [('controllers',['cpu']*33),('systemd_version','x'*2049),('controllers',['cpu;sh']),('cgroup_mounts',[{'path':'/'}])]:
            with self.subTest(key=key):v=sample();v[key]=bad;self.assertRaises(ValueError,m.validate,v)
    def test_query_fixed_scope_and_noninteractive_deadline(self):
        result=subprocess.CompletedProcess([],0,json.dumps(sample()).encode(),b'')
        with patch.object(m.subprocess,'run',return_value=result) as run:
            self.assertEqual(m.query(),sample());args=run.call_args.args[0]
            self.assertIn('--project='+m.PROJECT,args);self.assertIn('--zone='+m.ZONE,args)
            self.assertIn('--ssh-flag=-oBatchMode=yes',args);self.assertIn('--tunnel-through-iap',args)
            self.assertEqual(run.call_args.kwargs['timeout'],75)
    def test_transport_failure_sanitized(self):
        with patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'fixture-not-for-output')):
            with self.assertRaisesRegex(ValueError,'^PUBLIC_GUARDIAN_HOST_QUERY_FAILED$'):m.query()
    def test_output_limit(self):
        with patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'x'*65537,b'')):
            self.assertRaises(ValueError,m.query)
if __name__=='__main__':unittest.main()
