"""Pure membership transition checks; no service admission or signing path."""
import inspect
import unittest

from imortal_custody.common import CustodyDenied
from shared_recovery_target import ProtectedSharedRecoveryTarget
from imortal_custody.account_devices import (ProtectedAccountDevices,
    replace_account_memberships_for_recovery, next_account_authorization_epoch)


class RecoveryMembershipRevocationTests(unittest.TestCase):
    def setUp(self):
        self.devices = {
            '1'*64: {'fingerprint':'a'*64,'registry_revision':3,'status':'active'},
            '2'*64: {'fingerprint':'b'*64,'registry_revision':5,'status':'active'},
            '3'*64: {'fingerprint':'c'*64,'registry_revision':2,'status':'revoked'},
        }

    def test_recovery_revokes_every_old_membership_and_activates_only_replacement(self):
        result=replace_account_memberships_for_recovery(
            self.devices,target_device_ref='4'*64,target_fingerprint='d'*64,
            target_registry_revision=7)
        self.assertEqual({ref for ref,row in result.items() if row['status']=='active'},{'4'*64})
        self.assertEqual({ref for ref,row in result.items() if row['status']=='revoked'},
                         {'1'*64,'2'*64,'3'*64})
        self.assertEqual(result['1'*64]['fingerprint'],self.devices['1'*64]['fingerprint'])
        self.assertEqual(result['2'*64]['registry_revision'],self.devices['2'*64]['registry_revision'])
        self.assertEqual(result['4'*64],{'fingerprint':'d'*64,'registry_revision':7,'status':'active'})
        self.assertEqual(self.devices['1'*64]['status'],'active')

    def test_old_devices_fail_the_account_login_membership_gate(self):
        members=replace_account_memberships_for_recovery(
            self.devices,target_device_ref='4'*64,target_fingerprint='d'*64,
            target_registry_revision=7)
        account={'devices':members}
        for device_ref,member in members.items():
            registry_row={'device_ref':device_ref,'public_key_fingerprint':member['fingerprint'],
                          'revision':member['registry_revision']}
            allowed=ProtectedAccountDevices._member(account,registry_row)
            self.assertEqual(allowed,device_ref=='4'*64)

    def test_malformed_previous_membership_denies_without_mutating_input(self):
        bad={**self.devices,'5'*64:{'fingerprint':'e'*64,'registry_revision':1,'status':'pending'}}
        before={ref:dict(row) for ref,row in bad.items()}
        with self.assertRaises(CustodyDenied):
            replace_account_memberships_for_recovery(
                bad,target_device_ref='4'*64,target_fingerprint='d'*64,
                target_registry_revision=7)
        self.assertEqual(bad,before)

    def test_existing_target_or_invalid_replacement_is_rejected(self):
        with self.assertRaises(CustodyDenied):
            replace_account_memberships_for_recovery(
                self.devices,target_device_ref='1'*64,target_fingerprint='d'*64,
                target_registry_revision=7)
        with self.assertRaises(CustodyDenied):
            replace_account_memberships_for_recovery(
                self.devices,target_device_ref='4'*64,target_fingerprint='bad',
                target_registry_revision=7)

    def test_full_membership_limit_and_duplicate_fingerprints_are_rejected(self):
        full={f'{i:064x}':{'fingerprint':f'{i+100:064x}',
                            'registry_revision':1,'status':'active'} for i in range(1,33)}
        with self.assertRaises(CustodyDenied):
            replace_account_memberships_for_recovery(
                full,target_device_ref='f'*64,target_fingerprint='e'*64,
                target_registry_revision=1)
        duplicate={**self.devices,'5'*64:{'fingerprint':self.devices['1'*64]['fingerprint'],
                                           'registry_revision':1,'status':'active'}}
        with self.assertRaises(CustodyDenied):
            replace_account_memberships_for_recovery(
                duplicate,target_device_ref='4'*64,target_fingerprint='d'*64,
                target_registry_revision=7)

    def test_recovery_commit_wires_revocation_before_epoch_advance(self):
        source=inspect.getsource(ProtectedSharedRecoveryTarget.apply)
        completion=source.index("if plan['action']=='complete-recovery'")
        retire=source.index('replace_account_memberships_for_recovery(',completion)
        owner=source.index("value['owner_device_ref']=target",retire)
        epoch=source.index("next_account_authorization_epoch(value['authorization_epoch'])",owner)
        overflow=source.index("if plan['action']=='complete-recovery' and value['authorization_epoch']>=2**63-1")
        consume=source.index('self.authorization.consume(',overflow)
        commit=source.index('envelope=a.codec.seal',epoch)
        self.assertLess(completion,retire)
        self.assertLess(retire,owner)
        self.assertLess(owner,epoch)
        self.assertLess(overflow,consume)
        self.assertLess(overflow,retire)
        self.assertLess(epoch,commit)
        session_check=inspect.getsource(ProtectedAccountDevices.verify_session_membership)
        self.assertIn("evidence['authorization_epoch'] != binding.authorization_epoch",session_check)

    def test_authorization_epoch_advance_rejects_overflow_before_commit(self):
        self.assertEqual(next_account_authorization_epoch(1), 2)
        self.assertEqual(next_account_authorization_epoch(2**63 - 2), 2**63 - 1)
        for invalid in (0, -1, 2**63 - 1, 2**63, True, '1'):
            with self.assertRaises(CustodyDenied):
                next_account_authorization_epoch(invalid)


if __name__=='__main__':
    unittest.main()
