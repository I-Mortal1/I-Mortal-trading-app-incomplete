"""Public-data evidence inventory tests, including the anchored tombstone path."""

from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_history_chunk_erasure_evidence as erasure_fixture
from test_history_chunk_records import CALLER, SCOPE
from imortal_custody.common import CustodyDenied, digest
from imortal_custody.history_chunk_erasure_evidence import HistoryChunkErasureEvidence
from imortal_custody.history_erasure_inventory import HistoryErasureInventoryVerifier


DOMAINS = ('backups', 'history-chunks', 'history-manifests', 'replicas')
PROVIDER = 'd' * 64
TARGET = 'history-chunks'
DENIED = '^PROTECTED_HISTORY_ERASURE_INVENTORY_DENIED$'


class HistoryErasureInventoryTests(unittest.TestCase):
    def setUp(self):
        self.now = 105
        self.inventory_reads, self.destruction_reads = 0, 0
        self.inventory = dict(
            protocol='imortal-history-key-erasure-inventory-v1',
            keyBindingDigest='a' * 64, observedAt=100, expiresAt=120,
            rosterDigest=digest({'protocol': 'imortal-history-key-inventory-roster-v1',
                                 'domains': list(DOMAINS), 'targetDomain': TARGET}),
            domains=[dict(domain=domain, recordBindings=int(domain == TARGET), recoverableKeyCopies=0)
                     for domain in DOMAINS],
        )
        self.destruction = dict(protocol='imortal-history-key-destruction-evidence-v1',
                                keyBindingDigest='a' * 64, tombstoneDigest='b' * 64,
                                providerDigest=PROVIDER, state='destroyed', destroyedAt=99)
        self.after_read = lambda: None

    def claim(self, **changes):
        return dict(ciphertextDigest='c' * 64, tombstoneDigest=self.destruction['tombstoneDigest'],
                    keyBindingDigest=self.inventory['keyBindingDigest'],
                    exclusiveInventoryDigest=digest(self.inventory), destructionReceiptDigest=digest(self.destruction),
                    providerState='destroyed', remainingKeyCopies=0) | changes

    def verifier(self):
        # Distinct fixture readers. Their real admission is an external gate.
        def inventory(binding, evidence_ref):
            self.inventory_reads += 1
            return deepcopy(self.inventory)

        def destruction(binding, evidence_ref):
            self.destruction_reads += 1
            value = deepcopy(self.destruction)
            self.after_read()
            return value

        return HistoryErasureInventoryVerifier(
            domains=DOMAINS, target_domain=TARGET, provider_digest=PROVIDER,
            read_inventory=inventory, read_destruction=destruction, clock=lambda: self.now,
            max_inventory_age=30,
        )

    def verify(self, claim=None):
        return self.verifier().verify('e' * 64, self.claim() if claim is None else claim)

    def test_exact_complete_current_roster_and_receipt_are_verified(self):
        self.assertTrue(self.verify())
        self.assertEqual((self.inventory_reads, self.destruction_reads), (2, 2))

    def test_missing_duplicate_and_reordered_inventory_domains_deny(self):
        baseline = deepcopy(self.inventory['domains'])
        for rows in (baseline[1:], [baseline[0]] + baseline[:-1], list(reversed(baseline))):
            self.inventory['domains'] = rows
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.verify()
        self.assertEqual(self.destruction_reads, 0)

    def test_extra_binding_or_recoverable_backup_key_denies(self):
        for field in ('recordBindings', 'recoverableKeyCopies'):
            self.inventory['domains'][0][field] = 1
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.verify()
            self.inventory['domains'][0][field] = 0
        self.assertEqual(self.destruction_reads, 0)

    def test_wrong_provider_nonterminal_state_and_tombstone_deny(self):
        baseline = dict(self.destruction)
        for changes in (dict(providerDigest='f' * 64), dict(state='scheduled'),
                        dict(tombstoneDigest='f' * 64), dict(destroyedAt=101)):
            self.destruction = baseline | changes
            with self.assertRaisesRegex(CustodyDenied, DENIED):
                self.verify(self.claim(tombstoneDigest=baseline['tombstoneDigest']))

    def test_stale_inventory_and_clock_rollback_deny(self):
        self.now = 120
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.verify()
        self.now = 105
        self.after_read = lambda: setattr(self, 'now', 104)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.verify()

    def test_changed_evidence_under_same_claim_denies_after_initial_verification(self):
        claimed = self.claim()
        self.after_read = lambda: self.inventory.update(expiresAt=121)
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            self.verify(claimed)
        self.assertEqual((self.inventory_reads, self.destruction_reads), (2, 1))

    def test_same_bound_reader_cannot_supply_both_sources(self):
        with self.assertRaisesRegex(CustodyDenied, DENIED):
            HistoryErasureInventoryVerifier(
                domains=DOMAINS, target_domain=TARGET, provider_digest=PROVIDER,
                read_inventory=self.verify, read_destruction=self.claim,
                clock=lambda: self.now, max_inventory_age=30,
            )

    def test_roster_and_receipt_compose_with_the_actual_tombstone_verifier(self):
        target = erasure_fixture.HistoryChunkErasureEvidenceTests()
        self.addCleanup(target.doCleanups)
        target.setUp()
        target.fixture.retire()
        self.inventory['keyBindingDigest'] = target.claim['keyBindingDigest']
        self.destruction.update(keyBindingDigest=target.claim['keyBindingDigest'],
                                tombstoneDigest=target.claim['tombstoneDigest'])
        claim = self.claim(ciphertextDigest=target.claim['ciphertextDigest'])
        port = HistoryChunkErasureEvidence(chunks=target.backend().chunks, authorize=lambda _: True,
                                           verify=self.verifier().verify)
        result = port.verify_erasure(CALLER, SCOPE, target.fixture.orphan, index=0, evidence=claim)
        self.assertEqual(result, {'cryptographicErasureVerified': True, 'physicalErasureComplete': False})


if __name__ == '__main__':
    unittest.main()
