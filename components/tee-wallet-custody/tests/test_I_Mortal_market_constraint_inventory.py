"""I_Mortal static inventory checks; not PostgreSQL execution acceptance."""
from pathlib import Path
import re
import unittest

QUERY = Path(__file__).resolve().parents[3] / 'deployment/registration-core/native-challenges/I_Mortal-market-constraint-inventory-v1.sql'

class Tests(unittest.TestCase):
    def setUp(self):
        self.sql = re.sub(r'--[^\n]*', '', QUERY.read_text()).strip()

    def test_single_statement_without_mutations_or_dynamic_execution(self):
        self.assertEqual(self.sql.count(';'), 1)
        self.assertTrue(self.sql.endswith(';'))
        self.assertRegex(self.sql, r'^WITH target AS')
        self.assertNotRegex(self.sql.lower(), r'\b(insert|update|delete|merge|create|alter|drop|grant|revoke|execute|copy|call|do|set)\b')

    def test_only_fixed_public_catalog_relations(self):
        relations = re.findall(r'\b(?:FROM|JOIN)\s+([a-z_.]+)', self.sql)
        self.assertEqual(set(relations), {'target', 'pg_catalog.pg_class', 'pg_catalog.pg_namespace', 'pg_catalog.pg_attribute', 'pg_catalog.pg_attrdef', 'pg_catalog.pg_constraint', 'pg_catalog.pg_index', 'pg_catalog.pg_trigger', 'pg_catalog.pg_rewrite', 'pg_catalog.pg_policy', 'pg_catalog.pg_inherits'})
        self.assertIn("n.nspname = 'i_mortal_market_requests_v1'", self.sql)
        self.assertIn("c.relname IN ('limits', 'requests')", self.sql)
        self.assertNotIn('$', self.sql)

    def test_observed_constraints_not_fabricated_expected_states(self):
        self.assertIn('pg_catalog.pg_get_constraintdef(k.oid, false)', self.sql)
        self.assertIn('k.convalidated', self.sql)
        for state in ('reserved', 'observed', 'uncertain'):
            self.assertNotIn("'" + state + "'", self.sql)

    def test_column_and_index_integrity_metadata_included(self):
        for field in ('a.attnotnull', 'a.attidentity', 'a.attgenerated', 'i.indisvalid', 'i.indisready', 'i.indisunique', 'i.indisprimary', 't.relrowsecurity', 't.relforcerowsecurity'):
            self.assertIn(field, self.sql)
        self.assertIn('pg_catalog.pg_get_indexdef(i.indexrelid, 0, false)', self.sql)
        self.assertNotIn('pg_get_functiondef', self.sql)

    def test_triggers_rules_and_policies_are_observed_without_hiding_disabled_objects(self):
        for fragment in ('tr.tgenabled', 'tr.tgisinternal', 'rw.ev_enabled', 'pol.polpermissive', 'pol.polroles', 'pol.polqual', 'pol.polwithcheck', 'pg_catalog.pg_get_triggerdef(tr.oid, false)', 'pg_catalog.pg_get_ruledef(rw.oid, false)'):
            self.assertIn(fragment, self.sql)
        self.assertIn('WHERE tr.tgrelid = t.oid', self.sql)
        self.assertIn('WHERE rw.ev_class = t.oid', self.sql)
        self.assertIn('WHERE pol.polrelid = t.oid', self.sql)
        self.assertNotRegex(self.sql, r'WHERE[^\n]*(tgenabled|tgisinternal|ev_enabled|polpermissive)')

    def test_parent_and_child_topology_is_observed_in_both_directions(self):
        for fragment in ('t.relispartition', 't.relhassubclass', 'WHERE h.inhrelid = t.oid', 'WHERE h.inhparent = t.oid', 'pc.oid = h.inhparent', 'cc.oid = h.inhrelid', 'AS parents', 'AS children'):
            self.assertIn(fragment, self.sql)
        self.assertEqual(self.sql.count("'detach_pending', h.inhdetachpending"), 2)

    def test_topology_keeps_cross_schema_and_pending_detach_entries(self):
        for fragment in ('pn.nspname', 'cn.nspname', 'h.inhseqno', 'pc.relkind', 'cc.relkind'):
            self.assertIn(fragment, self.sql)
        self.assertNotRegex(self.sql, r'WHERE[^\n]*(inhdetachpending|pn.nspname|cn.nspname)')

if __name__ == '__main__':
    unittest.main(verbosity=2)
