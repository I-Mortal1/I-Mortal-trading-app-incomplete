"""I_Mortal denial-only pre-build policy regressions; no build or keys."""
from pathlib import Path
import importlib.util,json,re,unittest
from unittest.mock import patch
s=importlib.util.spec_from_file_location('I_Mortal_prebuild',Path(__file__).with_name('check_prebuild_security.py'))
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class Security(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads((m.ROOT / m.PLAN).read_text())
        self.threshold = dict.fromkeys((
            'threshold_runtime_accepted', 'onchain_enforcement_accepted',
            'completion_allowed', 'build_allowed', 'production_ready', 'live_signing_enabled',
        ), False)
        self.threshold['requirements_consistent'] = True
        self.enterContext(patch.object(m.threshold_actions, 'check_workspace', return_value=self.threshold))

    def read_evidence(self, root, path, limit):
        if path == m.PLAN:
            return json.dumps(self.plan).encode()
        return (root / path).read_bytes()

    def invoke(self):
        with patch.object(m.operator_origin,'check',return_value={'requirements_consistent': True}), patch.object(m.platform.native,'public_read',side_effect=self.read_evidence),patch.object(m.platform,'check',return_value=dict(evidence_consistent=True,completion_allowed=True,blockers=[])):
            return m.check()
    def test_consistency_cannot_authorize_build(self):
        r=self.invoke();self.assertFalse(r['build_allowed']);self.assertFalse(r['errors']);self.assertEqual(len(r['blockers']),9)
    def test_forged_authorization_is_denied(self):
        self.plan['build_authorized']=True;r=self.invoke();self.assertFalse(r['build_allowed']);self.assertTrue(r['errors'])
    def test_missing_platform_is_denied(self):
        self.plan['platforms'].remove('ios');self.assertTrue(self.invoke()['errors'])
    def test_removed_harness_restriction_is_denied(self):
        for capability in m.FORBIDDEN_HARNESS_CAPABILITIES:
            original=list(self.plan['forbidden_harness_capabilities'])
            self.plan['forbidden_harness_capabilities'].remove(capability)
            self.assertTrue(self.invoke()['errors'])
            self.plan['forbidden_harness_capabilities']=original
    def test_model_policy_access_or_authority_is_denied(self):
        for field in ('agent_model_policy_read_allowed','agent_model_policy_write_allowed',
                      'agent_model_may_select_or_override_policy','caller_input_may_authorize_effects'):
            self.plan[field]=True;self.assertTrue(self.invoke()['errors']);self.plan[field]=False
    def test_default_deny_and_application_scope_required(self):
        for field in ('default_deny','allow_only_reviewed_application_operations'):
            self.plan[field]=False;self.assertTrue(self.invoke()['errors']);self.plan[field]=True
        self.plan['enforcement_authority']='agent';self.assertTrue(self.invoke()['errors'])
    def test_boolean_like_flags_denied(self):
        self.plan['live_signing_enabled']=0;self.assertTrue(self.invoke()['errors'])
    def test_unverified_secret_policy_is_not_acceptance(self):
        self.plan['secret_persistence_and_log_controls_accepted']=True;self.assertTrue(self.invoke()['errors'])
    def test_unknown_missing_and_changed_scope_fields_are_denied(self):
        original = self.plan.copy()
        for changes in ({'unexpected': True}, {'priority': 'optional'},
                        {'read_only_operator_audits_allowed': 1},
                        {'existing_credentials_or_evidence_deleted': True}):
            with self.subTest(changes=changes):
                self.plan = dict(original, **changes)
                self.assertTrue(self.invoke()['errors'])
        self.plan = original
        del self.plan['remediation_source_edits_allowed']
        self.assertTrue(self.invoke()['errors'])

    def test_missing_policy_denies(self):
        with patch.object(m.platform.native,'public_read',side_effect=FileNotFoundError):
            r=m.check();self.assertFalse(r['build_allowed']);self.assertTrue(r['errors'])
    def test_invalid_matrix_denies(self):
        with patch.object(m.platform.native,'public_read',side_effect=self.read_evidence),patch.object(m.platform,'check',return_value=dict(evidence_consistent=False,blockers=[])):
            r=m.check();self.assertFalse(r['build_allowed']);self.assertIn('harness-isolation:evidence-invalid',r['blockers'])
    def test_matrix_input_failure_reports_reason_without_path(self):
        for code, reason in (
            ('PUBLIC_INPUT_HASH_MISMATCH', 'source-or-evidence-pin-mismatch'),
            ('PUBLIC_INPUT_UNAVAILABLE', 'required-public-input-unavailable'),
        ):
            with self.subTest(code=code), patch.object(
                m.platform, 'check', return_value={
                    'evidence_consistent': False, 'blockers': [],
                    'input_failure': {'code': code, 'path': 'synthetic-private-path'},
                },
            ):
                result = m.check()
                self.assertIn('harness-isolation:' + reason, result['blockers'])
                self.assertIn('native-signing-infrastructure:' + reason, result['blockers'])
                self.assertNotIn('synthetic-private-path', json.dumps(result))
                self.assertFalse(result['build_allowed'])

    def test_browser_request_guards_run_before_antiforgery_and_static_files(self):
        host = (m.ROOT / 'components/account-authentication-host/Program.cs').read_text(encoding='utf-8-sig')
        middleware = host.index('app.Use(async (context, next) =>')
        antiforgery = host.index('ValidateRequestAsync(context)', middleware)
        static_files = host.index('app.UseStaticFiles()', antiforgery)
        self.assertIn('options.Limits.MaxRequestBodySize = 8192', host[:middleware])
        self.assertLess(antiforgery, static_files)
        guards = host[middleware:antiforgery]
        for guard in (
            'context.Request.ContentLength > 8192',
            'origin.Count > 1',
            'string.Equals(context.Request.Host.Value, admittedAuthority, StringComparison.OrdinalIgnoreCase)',
            'string.Equals(origin[0], $"https://{admittedAuthority}", StringComparison.Ordinal)',
            'fetchSite.Count > 1',
            'fetchSite[0] is not ("same-origin" or "same-site" or "none")',
        ):
            with self.subTest(guard=guard):
                self.assertIn(guard, guards)

    def test_browser_csp_deny_directives_are_unique_and_precede_static_files(self):
        host = (m.ROOT / 'components/account-authentication-host/Program.cs').read_text(encoding='utf-8-sig')
        headers = list(re.finditer(
            r'context\.Response\.Headers\["Content-Security-Policy"\]\s*=\s*((?:"[^"]*"\s*\+\s*)*"[^"]*")\s*;',
            host,
        ))
        self.assertEqual(len(headers), 1)
        self.assertLess(headers[0].start(), host.index('app.UseStaticFiles()'))
        directives = {}
        for entry in ''.join(re.findall(r'"([^"]*)"', headers[0][1])).split(';'):
            name, *values = entry.split()
            self.assertNotIn(name, directives)
            directives[name] = values
        for name in ('default-src', 'worker-src', 'frame-src', 'script-src-attr',
                     'frame-ancestors', 'object-src', 'base-uri'):
            self.assertEqual(directives[name], ["'none'"], name)
        for name in ('script-src', 'connect-src', 'form-action'):
            self.assertEqual(directives[name], ["'self'"], name)

    def test_browser_host_requires_admission_before_loading_configuration(self):
        root = m.ROOT / 'components/account-authentication-host'
        host = (root / 'Program.cs').read_text(encoding='utf-8-sig')
        admission = (root / 'HostConfigurationAdmission.cs').read_text(encoding='utf-8-sig')
        self.assertLess(host.index('var admittedAuthority = HostConfigurationAdmission.RequireAccepted();'),
                        host.index('WebApplication.CreateBuilder(args)'))
        self.assertRegex(admission, r'RequireAccepted\(\)\s*\{\s*throw new InvalidOperationException\("HOST_CONFIGURATION_ADMISSION_REQUIRED"\);\s*\}')

    def test_pending_host_admission_requires_independent_public_origin(self):
        path = m.ROOT / 'deployment/production-completion/I_Mortal-host-configuration-admission.pending.json'
        evidence = json.loads(path.read_text(encoding='utf-8-sig'))
        binding = evidence['public_origin_binding']
        self.assertIs(binding['required_before_host_startup'], True)
        self.assertEqual(binding['authority'], 'independently-admitted-immutable-host-configuration')
        self.assertIs(binding['request_host_origin_or_forwarded_headers_can_supply_authority'], False)
        self.assertIs(binding['unknown_host_and_mismatched_browser_origin_must_deny'], True)
        self.assertIs(binding['runtime_verified'], False)
        self.assertIs(evidence['host_startup_denied'], True)
        for field in ('build_allowed', 'production_ready', 'live_signing_allowed'):
            self.assertIs(evidence[field], False)

    def test_prebuild_rejects_unknown_or_authorizing_host_origin_evidence(self):
        for update in ({'unexpected': True}, {'runtime_verified': True},
                       {'request_host_origin_or_forwarded_headers_can_supply_authority': True}):
            with self.subTest(update=update):
                def read(root, path, limit):
                    raw = self.read_evidence(root, path, limit)
                    if path != m.HOST_ADMISSION:
                        return raw
                    evidence = json.loads(raw)
                    evidence['public_origin_binding'].update(update)
                    return json.dumps(evidence).encode()

                with patch.object(m.platform.native, 'public_read', side_effect=read):
                    result = m.check()
                self.assertEqual(result['errors'], ['PREBUILD_SECURITY_EVIDENCE_INVALID'])
                self.assertFalse(result['build_allowed'])

    def test_prebuild_rejects_host_acceptance_claims(self):
        for update in (
            {'source_gate_added': False},
            {'compiled_runtime_verified': True},
            {'obfuscation_accepted': True},
            {'platform_acceptance': dict.fromkeys(
                ('windows', 'linux', 'android', 'ios', 'macos', 'browser'), 0)},
            {'platform_acceptance': {'windows': False}},
        ):
            with self.subTest(update=update):
                def read(root, path, limit):
                    raw = self.read_evidence(root, path, limit)
                    if path == m.HOST_ADMISSION:
                        return json.dumps(dict(json.loads(raw), **update)).encode()
                    return raw

                with patch.object(m.platform.native, 'public_read', side_effect=read):
                    result = m.check()
                self.assertEqual(result['errors'], ['PREBUILD_SECURITY_EVIDENCE_INVALID'])
                self.assertFalse(result['build_allowed'])

    def test_threshold_requirements_cannot_claim_runtime_acceptance(self):
        for field, value in (('requirements_consistent', False), ('threshold_runtime_accepted', True),
                             ('onchain_enforcement_accepted', 0)):
            with self.subTest(field=field):
                original = self.threshold[field]
                self.threshold[field] = value
                try:
                    result = self.invoke()
                finally:
                    self.threshold[field] = original
                self.assertIn('THRESHOLD_ACTION_REQUIREMENTS_INVALID', result['errors'])
                self.assertFalse(result['build_allowed'])

    def test_budget_cap_includes_existing_costs_without_authorizing_spending(self):
        for update in (
            {'initial_total_monthly_ceiling_usd': 350},
            {'initial_total_monthly_ceiling_usd': 300.0},
            {'total_ceiling_includes_all_existing_plans': False},
            {'remaining_unallocated_headroom_usd': 300},
            {'automatic_budget_increase_allowed': True},
            {'additional_paid_resource_authorized': True},
            {'security_downgrade_allowed': True},
            {'scope': ['Production and customer services']},
            {'costs_may_be_hidden_outside_project_labels': True},
            {'billing_delay_can_be_ignored': True},
            {'cloud_alerts_are_hard_spend_enforcement': True},
            {'source_arithmetic_is_full_budget_enforcement': True},
            {'planning_allocations_usd': {
                'existing_production_allocation': 200,
                'existing_developer_authority_allocation': 69.0,
                'unallocated_headroom_not_spending_permission': 31,
            }},
            {'planning_allocations_usd': {
                'existing_production_allocation': 200,
                'existing_developer_authority_allocation': 69,
                'unallocated_headroom_not_spending_permission': 31,
                'additional_subscription': 20,
            }},
        ):
            with self.subTest(update=update):
                def read(root, path, limit):
                    raw = self.read_evidence(root, path, limit)
                    if path == m.BUDGET_REQUIREMENTS:
                        return json.dumps(dict(json.loads(raw), **update)).encode()
                    return raw

                with patch.object(m.platform.native, 'public_read', side_effect=read):
                    result = m.check()
                self.assertIn('PROJECT_BUDGET_REQUIREMENTS_INVALID', result['errors'])
                self.assertFalse(result['build_allowed'])

    def test_operator_metadata_cannot_claim_enrollment_or_effect_authority(self):
        for update in (
            {'hardware_operator_device_enrolled': True},
            {'actual_message_origin_interception_implemented': True},
            {'tamper_resistant_instruction_ledger_accepted': True},
            {'independent_effect_boundary_accepted': True},
            {'local_ledger_is_authentication_or_tamperproof': True},
            {'platform_acceptance': {'windows': False}},
        ):
            with self.subTest(update=update):
                def read(root, path, limit):
                    raw = self.read_evidence(root, path, limit)
                    if path == m.OPERATOR_ADMISSION:
                        return json.dumps(dict(json.loads(raw), **update)).encode()
                    return raw

                with patch.object(m.platform.native, 'public_read', side_effect=read):
                    result = m.check()
                self.assertIn('OPERATOR_INSTRUCTION_ORIGIN_EVIDENCE_INVALID', result['errors'])
                self.assertFalse(result['build_allowed'])

    def test_operator_binding_candidate_cannot_claim_authority(self):
        for update in ({'hardware_proof_verified': True}, {'trusted_time_verified': 0},
                       {'operator_replay_namespace_enrolled': True},
                       {'durable_nonce_consumption_accepted': True},
                       {'wired_to_privileged_effects': True}):
            with self.subTest(update=update):
                def read(root, path, limit):
                    raw = self.read_evidence(root, path, limit)
                    if path == m.OPERATOR_ADMISSION:
                        evidence = json.loads(raw)
                        evidence['operator_binding_candidate'].update(update)
                        return json.dumps(evidence).encode()
                    return raw

                with patch.object(m.platform.native, 'public_read', side_effect=read):
                    result = m.check()
                self.assertIn('OPERATOR_INSTRUCTION_ORIGIN_EVIDENCE_INVALID', result['errors'])
                self.assertFalse(result['build_allowed'])

    def test_mandatory_register_denies_missing_replaced_or_accepted_controls(self):
        for change in ('remove', 'replace-text', 'duplicate', 'promote'):
            with self.subTest(change=change):
                def read(root, path, limit):
                    raw = self.read_evidence(root, path, limit)
                    if path != m.MANDATORY_REGISTER:
                        return raw
                    register = json.loads(raw)
                    controls = register['controls']
                    if change == 'remove':
                        controls.pop()
                    elif change == 'replace-text':
                        controls[0]['requirement'] = 'changed synthetic requirement'
                    elif change == 'duplicate':
                        controls[0] = controls[1]
                    else:
                        controls[0]['runtime_accepted'] = True
                    return json.dumps(register).encode()

                with patch.object(m.platform.native, 'public_read', side_effect=read):
                    result = m.check()
                self.assertIn('MANDATORY_SECURITY_REGISTER_INVALID', result['errors'])
                self.assertFalse(result['build_allowed'])

    def test_mandatory_os_imds_policy_rejects_weakened_controls(self):
        for change in ('drop-ipv6', 'allow-fallback', 'promote-platform', 'allow-worker-sockets'):
            with self.subTest(change=change):
                def read(root, path, limit):
                    raw = self.read_evidence(root, path, limit)
                    if path != m.OS_IMDS_POLICY:
                        return raw
                    policy = json.loads(raw)
                    if change == 'drop-ipv6':
                        policy['linux_metadata_firewall']['required_destination_drops'].pop()
                    elif change == 'allow-fallback':
                        policy['trusted_brokers']['ambient_imds_or_default_credential_fallback_allowed'] = True
                    elif change == 'promote-platform':
                        policy['platform_acceptance']['linux'] = True
                    else:
                        policy['untrusted_workers']['inherited_network_handles'] = 'allow'
                    return json.dumps(policy).encode()

                with patch.object(m.platform.native, 'public_read', side_effect=read):
                    result = m.check()
                self.assertIn('MANDATORY_OS_IMDS_POLICY_INVALID', result['errors'])
                self.assertFalse(result['build_allowed'])

if __name__=='__main__':unittest.main()
