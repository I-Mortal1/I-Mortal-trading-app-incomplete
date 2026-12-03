"""I_Mortal pre-build denial check; pending evidence cannot authorize builds."""
from pathlib import Path
import hashlib,json,sys
ROOT=Path(__file__).resolve().parents[1]
PLAN='deployment/production-completion/I_Mortal-prebuild-security.pending.json'
OPERATOR_ADMISSION = 'deployment/production-completion/I_Mortal-operator-instruction-origin.pending.json'
HOST_ADMISSION = 'deployment/production-completion/I_Mortal-host-configuration-admission.pending.json'
BUDGET_REQUIREMENTS = 'deployment/scale/I_Mortal-project-budget-300.requirements.pending.json'
MANDATORY_REGISTER = 'deployment/production-completion/I_Mortal-expanded-mandatory-security.requirements.pending.json'
MANDATORY_TEXT_SHA256 = '01b98873a761442811a8644ae113a923208743873410f767fd50ea27e54678f7'
OS_IMDS_POLICY = 'deployment/production-completion/I_Mortal-mandatory-os-imds-isolation.policy.json'
OS_IMDS_POLICY_SHA256 = 'b68c3b465e375e617917e174255cbc058cf0cab366b918179b4ba8a1b02b89dc'
FORBIDDEN_HARNESS_CAPABILITIES = (
    'shell','bash','process_execution','dynamic_code_execution',
    'arbitrary_file_read','file_edit','environment_access','credential_access',
    'api_secret_access','private_key_access','metadata_access',
    'token_minting_or_exchange','policy_read','policy_write','arbitrary_network',
    'signing_context_override')
sys.path.insert(0,str(ROOT/'deployment/production-completion'))
import check_platform_completion as platform
import check_I_Mortal_operator_instruction_origin as operator_origin
import check_I_Mortal_threshold_action_security as threshold_actions

def mandatory_register_is_pending(register):
    if (type(register) is not dict or register.get('mandatory') is not True
            or register.get('preserves_existing_mandatory_controls') is not True
            or type(register.get('control_count')) is not int or register['control_count'] != 104
            or any(register.get(key) is not False for key in (
                'all_controls_accepted', 'full_os_imds_isolation_verified',
                'production_ready', 'live_signing_authorized'))):
        return False
    controls = register.get('controls')
    if type(controls) is not list or len(controls) != 104:
        return False
    fields = ('id', 'category', 'requirement', 'required_evidence', 'standards_mapping_basis')
    text = []
    for control in controls:
        if (type(control) is not dict or control.get('mandatory') is not True
                or control.get('status') != 'pending_evidence_reconciliation'
                or any(control.get(key) is not False for key in (
                    'implementation_accepted', 'runtime_accepted', 'exact_standard_clause_mapping_accepted'))
                or control.get('accepted_evidence') != []
                or any(type(control.get(key)) is not str or not control[key] for key in fields)):
            return False
        text.append([control[key] for key in fields])
    encoded = json.dumps(sorted(text), ensure_ascii=True, separators=(',', ':')).encode('ascii')
    return hashlib.sha256(encoded).hexdigest() == MANDATORY_TEXT_SHA256

def check(root=ROOT):
    root=Path(root).resolve()
    result=dict(title='I_Mortal mandatory pre-build security check',build_allowed=False,
                production_ready=False,live_signing_enabled=False,blockers=[],errors=[])
    try:
        origin=operator_origin.check(root)
        if origin['requirements_consistent'] is not True:
            result['errors'].append('OPERATOR_INSTRUCTION_ORIGIN_REQUIREMENTS_INVALID')
        operator = platform.native.document(platform.native.public_read(root, OPERATOR_ADMISSION, 32 * 1024))
        platforms = operator.get('platform_acceptance') if type(operator) is dict else None
        candidate = operator.get('operator_binding_candidate') if type(operator) is dict else None
        pending_binding = (
            'hardware_proof_verified', 'trusted_time_verified', 'operator_replay_namespace_enrolled',
            'durable_nonce_consumption_accepted', 'wired_to_privileged_effects',
        )
        if (type(platforms) is not dict
                or platforms.keys() != set(operator_origin.EXACT['platforms'])
                or any(value is not False for value in platforms.values())
                or type(candidate) is not dict
                or any(candidate.get(key) is not False for key in pending_binding)
                or operator.get('prebuild_gate_wired') is not True
                or operator.get('policy') != operator_origin.POLICY
                or any(operator.get(key) is not False for key in (
                    'hardware_operator_device_enrolled', 'actual_message_origin_interception_implemented',
                    'tamper_resistant_instruction_ledger_accepted', 'independent_effect_boundary_accepted',
                    'local_ledger_is_authentication_or_tamperproof',
                    'build_allowed', 'production_ready', 'live_signing_enabled'))):
            result['errors'].append('OPERATOR_INSTRUCTION_ORIGIN_EVIDENCE_INVALID')
        result['blockers'].append('operator-instruction-origin:hardware-origin-and-replay-acceptance-pending')
        plan=platform.native.document(platform.native.public_read(root,PLAN,64*1024))
        expected = {
            'title': 'I_Mortal mandatory pre-build security',
            'protocol': 'imortal-prebuild-security-pending-v1',
            'priority': 'mandatory-before-build',
            'platforms': ['windows', 'linux', 'android', 'ios', 'macos', 'browser'],
            'forbidden_harness_capabilities': list(FORBIDDEN_HARNESS_CAPABILITIES),
            'enforcement_authority': 'independently-admitted-protected-action-boundary',
            'default_deny': True,
            'allow_only_reviewed_application_operations': True,
            'read_only_operator_audits_allowed': True,
            'remediation_source_edits_allowed': True,
        }
        expected.update(dict.fromkeys((
            'build_authorized', 'production_ready', 'live_signing_enabled',
            'all_harnesses_os_isolation_accepted', 'signing_context_integrity_accepted',
            'secret_persistence_and_log_controls_accepted', 'all_final_packages_and_devices_accepted',
            'all_build_entrypoints_wired', 'existing_credentials_or_evidence_deleted',
            'agent_model_policy_read_allowed', 'agent_model_policy_write_allowed',
            'agent_model_may_select_or_override_policy', 'caller_input_may_authorize_effects',
        ), False))
        if type(plan) is not dict or plan.keys() != expected.keys():
            raise ValueError()
        if any(type(plan[key]) is not type(value) or plan[key] != value
               for key, value in expected.items()):
            raise ValueError()
        host = platform.native.document(platform.native.public_read(root, HOST_ADMISSION, 32 * 1024))
        binding = host['public_origin_binding']
        if (type(binding) is not dict or set(binding) != {
                'required_before_host_startup', 'authority',
                'request_host_origin_or_forwarded_headers_can_supply_authority',
                'unknown_host_and_mismatched_browser_origin_must_deny', 'runtime_verified'}
                or binding['required_before_host_startup'] is not True
                or binding['authority'] != 'independently-admitted-immutable-host-configuration'
                or binding['request_host_origin_or_forwarded_headers_can_supply_authority'] is not False
                or binding['unknown_host_and_mismatched_browser_origin_must_deny'] is not True
                or binding['runtime_verified'] is not False
                or host['source_gate_added'] is not True
                or host['host_startup_denied'] is not True
                or any(host[k] is not False for k in (
                    'compiled_runtime_verified', 'obfuscation_accepted',
                    'build_allowed', 'production_ready', 'live_signing_allowed'))
                or type(host['platform_acceptance']) is not dict
                or host['platform_acceptance'].keys() != set(expected['platforms'])
                or any(value is not False for value in host['platform_acceptance'].values())):
            raise ValueError()
        result['blockers'].append('authentication-host:independent-public-origin-runtime-pending')
        threshold = threshold_actions.check_workspace(root)
        if (threshold['requirements_consistent'] is not True
                or any(threshold[key] is not False for key in (
                    'threshold_runtime_accepted', 'onchain_enforcement_accepted',
                    'completion_allowed', 'build_allowed', 'production_ready', 'live_signing_enabled'))):
            result['errors'].append('THRESHOLD_ACTION_REQUIREMENTS_INVALID')
        result['blockers'].append('threshold-actions:independent-runtime-and-onchain-enforcement-pending')
        budget = platform.native.document(platform.native.public_read(root, BUDGET_REQUIREMENTS, 64 * 1024))
        required_budget = {
            'mandatory': True,
            'currency': 'USD',
            'calendar_period': 'MONTH',
            'initial_total_monthly_ceiling_usd': 300,
            'total_ceiling_includes_all_existing_plans': True,
            'existing_production_allocation_usd': 200,
            'existing_developer_authority_allocation_usd': 69,
            'remaining_unallocated_headroom_usd': 31,
            'existing_allocations_plus_headroom_usd': 300,
            'automatic_budget_increase_allowed': False,
            'registered_user_count_alone_authorizes_growth': False,
            'revenue_alone_authorizes_growth': False,
            'credits_expand_spending_authority': False,
            'costs_may_be_hidden_outside_project_labels': False,
            'billing_delay_can_be_ignored': False,
            'cloud_alerts_are_hard_spend_enforcement': False,
            'source_arithmetic_is_full_budget_enforcement': False,
            'new_paid_plan_or_subscription_authorized': False,
            'additional_paid_resource_authorized': False,
            'security_downgrade_allowed': False,
            'deployed_all_cost_controller_accepted': False,
            'cloud_changes_applied': False,
            'scope': [
                'All project-paid cloud accounts/providers',
                'Production and customer services',
                'Development, staging and authority services',
                'TEE, HSM, threshold and witness services',
                'Model/provider/API/RPC usage',
                'Database/storage/backups/recovery',
                'Networking/security/monitoring',
                'Build/release tools and recurring licences',
                'Other project-paid services and one-off charges in their billing month',
                'Applicable taxes and committed/pending charges',
            ],
            'production_ready': False,
            'live_signing_enabled': False,
        }
        allocations = {
            'existing_production_allocation': 200,
            'existing_developer_authority_allocation': 69,
            'unallocated_headroom_not_spending_permission': 31,
        }
        if (type(budget) is not dict or any(
                type(budget.get(key)) is not type(value) or budget[key] != value
                for key, value in required_budget.items())
                or type(budget.get('planning_allocations_usd')) is not dict
                or budget['planning_allocations_usd'].keys() != allocations.keys()
                or any(type(budget['planning_allocations_usd'][key]) is not int
                       or budget['planning_allocations_usd'][key] != value
                       for key, value in allocations.items())):
            result['errors'].append('PROJECT_BUDGET_REQUIREMENTS_INVALID')
        result['blockers'].append('project-budget:authenticated-all-cost-controller-pending')
        register = platform.native.document(platform.native.public_read(root, MANDATORY_REGISTER, 1024 * 1024))
        if not mandatory_register_is_pending(register):
            result['errors'].append('MANDATORY_SECURITY_REGISTER_INVALID')
        result['blockers'].append('mandatory-security:104-control-acceptance-pending')
        os_imds = platform.native.document(platform.native.public_read(root, OS_IMDS_POLICY, 32 * 1024))
        canonical = json.dumps(os_imds, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
        if hashlib.sha256(canonical).hexdigest() != OS_IMDS_POLICY_SHA256:
            result['errors'].append('MANDATORY_OS_IMDS_POLICY_INVALID')
        for feature in ('harness-isolation','native-signing-infrastructure'):
            row=platform.check(root,'deployment/production-completion/'+feature+'.matrix.json')
            if row['evidence_consistent'] is not True:
                result['blockers'].append(feature + ':evidence-invalid')
                failure = row.get('input_failure')
                code = failure.get('code') if type(failure) is dict else None
                if code == 'PUBLIC_INPUT_HASH_MISMATCH':
                    result['blockers'].append(feature + ':source-or-evidence-pin-mismatch')
                elif code == 'PUBLIC_INPUT_UNAVAILABLE':
                    result['blockers'].append(feature + ':required-public-input-unavailable')
            result['blockers'].extend(feature+':'+n for n in row['blockers'])
        result['blockers'].extend([
            'all-five-platforms-and-browser:OS-isolation-acceptance-pending',
            'signing-context:independent-exact-intent-binding-acceptance-pending',
            'secret-handling:disk-logs-dumps-swap-backups-acceptance-pending',
            'build-entrypoints:complete-enforcement-wiring-pending'])
        # This pending-only checker deliberately has no accepting configuration.
        # A future accepting implementation requires independently reviewed evidence.
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        result['errors']=['PREBUILD_SECURITY_EVIDENCE_INVALID']
    return result

if __name__=='__main__':
    print(json.dumps(check(),indent=2))
    raise SystemExit(1)
