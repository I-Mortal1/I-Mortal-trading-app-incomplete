#!/usr/bin/env python3
"""Read public deployment configuration only. Never creates resources or keys."""
import json
import sys
from pathlib import Path

REQUIRED=('tee_deployment_id','trusted_clock_source','workload_image_digest','attestation_policy_digest','attestation_key_registry','root_receipt_public_key','root_current_authority_endpoint','hsm_module_path','hsm_module_sha256','hsm_token_serial','hsm_enrollment_registry','signer_public_key_file','anchor_endpoint','anchor_trust_bundle','private_journal_path','verified_gateway_manifest','native_root_bridge','protected_ingress_egress_policy','independent_audit_reference','hardware_acceptance_evidence','signing_safety_journal','incident_authority_endpoint','native_release_manifest','native_release_current_authority','native_immutable_installation_verifier')

def inspect(config):
    blockers=[key for key in REQUIRED if not config.get(key)]
    if config.get('enabled') is not False: blockers.append('activation_requires_separate_review')
    if config.get('platform')=='amd-sev-snp':
        common=('approved_snp_launch_measurement','approved_workload_pcr_policy','native_guest_evidence_verifier','minimum_snp_svn_policy','attested_client_channel_binding','protected_record_cipher_provider')
        if config.get('attestation_provider')=='google-native-snp-v1':
            provider=('native_hardware_worker_sha256','signed_bootstrap_enrollment','signed_readonly_release','current_bootstrap_authority','google_hsm_provenance_registry')
            if config.get('workload_trust_model')!='google-vtpm-plus-snp':blockers.append('explicit_google_vtpm_trust_model')
        elif config.get('attestation_provider')=='azure-maa-sevsnpvm':provider=('maa_issuer','maa_policy_hash')
        else:
            provider=()
            blockers.append('explicit_snp_attestation_provider')
        for key in common+provider:
            if not config.get(key):blockers.append(key)
    elif config.get('platform')!='intel-tdx':blockers.append('supported_platform_not_selected')
    return {'ready_for_live_custody':False,'state':'deployment-preparation-only','configuration_presence_only':True,'protected_validation_performed':False,'missing_or_unapproved':blockers,'key_creation_performed':False,'resources_created':False}

if __name__=='__main__':
    path=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).parent/'deployment/config.example.json'
    try:
        result=inspect(json.loads(path.read_text()))
    except Exception:
        result={'ready_for_live_custody':False,'state':'invalid-public-deployment-configuration'}
    print(json.dumps(result,indent=2))
    sys.exit(2)
