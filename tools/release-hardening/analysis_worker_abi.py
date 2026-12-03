"""I_Mortal current diagnostic Node ABI preflight. Pure review data only.

Never opens descriptors/files, constructs streams, starts a process or grants
authority. Descriptor labels are not kernel provenance or measured admission.
"""
STANDARD={0:('null-input','character-device','read-only'),
          1:('public-output','anonymous-pipe','write-only'),
          2:('public-diagnostics','anonymous-pipe','write-only')}

def _record(value, fields, error):
    # Exact builtins only: no subclass iteration/hash/equality hooks at review.
    if type(value) is not dict or len(value) != len(fields):
        raise ValueError(error)
    if any(type(key) is not str for key in value):
        raise ValueError(error)
    if set(value) != fields:
        raise ValueError(error)


def review(proposal):
    _record(proposal, {'protocol','worker_role','script','descriptors','ipc_ports','enabled'}, 'EXACT_NODE_ABI_PROPOSAL_REQUIRED')
    if any(type(proposal[key]) is not str for key in ('protocol','worker_role','script')):raise ValueError('EXACT_NODE_ABI_STRING_FIELDS_REQUIRED')
    if proposal['protocol']!='imortal-analysis-node-abi-review-v1' or proposal['worker_role']!='analysis-node' or proposal['enabled']is not False:raise ValueError('DISABLED_ANALYSIS_NODE_ROLE_REQUIRED')
    if proposal['script']!='/test/probe.mjs':raise ValueError('CURRENT_NODE_SCRIPT_ABI_MISMATCH')
    descriptors=proposal['descriptors']
    if type(descriptors)is not list or not 3<=len(descriptors)<=16:raise ValueError('EXACT_DESCRIPTOR_METADATA_REQUIRED')
    seen=set()
    for row in descriptors:
        _record(row, {'slot','role','kind','access'}, 'EXACT_DESCRIPTOR_METADATA_REQUIRED')
        if any(type(row[key]) is not str for key in ('role','kind','access')):raise ValueError('EXACT_DESCRIPTOR_STRING_FIELDS_REQUIRED')
        slot=row['slot']
        if type(slot)is not int or slot<0 or slot>255 or slot in seen:raise ValueError('DESCRIPTOR_SLOT_INVALID')
        seen.add(slot)
        if slot>=3:raise ValueError('NATIVE_CHANNEL_INHERITANCE_DENIED')
        if (row['role'],row['kind'],row['access'])!=STANDARD[slot]:raise ValueError('STANDARD_STREAM_ROLE_MISMATCH')
    if seen!=set(STANDARD):raise ValueError('EXACT_STANDARD_STREAMS_REQUIRED')
    if type(proposal['ipc_ports'])is not list or proposal['ipc_ports']:raise ValueError('NODE_PRODUCTION_IPC_PROFILE_NOT_IMPLEMENTED')
    return {'title':'I_Mortal Node descriptor-role compatibility review',
        'current_diagnostic_abi_consistent':True,'native_channels_inherited':False,
        'current_script':proposal['script'],'current_descriptor_slots':[0,1,2],
        'production_ipc_implemented':False,'authenticated_production_ipc_accepted':False,
        'native_authority_channels_may_be_passed_to_node':False,'descriptor_metadata_is_kernel_provenance':False,
        'trusted_receiver_or_credential_binding_in_model_worker_allowed':False,
        'launch_allowed':False,'production_ready':False,'credential_enrollment_enabled':False,'live_signing_enabled':False,
        'platform_acceptance':{p:False for p in ('windows','linux','android','ios','macos')},'browser_acceptance':False,
        'required_before_new_node_ipc_abi':[
            'Separate the trusted receiver/credential-binding service from the untrusted model worker; never merge their role inventories.',
            'A separately reviewed native Node descriptor inventory and fixed bootstrap ABI; preserve existing guard requirements.',
            'Measured factory ownership, peer/currentness, message scope, deadline/revocation and process-group retirement.',
            'Keep capability/private authority channels and signing/credential brokers native; Node receives public scoped replies only.',
            'Retain existing four-operation relay framing, sender credentials and attached-rights rejection.',
            'Accept immutable entry/dependencies, independent authority and all five platforms/packages/devices before launch.']}

def current_proposal():
    return {'protocol':'imortal-analysis-node-abi-review-v1','worker_role':'analysis-node','script':'/test/probe.mjs',
        'descriptors':[{'slot':slot,'role':values[0],'kind':values[1],'access':values[2]}for slot,values in STANDARD.items()],
        'ipc_ports':[],'enabled':False}
