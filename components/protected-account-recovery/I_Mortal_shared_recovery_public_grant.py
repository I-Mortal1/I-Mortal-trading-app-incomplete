"""I_Mortal public grant representation; no issuer, key or authority imports."""
from imortal_custody.common import snapshot_public_json


def snapshot_shared_recovery_grant(value):
    """Detach plain metadata and retain immutable public signature evidence.

    Representation checks do not establish authenticity or authorization.
    """
    if (type(value) is not dict or any(type(key) is not str for key in value)
            or set(value)!={'payload','signature'} or type(value['payload']) is not dict
            or type(value['signature']) is not bytes or len(value['signature'])!=64):
        raise ValueError()
    return {'payload':snapshot_public_json(value['payload']),'signature':value['signature']}
