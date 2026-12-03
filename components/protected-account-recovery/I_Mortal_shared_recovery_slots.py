"""I_Mortal public shared-recovery journal identifiers; no signing authority.

The historical domain is a compatibility identifier, never an admission grant.
"""
from imortal_custody.common import CustodyDenied, digest, hex_digest


def shared_recovery_issue_slot(kind, value):
    if type(kind) is not str or kind not in {'grant', 'factor'} or type(value) is not str:
        raise CustodyDenied('SHARED_ISSUER_SLOT_REQUIRED')
    return digest({'protocol':'imortal-shared-recovery-issue-slot-v1',
                   'kind':kind,'ref':hex_digest(value)})
