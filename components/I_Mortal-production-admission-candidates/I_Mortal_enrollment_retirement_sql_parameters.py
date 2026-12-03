"""I_Mortal unselected fixed retirement SQL parameters; never authority."""
import hashlib
from imortal_custody.common import CustodyDenied, canonical, hex_digest, snapshot_public_json

CLAIM_SQL = ("SELECT i_mortal_enrollment_retirement_v1.claim(%s,%s,%s,%s)")
ADVANCE_SQL = ("SELECT phase,evidence_head FROM i_mortal_enrollment_retirement_v1.advance("
               "%s,%s,%s,%s,CAST(%s AS integer),%s,%s)")
_DIGESTS = ("authority_namespace", "account_digest", "attempt_digest", "runtime_digest",
            "policy_digest", "blocked_fence_head", "reservation_checkpoint_head")
_FIELDS = (*_DIGESTS, "blocked_fence_sequence", "reservation_checkpoint_sequence",
           "revocation_epoch", "old_writer_generation", "new_writer_generation")
_ERROR = "I_MORTAL_RETIREMENT_SQL_PARAMETERS_DENIED"


def _digest(value):
    if type(value) is not str or hex_digest(value) == "0" * 64:
        raise CustodyDenied(_ERROR)
    return bytes.fromhex(value)


def _request(value):
    if type(value) is not dict or set(value) != set(_FIELDS):
        raise CustodyDenied(_ERROR)
    for name in _DIGESTS:
        _digest(value[name])
    for name, minimum in (("blocked_fence_sequence", 1),
                          ("reservation_checkpoint_sequence", 0), ("revocation_epoch", 1)):
        if type(value[name]) is not int or not minimum <= value[name] <= 2**63 - 2:
            raise CustodyDenied(_ERROR)
    old, new = value["old_writer_generation"], value["new_writer_generation"]
    if type(old) is not int or not 1 <= old <= 2**63 - 2 or type(new) is not int or new != old + 1:
        raise CustodyDenied(_ERROR)
    digest = hashlib.sha256(b"I_Mortal:RETIREMENT-REQUEST:V1\n" + canonical(value)).digest()
    return tuple(_digest(value[name]) for name in
                 ("authority_namespace", "account_digest", "attempt_digest")) + (digest,)


def retirement_claim_parameters(request):
    try:
        return _request(snapshot_public_json(request))
    except Exception:
        raise CustodyDenied(_ERROR) from None


def retirement_advance_parameters(request, expected, receipt_digest):
    try:
        value, before, receipt = snapshot_public_json([request, expected, receipt_digest])
        parameters = _request(value)
        if (type(before) is not dict or set(before) != {"phase", "evidence_head"}
                or type(before["phase"]) is not int or not 0 <= before["phase"] <= 5):
            raise CustodyDenied(_ERROR)
        return parameters + (before["phase"], _digest(before["evidence_head"]), _digest(receipt))
    except Exception:
        raise CustodyDenied(_ERROR) from None


READBACK_SQL = ("SELECT authority_namespace,account_digest,attempt_digest,request_digest,"
                "phase,previous_head,receipt_digest,evidence_head FROM "
                "i_mortal_enrollment_retirement_v1.read_phase("
                "%s,%s,%s,%s,CAST(%s AS integer),%s)")


def retirement_readback_parameters(request, outcome):
    try:
        value, result = snapshot_public_json([request, outcome])
        parameters = _request(value)
        if (type(result) is not dict or set(result) != {"phase", "evidence_head"}
                or type(result["phase"]) is not int or not 1 <= result["phase"] <= 6):
            raise CustodyDenied(_ERROR)
        return parameters + (result["phase"], _digest(result["evidence_head"]))
    except Exception:
        raise CustodyDenied(_ERROR) from None
