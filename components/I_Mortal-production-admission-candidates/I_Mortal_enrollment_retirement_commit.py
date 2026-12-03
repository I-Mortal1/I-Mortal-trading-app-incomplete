"""I_Mortal unselected retirement public commit consistency; never authority."""
import hashlib
from imortal_custody.common import CustodyDenied, snapshot_public_json
from I_Mortal_enrollment_retirement_sql_parameters import retirement_advance_parameters
_ERROR = "I_MORTAL_RETIREMENT_COMMIT_DENIED_OR_UNCERTAIN"


def validate_retirement_commit(request, expected, receipt_digest, result, stored):
    """Caller must independently verify actual commit and readback provenance."""
    try:
        action, before, receipt, outcome, row = snapshot_public_json(
            [request, expected, receipt_digest, result, stored])
        namespace, account, attempt, request_hash, previous_phase, previous_head, receipt_hash = (
            retirement_advance_parameters(action, before, receipt))
        if (type(outcome) is not dict or set(outcome) != {"phase", "evidence_head"}
                or type(row) is not dict or set(row) != {"authority_namespace", "account_digest",
                    "attempt_digest", "request_digest", "phase", "previous_head", "receipt_digest", "evidence_head"}
                or type(outcome["phase"]) is not int or outcome["phase"] != previous_phase + 1
                or type(row["phase"]) is not int or row["phase"] != outcome["phase"]):
            raise CustodyDenied(_ERROR)
        next_head = hashlib.sha256(b"I_Mortal:RETIREMENT-PHASE:V1\n" + previous_head
            + (previous_phase + 1).to_bytes(4, "big") + namespace + account + attempt
            + request_hash + receipt_hash).hexdigest()
        exact = {"authority_namespace": namespace.hex(), "account_digest": account.hex(),
                 "attempt_digest": attempt.hex(), "request_digest": request_hash.hex(),
                 "phase": previous_phase + 1, "previous_head": previous_head.hex(),
                 "receipt_digest": receipt_hash.hex(), "evidence_head": next_head}
        if (row != exact or type(outcome["evidence_head"]) is not str
                or outcome["evidence_head"] != next_head or next_head == previous_head.hex()):
            raise CustodyDenied(_ERROR)
        return {"phase": previous_phase + 1, "evidence_head": next_head}
    except Exception:
        raise CustodyDenied(_ERROR) from None
