"""I_Mortal unselected recovery-pending metadata; never recovery authority."""
import hashlib
from imortal_custody.common import CustodyDenied, canonical, hex_digest, snapshot_public_json

_ERROR = "I_MORTAL_ENROLLMENT_RECOVERY_RECORD_DENIED"
_DIGESTS = ("authority_namespace", "account_digest", "recovery_attempt_digest",
            "policy_digest", "runtime_digest", "reconciliation_receipt_digest",
            "revocation_receipt_digest", "writer_fence_receipt_digest")
_FIELDS = (*_DIGESTS, "blocked_fence", "reservation_checkpoint", "old_writer_generation",
           "new_writer_generation", "issued_ms", "expires_ms")


def _integer(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise CustodyDenied(_ERROR)
    return value


def _digest(value):
    if type(value) is not str or hex_digest(value) == "0" * 64:
        raise CustodyDenied(_ERROR)
    return value


def recovery_pending_record(proposal, now_ms):
    """Check public structure only. Receipt digests are NOT verified receipts.

    Output always remains blocked; do not feed it to require_clear or treat it
    as approval. Native authority must authenticate every source independently.
    """
    try:
        value, now = snapshot_public_json([proposal, now_ms])
        if type(value) is not dict or set(value) != set(_FIELDS):
            raise CustodyDenied(_ERROR)
        _integer(now, 0, 2**63 - 1)
        for name in _DIGESTS:
            _digest(value[name])
        for name in ("blocked_fence", "reservation_checkpoint"):
            checkpoint = value[name]
            if type(checkpoint) is not dict or set(checkpoint) != {"sequence", "head"}:
                raise CustodyDenied(_ERROR)
            _integer(checkpoint["sequence"], 1 if name == "blocked_fence" else 0, 2**63 - 2)
            _digest(checkpoint["head"])
        old = _integer(value["old_writer_generation"], 1, 2**63 - 2)
        if _integer(value["new_writer_generation"], 2, 2**63 - 1) != old + 1:
            raise CustodyDenied(_ERROR)
        issued = _integer(value["issued_ms"], 0, 2**63 - 1)
        expires = _integer(value["expires_ms"], 1, 2**63 - 1)
        if not issued <= now < expires or not 0 < expires - issued <= 60000:
            raise CustodyDenied(_ERROR)
        record = {"protocol": "I_Mortal-enrollment-recovery-pending-v1",
                  "state": "recovery-pending", "sensitive_admission_allowed": False,
                  "proposal": value}
        digest = hashlib.sha256(
            b"I_Mortal:ENROLLMENT-RECOVERY-PENDING:V1\n" + canonical(record)).hexdigest()
        return {"record": record, "record_digest": digest}
    except Exception:
        raise CustodyDenied(_ERROR) from None
