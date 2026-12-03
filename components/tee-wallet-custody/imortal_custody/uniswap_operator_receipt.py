"""Public receipt validation for the protected Uniswap operator client."""

from .common import CustodyDenied, hex_digest, strict_json

_FIELDS = {
    'protocol', 'intent_ref', 'binding_digest', 'plan_digest',
    'completion_digest', 'staged', 'activated',
}


def validate_uniswap_operator_receipt(payload, *, intent_ref, binding_digest, plan_digest):
    """Return the completion digest from a receipt read on the admitted channel."""
    try:
        if type(payload) is not bytes or not 0 < len(payload) <= 4096:
            raise ValueError()
        expected = (intent_ref, binding_digest, plan_digest)
        for value in expected:
            if type(value) is not str:
                raise ValueError()
            hex_digest(value)
        receipt = strict_json(payload)
        if (type(receipt) is not dict or set(receipt) != _FIELDS
                or receipt['protocol'] != 'imortal-uniswap-input-received-v1'
                or receipt['staged'] is not True or receipt['activated'] is not False
                or (receipt['intent_ref'], receipt['binding_digest'], receipt['plan_digest']) != expected
                or type(receipt['completion_digest']) is not str):
            raise ValueError()
        return hex_digest(receipt['completion_digest'])
    except (ValueError, TypeError, CustodyDenied, RecursionError):
        raise CustodyDenied('UNISWAP_OPERATOR_RECEIPT_DENIED_OR_UNCERTAIN') from None
