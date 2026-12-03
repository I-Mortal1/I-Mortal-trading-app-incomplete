import unittest

from imortal_custody.common import CustodyDenied, canonical
from imortal_custody.uniswap_operator_receipt import validate_uniswap_operator_receipt


class Tests(unittest.TestCase):
    def test_public_receipt_accepts_only_the_expected_inactive_stage(self):
        expected = dict(intent_ref='1'*64, binding_digest='2'*64, plan_digest='3'*64)
        receipt = dict(protocol='imortal-uniswap-input-received-v1', **expected,
                       completion_digest='4'*64, staged=True, activated=False)
        payload = canonical(receipt)
        self.assertEqual(validate_uniswap_operator_receipt(payload, **expected), '4'*64)
        for changes in (dict(intent_ref='5'*64), dict(binding_digest='5'*64),
                        dict(plan_digest='5'*64), dict(completion_digest=True),
                        dict(activated=0), dict(staged=1), dict(credential='fixture')):
            with self.subTest(fields=tuple(changes)):
                with self.assertRaisesRegex(CustodyDenied, '^UNISWAP_OPERATOR_RECEIPT_DENIED_OR_UNCERTAIN$'):
                    validate_uniswap_operator_receipt(canonical({**receipt, **changes}), **expected)
        for invalid in (payload[:-1]+b',"staged":true}', b' '*4097, bytearray(payload), b''):
            with self.assertRaisesRegex(CustodyDenied, '^UNISWAP_OPERATOR_RECEIPT_DENIED_OR_UNCERTAIN$'):
                validate_uniswap_operator_receipt(invalid, **expected)
