"""I_Mortal migration denial; not a native JIT issuer or acceptance service."""
from .common import CustodyDenied
from .zk_authorization import require_accepted_zk_authorization


def require_accepted_treasury_jit_signing():
    try:
        require_accepted_zk_authorization()
    except CustodyDenied:
        # Preserve the existing public migration error across all clients.
        raise CustodyDenied('TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED') from None
    # No caller flag/public reference can replace independent native acceptance.
    raise CustodyDenied('TREASURY_JIT_SIGNING_ACCEPTANCE_REQUIRED')
