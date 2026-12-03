"""Request-owned login revalidation input for protected session writers."""
from dataclasses import dataclass
from typing import Callable

from .authentication_login_evidence import CheckedInitialLoginEvidence
from .authentication_login_write_binding import InitialLoginSessionWriteBinding
from .authentication_login_write_revalidation import revalidate_initial_login_session_write


@dataclass(frozen=True, slots=True)
class InitialLoginWriteGuard:
    """Protected issuer composition; construction alone conveys no authority."""

    binding: InitialLoginSessionWriteBinding
    evidence: CheckedInitialLoginEvidence
    key_record: dict
    login_challenge: dict
    registry_spki: bytes
    trust_spki: bytes
    trusted_clock: Callable[[], int]
    read_currentness_receipt: Callable[[bytes], bytes]

    def revalidate(self, *, plan, challenge):
        revalidate_initial_login_session_write(
            expected_binding=self.binding, evidence=self.evidence, key_record=self.key_record,
            login_challenge=self.login_challenge, write_plan=plan, operation_challenge=challenge,
            registry_spki=self.registry_spki, trust_spki=self.trust_spki, trusted_clock=self.trusted_clock,
            read_currentness_receipt=self.read_currentness_receipt,
        )
