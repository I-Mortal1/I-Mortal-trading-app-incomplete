"""I_Mortal unselected Linux byte handoff; returned output is UNVERIFIED.

No process creation, cryptographic signature acceptance, keyring enrollment,
parsing, download or build authorization. A separately admitted owner must
establish exact verifier identity and provenance before composing this helper.
"""
from dataclasses import dataclass
import hashlib

from repository_verifier_pump import collect_verifier_pipes
from repository_sealed_payload import owned_sealed_payload, read_sealed_payload
from repository_verifier_status import decode_untrusted_signature_statement, UntrustedSignatureStatement


@dataclass(frozen=True)
class UnverifiedVerifierOutput:
    payload: bytes
    machine_status: bytes
    stderr: bytes


@dataclass(frozen=True)
class UntrustedPayloadStatement:
    payload: bytes
    payload_sha256: str
    signature_statement: UntrustedSignatureStatement
    stderr_sha256: str
    stderr_bytes: int


def collect_unverified_payload(owner, fds, *, timeout, payload_limit,
                               status_limit, error_limit, aggregate_limit):
    """Complete reader cleanup and sealed-storage closure before byte release.

    No `verified` or `accepted` field exists. Even successful child exit and
    correct seals may accompany an invalid signature or attacker-supplied data.
    Native process admission, signer/status validation and currentness remain
    mandatory before parsing for any acquisition effect.
    """
    output = None
    snapshot = None
    try:
        output = collect_verifier_pipes(
            owner, fds, timeout=timeout, payload_limit=payload_limit,
            status_limit=status_limit, error_limit=error_limit,
            aggregate_limit=aggregate_limit)
        # Reader has already retired/reaped its owner before returning bytes.
        # Finalization has no child writer and no mutable pathname handoff.
        with owned_sealed_payload(output[0]) as fd:
            snapshot = read_sealed_payload(fd)
            if snapshot != output[0]:
                raise ValueError('REPOSITORY_PAYLOAD_SNAPSHOT_MISMATCH')
        # Only reached after sealed storage closed without cleanup uncertainty.
        return UnverifiedVerifierOutput(snapshot, output[1], output[2])
    except (Exception, KeyboardInterrupt):
        raise ValueError('REPOSITORY_PAYLOAD_HANDOFF_DENIED') from None
    finally:
        # Public byte references only; this is not a claim of secure erasure.
        output = None
        snapshot = None


def collect_untrusted_statement(owner, fds, *, timeout, payload_limit,
                                status_limit, error_limit, aggregate_limit):
    """Group one collected payload/transcript attempt; never grant authority.

    Grouping and digests do not cryptographically bind a signature to bytes.
    Only independently admitted verifier execution and exclusive channel
    ownership can establish that provenance. No caller-supplied transcript,
    signature-success flag or expected digest is accepted by this interface.
    Algorithm selection, enrolled signer/currentness, scope, trusted time and
    antirollback still require protected admission before repository effects.
    """
    output = None
    try:
        output = collect_unverified_payload(
            owner, fds, timeout=timeout, payload_limit=payload_limit,
            status_limit=status_limit, error_limit=error_limit,
            aggregate_limit=aggregate_limit)
        if type(output) is not UnverifiedVerifierOutput:
            raise ValueError('UNEXPECTED_PUBLIC_OUTPUT')
        statement = decode_untrusted_signature_statement(output.machine_status)
        return UntrustedPayloadStatement(
            output.payload, hashlib.sha256(output.payload).hexdigest(), statement,
            hashlib.sha256(output.stderr).hexdigest(), len(output.stderr))
    except (Exception, KeyboardInterrupt):
        raise ValueError('REPOSITORY_PAYLOAD_HANDOFF_DENIED') from None
    finally:
        output = None
