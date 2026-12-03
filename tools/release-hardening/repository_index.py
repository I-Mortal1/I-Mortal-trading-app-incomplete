"""I_Mortal unselected Release-to-index consistency, never trust/admission.

The Release payload must independently originate from an accepted verifier.
This helper does not authenticate that origin, select policy, decompress data,
fetch files or authorize package extraction/builds. The cap is checked after
receipt; the transport must enforce its own limits before allocation.
"""
import hashlib
import re
from dataclasses import dataclass

from repository_metadata import parse_release_metadata


@dataclass(frozen=True)
class IndexObservation:
    release_sha256: str
    index_path: str
    index_sha256: str
    index_bytes: int


def inspect_index_binding(release_payload, index_payload, *, expected_path,
                          maximum_index_bytes):
    """Compare exact public snapshots; a result is not authenticated approval."""
    denied = ValueError('REPOSITORY_INDEX_BINDING_DENIED')
    if (type(expected_path) is not str or not 1 <= len(expected_path) <= 512
            or re.fullmatch(r'[A-Za-z0-9_+./@-]+', expected_path) is None
            or expected_path.startswith('/')
            or any(part in ('', '.', '..') for part in expected_path.split('/'))):
        raise denied
    # Deliberately independent from the larger scalar bound in Release metadata.
    if (type(maximum_index_bytes) is not int
            or not 1 <= maximum_index_bytes <= 64 * 1024 * 1024):
        raise denied
    if type(index_payload) is not bytes or not 1 <= len(index_payload) <= maximum_index_bytes:
        raise denied
    try:
        metadata = parse_release_metadata(release_payload)
    except (ValueError, TypeError, UnicodeError, OverflowError):
        raise denied from None
    record = metadata.sha256_indices.get(expected_path)
    if record is None or record.bytes != len(index_payload):
        raise denied
    digest = hashlib.sha256(index_payload).hexdigest()
    if digest != record.sha256:
        raise denied
    return IndexObservation(metadata.payload_sha256, expected_path, digest, len(index_payload))
