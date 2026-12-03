"""I_Mortal unselected public metadata scope/time checks, never acquisition authority.

Authenticate the exact payload and independently enroll the signer, clock and
per-suite freshness profile before use. No default age/skew or base-suite
exception is supplied. This helper never fetches, allocates from declared sizes,
installs, accepts trust roots or authorizes an SDK/build.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import re

from repository_metadata import parse_release_metadata

_MONTHS = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')
_DAYS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
_MAX_TIME = 253402300799


def _deny():
    raise ValueError('REPOSITORY_SCOPE_OR_FRESHNESS_DENIED')


def _utc_seconds(text):
    # Explicit English UTC grammar; never depend on locale or host timezone.
    if type(text) is not str:
        _deny()
    match = re.fullmatch(r'(Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) '
                         r'(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) '
                         r'([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) UTC', text)
    if match is None:
        _deny()
    day_name, day, month, year, hour, minute, second = match.groups()
    try:
        value = datetime(int(year), _MONTHS.index(month) + 1, int(day),
                         int(hour), int(minute), int(second), tzinfo=timezone.utc)
        if _DAYS[value.weekday()] != day_name:
            _deny()
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        result = (value - epoch).days * 86400 + (value - epoch).seconds
        if not 0 <= result <= _MAX_TIME:
            _deny()
        return result
    except (ValueError, OverflowError):
        _deny()


@dataclass(frozen=True)
class FreshnessObservation:
    payload_sha256: str
    issued_at: int
    effective_expiry: int
    valid_until_present: bool


def inspect_release_freshness(payload, *, expected_origin, expected_label,
                              expected_suite, expected_codename, now,
                              maximum_age_seconds, maximum_future_skew_seconds):
    """Check public data against supplied expectations; not authenticated policy.

    A result does not establish that `now` is trusted or the supplied profile is
    independently approved. Static base releases need separate reviewed profiles;
    do not silently exempt them from this function or drop freshness on failure.
    """
    expected = (expected_origin, expected_label, expected_suite, expected_codename)
    if any(type(value) is not str or not 1 <= len(value) <= 128 for value in expected):
        _deny()
    if type(now) is not int or not 0 <= now <= _MAX_TIME:
        _deny()
    if type(maximum_age_seconds) is not int or not 1 <= maximum_age_seconds <= 2147483647:
        _deny()
    if (type(maximum_future_skew_seconds) is not int
            or not 0 <= maximum_future_skew_seconds <= maximum_age_seconds):
        _deny()
    try:
        metadata = parse_release_metadata(payload)
        if (metadata.origin, metadata.label, metadata.suite, metadata.codename) != expected:
            _deny()
        issued = _utc_seconds(metadata.date_text)
        if issued > now + maximum_future_skew_seconds:
            _deny()
        expiry = issued + maximum_age_seconds
        has_valid_until = metadata.valid_until_text is not None
        if has_valid_until:
            valid_until = _utc_seconds(metadata.valid_until_text)
            if valid_until <= issued:
                _deny()
            expiry = min(expiry, valid_until)
        if now >= expiry:
            _deny()
        return FreshnessObservation(metadata.payload_sha256, issued, expiry, has_valid_until)
    except (ValueError, TypeError, UnicodeError, OverflowError):
        _deny()
