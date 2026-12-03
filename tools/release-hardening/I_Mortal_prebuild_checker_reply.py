"""Decode the pending-only pre-build checker without granting authority."""
import json
import re
from typing import NamedTuple

from I_Mortal_diagnostic_pipe_pump import collect_owned_prebuild_check


_TITLE = 'I_Mortal mandatory pre-build security check'
_FLAGS = ('build_allowed', 'production_ready', 'live_signing_enabled')
_FIELDS = frozenset(('title', 'errors', 'blockers', *_FLAGS))
_CODE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}', re.ASCII)


class PendingCheckerResult(NamedTuple):
    blocker_count: int
    error_count: int


def _unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError()
        fields[key] = value
    return fields


def decode_pending_checker_reply(raw):
    """Return only public counts. Invalid or authorizing replies deny."""
    try:
        if type(raw) is not bytes or not 1 <= len(raw) <= 65536:
            raise ValueError()
        row = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_fields)
        if (type(row) is not dict or row.keys() != _FIELDS
                or row['title'] != _TITLE
                or any(row[flag] is not False for flag in _FLAGS)):
            raise ValueError()
        blockers, errors = row['blockers'], row['errors']
        for codes in (blockers, errors):
            if type(codes) is not list or any(
                    type(code) is not str or _CODE.fullmatch(code) is None
                    for code in codes):
                raise ValueError()
        return PendingCheckerResult(len(blockers), len(errors))
    except (ValueError, RecursionError):
        raise ValueError('I_Mortal_PREBUILD_CHECKER_REPLY_DENIED') from None


def collect_pending_checker_result(owner, stdout_fd, stderr_fd, *, deadline):
    """Collect and decode a pending reply from an independently owned checker."""
    raw = collect_owned_prebuild_check(owner, stdout_fd, stderr_fd, deadline=deadline)
    return decode_pending_checker_reply(raw)
