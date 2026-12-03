"""Compose independently anchored role enrollment and membership replay."""

from imortal_custody.common import CustodyDenied
from membership_enrolled_admission import attempt_enrolled_membership_admission
from membership_replay_journal import AnchoredMembershipJournal
from membership_role_registry_journal import AnchoredMembershipRoleRegistry


def attempt_anchored_membership_admission(
    *, raw, expected_raw, subject, plan, signature, registry_journal, registry_stream,
    replay_journal, replay_stream, trusted_clock,
):
    """Use separately provisioned protected stores for an exact admission attempt."""
    try:
        registry = AnchoredMembershipRoleRegistry(journal=registry_journal, expected_stream=registry_stream)
        replay = AnchoredMembershipJournal(journal=replay_journal, expected_stream=replay_stream,
                                           trusted_clock=trusted_clock)
        if (registry_stream == replay_stream or registry_journal.path == replay_journal.path
                or registry_journal.db is replay_journal.db):
            raise ValueError()
        return attempt_enrolled_membership_admission(
            raw=raw, expected_raw=expected_raw, subject=subject, plan=plan, signature=signature,
            replay_journal=replay, read_enrollment=registry.read_enrollment, trusted_clock=trusted_clock,
        )
    except Exception:
        raise CustodyDenied('MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN') from None
