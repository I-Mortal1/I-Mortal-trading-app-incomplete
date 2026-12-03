"""Protected composition candidate for role-enrolled membership admission."""

from imortal_custody.common import CustodyDenied, snapshot_public_json, strict_json
from membership_admission_candidate import attempt_membership_admission
from membership_replay import describe_membership_reservation
from membership_replay_journal import AnchoredMembershipJournal
from membership_role_registry import lookup_membership_role_key


def attempt_enrolled_membership_admission(
    *, raw, expected_raw, subject, plan, signature, replay_journal, read_enrollment, trusted_clock,
):
    """Resolve the role key independently before passing a proof to admission.

    The protected caller owns the expected intent, registry reader, clock, and
    dedicated replay journal. This candidate has no membership write capability.
    """
    last_time = 0

    def clock():
        nonlocal last_time
        now = trusted_clock()
        if type(now) is not int or not last_time <= now < 2**63:
            raise ValueError()
        last_time = now
        return now

    def lookup():
        return lookup_membership_role_key(
            expected_raw=expected_raw, subject=subject, plan=plan,
            read_enrollment=read_enrollment, trusted_clock=clock,
        )

    try:
        if type(replay_journal) is not AnchoredMembershipJournal:
            raise ValueError()
        subject, plan = snapshot_public_json([subject, plan])
        enrollment = lookup()
        key = strict_json(enrollment.key_record_json.decode('utf-8'))
        now = clock()
        if now >= enrollment.expires_at:
            raise ValueError()
        expected_reservation = describe_membership_reservation(
            expected_raw, expected_raw=expected_raw, subject=subject, plan=plan,
            key_record=key, expected_key_record=key, now=now,
        )

        def is_current(reservation):
            return reservation == expected_reservation and lookup() == enrollment

        return attempt_membership_admission(
            raw=raw, expected_raw=expected_raw, subject=subject, plan=plan,
            key_record=key, expected_key_record=key, enrolled_public_spki=enrollment.public_spki,
            signature=signature, now=now, replay_journal=replay_journal, is_current=is_current,
        )
    except Exception:
        raise CustodyDenied('MEMBERSHIP_ADMISSION_DENIED_OR_UNCERTAIN') from None
