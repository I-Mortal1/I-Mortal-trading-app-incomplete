"""I_Mortal unselected frozen-transfer preparation, never factory admission.

The independently admitted factory retains exclusive ownership and watchdog
responsibility until successful return. Failure closes nothing: the factory
must retire/reap its child and close the exact retained handles. No launcher,
unfreeze, path lookup, credential access or caller-created approval token.
"""
import io

from I_Mortal_linux_verifier_owner import LinuxVerifierPipeOwner
from I_Mortal_linux_verifier_transfer import validate_verifier_cgroup_transfer


def prepare_frozen_verifier_owner(directory, pidfd, events, kill,
                                  payload, machine_status, stderr):
    """Validate the frozen transfer around construction of an unadmitted owner.

    Requires exact raw FileIO pipes, not subclassed/caller-defined stream methods.
    Both validation passes observe the same seven descriptor numbers. Exclusive
    native ownership, entry fencing and migration prevention remain factory
    requirements: repeated observations alone cannot eliminate races.
    Successful return neither unfreezes the child nor authenticates its binary,
    keyring, signer, repository profile or instruction origin.
    """
    try:
        streams = (payload, machine_status, stderr)
        if (any(type(fd) is not int or fd < 3 for fd in (directory, pidfd, events, kill))
                or any(type(stream) is not io.FileIO for stream in streams)):
            raise ValueError('INVALID_TRANSFER_TYPES')
        readers = tuple(io.FileIO.fileno(stream) for stream in streams)
        descriptors = (directory, pidfd, events, kill, *readers)
        if any(type(fd) is not int or fd < 3 for fd in readers) or len(set(descriptors)) != 7:
            raise ValueError('INVALID_TRANSFER_DESCRIPTORS')
        validate_verifier_cgroup_transfer(*descriptors)
        owner = LinuxVerifierPipeOwner(directory, pidfd, *streams,
                                       events_fd=events, kill_fd=kill)
        if tuple(io.FileIO.fileno(stream) for stream in streams) != readers:
            raise ValueError('TRANSFER_CHANGED')
        validate_verifier_cgroup_transfer(*descriptors)
        if owner.validate_pipes(readers) is not True:
            raise ValueError('OWNER_CHANGED')
        return owner
    except (Exception, KeyboardInterrupt):
        # No ambiguous-number close, partial ownership transfer or hidden retry.
        raise ValueError('I_Mortal_VERIFIER_PREPARATION_DENIED') from None
