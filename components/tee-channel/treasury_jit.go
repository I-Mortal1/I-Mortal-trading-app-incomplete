package teechannel

// I_Mortal migration containment, not a JIT issuer. No public config, fingerprint,
// callback or local receipt can enable signing. Replace only with independently
// accepted exact treasury-scoped, proof-bound, single-use native authorization.
// This gate applies to TLS-channel execution keys too; never owner/device anchors.
func requireTreasuryJITSigningAdmission() error { return ErrDenied }
