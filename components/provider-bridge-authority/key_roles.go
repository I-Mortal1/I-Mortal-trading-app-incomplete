package bridgeauthority

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	channel "imortal.local/tee-channel"
	"time"
)

// KeyRoleRecord is independently verified public enrollment, never a request's
// own role claim. Every fingerprint is SHA-256 of canonical DER public SPKI.
// OwnerFingerprints must cover ALL owner/device/approval/recovery keys for this
// account, including historical/revoked keys, so none can become execution keys.
type KeyRoleRecord struct {
	Account, Fingerprint             [32]byte
	Role                             string
	Roles                            []string
	OwnerFingerprints                [][32]byte
	Revision                         uint64
	Expires                          time.Time
	HardwareProtected, NonExportable bool
}
type KeyRoleRegistry interface {
	ResolveExecutionKey(context.Context, [32]byte, [32]byte) (KeyRoleRecord, error)
	IsCurrentExecutionKey(context.Context, KeyRoleRecord) error
}

// CheckExecutionKeyRole is an additional pre-signing guard, NOT enrollment,
// attestation or a signature. It reads only DER PUBLIC keys and enrolled metadata.
// No owner/private key, signer handle or arbitrary digest is accepted/returned.
// The independently authenticated registry and clock remain mandatory. Callers
// must externally bound callbacks and bind a successful check to exact signing
// authorization; this standalone check cannot itself enable a signing operation.
func CheckExecutionKeyRole(ctx context.Context, registry KeyRoleRegistry, clock channel.Clock, account [32]byte, role string, publicSPKI []byte) (err error) {
	defer func() {
		if recover() != nil {
			err = channel.ErrDenied
		}
	}()
	if ctx == nil || ctx.Err() != nil || registry == nil || clock == nil || account == ([32]byte{}) || (role != "agent" && role != "gateway") || len(publicSPKI) == 0 || len(publicSPKI) > 4096 {
		return channel.ErrDenied
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second {
		return channel.ErrDenied
	}
	key, e := x509.ParsePKIXPublicKey(publicSPKI)
	if e != nil {
		return channel.ErrDenied
	}
	canonical, e := x509.MarshalPKIXPublicKey(key)
	if e != nil || string(canonical) != string(publicSPKI) {
		return channel.ErrDenied
	}
	fingerprint := sha256.Sum256(canonical)
	before, e := clock.Now(ctx)
	if e != nil || ctx.Err() != nil {
		return channel.ErrDenied
	}
	record, e := registry.ResolveExecutionKey(ctx, account, fingerprint)
	if e != nil || ctx.Err() != nil {
		return channel.ErrDenied
	}
	// Copy variable public metadata before currentness callbacks.
	record.Roles = append([]string(nil), record.Roles...)
	record.OwnerFingerprints = append([][32]byte(nil), record.OwnerFingerprints...)
	if record.Account != account || record.Fingerprint != fingerprint || record.Role != role || len(record.Roles) != 1 || record.Roles[0] != role || record.Revision == 0 || !record.HardwareProtected || !record.NonExportable || !before.Before(record.Expires) || len(record.OwnerFingerprints) == 0 || len(record.OwnerFingerprints) > 64 {
		return channel.ErrDenied
	}
	seen := make(map[[32]byte]bool)
	for _, owner := range record.OwnerFingerprints {
		if owner == ([32]byte{}) || owner == fingerprint || seen[owner] {
			return channel.ErrDenied
		}
		seen[owner] = true
	}
	copyRecord := record
	copyRecord.Roles = append([]string(nil), record.Roles...)
	copyRecord.OwnerFingerprints = append([][32]byte(nil), record.OwnerFingerprints...)
	if registry.IsCurrentExecutionKey(ctx, copyRecord) != nil || ctx.Err() != nil {
		return channel.ErrDenied
	}
	after, e := clock.Now(ctx)
	if e != nil || ctx.Err() != nil || after.Before(before) || !after.Before(record.Expires) {
		return channel.ErrDenied
	}
	return nil
}
