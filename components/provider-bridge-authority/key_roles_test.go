package bridgeauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	channel "imortal.local/tee-channel"
	"testing"
	"time"
)

type roleRegistry struct {
	record  KeyRoleRecord
	current func(context.Context, KeyRoleRecord) error
}

func (r roleRegistry) ResolveExecutionKey(context.Context, [32]byte, [32]byte) (KeyRoleRecord, error) {
	return r.record, nil
}
func (r roleRegistry) IsCurrentExecutionKey(ctx context.Context, record KeyRoleRecord) error {
	if r.current != nil {
		return r.current(ctx, record)
	}
	return nil
}
func TestExecutionOwnerKeySeparation(t *testing.T) {
	for _, name := range []string{"valid-agent", "valid-gateway", "owner-alias", "extra-owner-role", "extra-gateway-role", "wrong-account", "wrong-fingerprint", "wrong-role", "no-owner-inventory", "zero-owner", "duplicate-owner", "software-key", "exportable", "revoked", "expired", "clock-rollback", "private-key-der", "owner-role"} {
		t.Run(name, func(t *testing.T) {
			key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			public, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
			if e != nil {
				t.Fatal(e)
			}
			account := [32]byte{1}
			fingerprint := sha256.Sum256(public)
			role := "agent"
			if name == "valid-gateway" {
				role = "gateway"
			}
			record := KeyRoleRecord{Account: account, Fingerprint: fingerprint, Role: role, Roles: []string{role}, OwnerFingerprints: [][32]byte{{2}}, Revision: 1, Expires: now.Add(time.Minute), HardwareProtected: true, NonExportable: true}
			registry := roleRegistry{record: record}
			calls := 0
			clock := clockFunc(func(context.Context) (time.Time, error) {
				calls++
				if name == "clock-rollback" && calls > 1 {
					return now.Add(-time.Second), nil
				}
				return now, nil
			})
			switch name {
			case "owner-alias":
				registry.record.OwnerFingerprints = append(record.OwnerFingerprints, fingerprint)
			case "extra-owner-role":
				registry.record.Roles = append(record.Roles, "owner")
			case "extra-gateway-role":
				registry.record.Roles = append(record.Roles, "gateway")
			case "wrong-account":
				registry.record.Account[1] = 1
			case "wrong-fingerprint":
				registry.record.Fingerprint[1] ^= 1
			case "wrong-role":
				registry.record.Role = "owner"
			case "no-owner-inventory":
				registry.record.OwnerFingerprints = nil
			case "zero-owner":
				registry.record.OwnerFingerprints = [][32]byte{{}}
			case "duplicate-owner":
				registry.record.OwnerFingerprints = append(record.OwnerFingerprints, record.OwnerFingerprints[0])
			case "software-key":
				registry.record.HardwareProtected = false
			case "exportable":
				registry.record.NonExportable = false
			case "revoked":
				registry.current = func(context.Context, KeyRoleRecord) error { return errors.New("private detail") }
			case "expired":
				registry.record.Expires = now
			case "private-key-der":
				public = []byte("PRIVATE KEY INPUT IS NOT ACCEPTED")
			case "owner-role":
				role = "owner"
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			e = CheckExecutionKeyRole(ctx, registry, clock, account, role, public)
			if name == "valid-agent" || name == "valid-gateway" {
				if e != nil {
					t.Fatal("separate protected execution key denied")
				}
			} else if e != channel.ErrDenied {
				t.Fatal("owner/invalid execution key accepted")
			}
		})
	}
}
