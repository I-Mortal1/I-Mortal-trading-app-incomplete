//go:build linux && !android

package bridgeauthority

import (
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	channel "imortal.local/tee-channel"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

type registryDeviceCloserFixture struct {
	calls atomic.Int32
	err   error
}

func (c *registryDeviceCloserFixture) Close() error { c.calls.Add(1); return c.err }

type registryDeviceAdmissionFixture struct{ calls atomic.Int32 }

func (a *registryDeviceAdmissionFixture) AuthorizeChannel(context.Context, channel.Binding) error {
	a.calls.Add(1)
	return nil
}
func (a *registryDeviceAdmissionFixture) AuthorizeTPMDevice(context.Context, channel.Binding, channel.TPMDeviceIdentity) error {
	a.calls.Add(1)
	return nil
}
func TestRegistryDeviceInputs(t *testing.T) {
	for _, mode := range []string{"valid", "policy-hash", "binding", "missing-device", "partial-device", "expired", "wrong-slot", "supplied-signer", "nil-context", "no-deadline", "long-deadline", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			raw, c, _ := rolePolicyFixture(t)
			b := policyBootstrap(t, raw, c)
			b.deviceIdentity = channel.TPMDeviceIdentity{ObjectDevice: 1, Inode: 2, DeviceNumber: 3}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var call context.Context = ctx
			fd := 5
			switch mode {
			case "policy-hash":
				raw = append(raw, ' ')
			case "binding":
				c.Binding.Workload[0] ^= 1
			case "missing-device":
				b.deviceIdentity = channel.TPMDeviceIdentity{}
			case "partial-device":
				b.deviceIdentity.Inode = 0
			case "expired":
				b.until = time.Now().Add(-time.Second)
			case "wrong-slot":
				fd = 6
			case "supplied-signer":
				c.Signer = &channel.Signer{}
			case "nil-context":
				call = nil
			case "no-deadline":
				call = context.Background()
			case "long-deadline":
				var stop context.CancelFunc
				call, stop = context.WithTimeout(context.Background(), time.Minute)
				defer stop()
			case "cancelled":
				cancel()
			}
			if registryDeviceInputsValid(call, b, raw, c, fd) != (mode == "valid") {
				t.Fatal("metadata preflight result")
			}
		})
	}
}
func TestRegistryDeviceFactoryFailureBurnsAttemptWithoutTakingDescriptor(t *testing.T) {
	raw, c, _ := rolePolicyFixture(t)
	b := policyBootstrap(t, raw, c)
	b.deviceIdentity = channel.TPMDeviceIdentity{ObjectDevice: 1, Inode: 2, DeviceNumber: 3}
	file, err := os.CreateTemp(t.TempDir(), "public-descriptor")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 20)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	authority := &registryDeviceAdmissionFixture{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	owned, err := NewExecutionRegistryRoleWithInheritedDevice(ctx, b, raw, c, fd, authority, authority)
	if err != channel.ErrDenied || owned != nil || !b.materialized.Load() || authority.calls.Load() != 0 {
		t.Fatal("failed preflight admitted or did I/O")
	}
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
		t.Fatal("preflight consumed caller descriptor")
	}
	if _, err = NewExecutionRegistryRoleFromBootstrap(ctx, b, raw, c); err != channel.ErrDenied {
		t.Fatal("bootstrap reused after failure")
	}
}
func TestRegistryDeviceAssemblyFailureClosesKey(t *testing.T) {
	for _, mode := range []string{"error", "nil", "panic"} {
		t.Run(mode, func(t *testing.T) {
			key := &registryDeviceCloserFixture{}
			owned, err := ownRegistryDeviceRole(key, func() (*ExecutionRegistryRole, error) {
				if mode == "panic" {
					panic("public fixture")
				}
				if mode == "nil" {
					return nil, nil
				}
				return nil, errors.New("public fixture")
			})
			if owned != nil || err != channel.ErrDenied || key.calls.Load() != 1 {
				t.Fatal("assembly failure retained key")
			}
		})
	}
}
func TestRegistryOwnedDeviceServeLifetime(t *testing.T) {
	key := &registryDeviceCloserFixture{}
	entered, release := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	owned := &OwnedExecutionRegistryRole{state: &ownedRegistryDeviceState{key: key, serve: func(context.Context, int, channel.RegistryBridgePeer) error { close(entered); <-release; return nil }}}
	copied := *owned
	go func() { result <- owned.Serve(context.Background(), 3, channel.RegistryBridgePeer{}) }()
	<-entered
	if copied.Serve(context.Background(), 99, channel.RegistryBridgePeer{}) != channel.ErrDenied || key.calls.Load() != 0 {
		t.Fatal("repeated Serve retired active key")
	}
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	owned.Close()
	if key.calls.Load() != 1 {
		t.Fatal("key not retired exactly once")
	}
	if owned.Serve(context.Background(), 99, channel.RegistryBridgePeer{}) != channel.ErrDenied {
		t.Fatal("closed role served")
	}
}
func TestRegistryOwnedDeviceCloseBeforeServe(t *testing.T) {
	closeError := errors.New("public close fixture")
	key := &registryDeviceCloserFixture{err: closeError}
	var calls atomic.Int32
	owned := &OwnedExecutionRegistryRole{state: &ownedRegistryDeviceState{key: key, serve: func(context.Context, int, channel.RegistryBridgePeer) error { calls.Add(1); return nil }}}
	copied := *owned
	if owned.Close() != closeError || copied.Close() != closeError || key.calls.Load() != 1 {
		t.Fatal("close result not stable")
	}
	if owned.Serve(context.Background(), 3, channel.RegistryBridgePeer{}) != channel.ErrDenied || calls.Load() != 0 {
		t.Fatal("closed role invoked serving")
	}
}

func TestRegistryOwnedDeviceCloseFailureDeniesCleanServe(t *testing.T) {
	key := &registryDeviceCloserFixture{err: errors.New("public fixture close error")}
	owned := &OwnedExecutionRegistryRole{state: &ownedRegistryDeviceState{key: key, serve: func(context.Context, int, channel.RegistryBridgePeer) error { return nil }}}
	if owned.Serve(context.Background(), 3, channel.RegistryBridgePeer{}) != channel.ErrDenied || key.calls.Load() != 1 {
		t.Fatal("close failure reported as clean lifecycle")
	}
}

type registryInspectionCallbacks struct{ calls atomic.Int32 }

func (c *registryInspectionCallbacks) Now(context.Context) (time.Time, error) {
	c.calls.Add(1)
	return time.Time{}, channel.ErrDenied
}
func (c *registryInspectionCallbacks) AuthorizePeer(context.Context, channel.Binding, [32]byte) error {
	c.calls.Add(1)
	return channel.ErrDenied
}
func TestRegistryDevicePolicyInspection(t *testing.T) {
	for _, mode := range []string{"valid", "private-field", "duplicate", "bad-certificate", "empty-roots", "duplicate-roots", "bad-approval-key", "base64-whitespace", "same-endpoint", "invalid-account", "invalid-version", "native-reference", "missing-clock"} {
		t.Run(mode, func(t *testing.T) {
			raw, c, _ := rolePolicyFixture(t)
			var object map[string]any
			if err := json.Unmarshal(raw, &object); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "private-field":
				object["api_key"] = "public-test-marker"
			case "bad-certificate":
				object["client_certificates"] = []string{"not-der"}
			case "empty-roots":
				object["registry_network"].(map[string]any)["roots"] = []string{}
			case "duplicate-roots":
				network := object["registry_network"].(map[string]any)
				roots := network["roots"].([]any)
				network["roots"] = []any{roots[0], roots[0]}
			case "bad-approval-key":
				object["approval_public_der"] = "not-der"
			case "base64-whitespace":
				object["approval_public_der"] = object["approval_public_der"].(string) + "\n"
			case "same-endpoint":
				object["approval_network"].(map[string]any)["address"] = object["registry_network"].(map[string]any)["address"]
			case "invalid-account":
				object["account_ref"] = "untrusted account"
			case "invalid-version":
				object["key_version"] = "invalid"
			}
			raw, _ = json.Marshal(object)
			if mode == "duplicate" {
				raw = append([]byte(`{"account_ref":"duplicate",`), raw[1:]...)
			}
			b := policyBootstrap(t, raw, c)
			b.deviceIdentity = channel.TPMDeviceIdentity{ObjectDevice: 1, Inode: 2, DeviceNumber: 3}
			callbacks := &registryInspectionCallbacks{}
			c.Clock = callbacks
			c.RegistryPeers = callbacks
			c.ApprovalPeers = callbacks
			if mode == "native-reference" {
				c.ClockPolicy[0] ^= 1
			}
			if mode == "missing-clock" {
				c.Clock = nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err := inspectRegistryDevicePolicy(ctx, b, raw, c)
			if (mode == "valid") != (err == nil) || callbacks.calls.Load() != 0 {
				t.Fatal("policy result or forbidden inspection callback")
			}
			if b.materialized.Load() || b.DeviceIdentity().Inode != 2 {
				t.Fatal("inspection consumed or mutated original bootstrap")
			}
		})
	}
}
func TestRegistryInspectionPublicKeyCannotSign(t *testing.T) {
	data, err := (registryInspectionPublicKey{}).Sign(nil, []byte("public inspection input"), nil)
	if err != channel.ErrDenied || data != nil {
		t.Fatal("inspection key produced a signature")
	}
}
