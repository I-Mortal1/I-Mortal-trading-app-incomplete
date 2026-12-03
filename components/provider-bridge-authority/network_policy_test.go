package bridgeauthority

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	channel "imortal.local/tee-channel"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNetworkConfigurationRejections(t *testing.T) {
	cases := map[string]func(*NetworkConfig){
		"dns-address":       func(c *NetworkConfig) { c.Address = "approval.test:443" },
		"url-address":       func(c *NetworkConfig) { c.Address = "https://127.0.0.1:443" },
		"zero-port":         func(c *NetworkConfig) { c.Address = "127.0.0.1:0" },
		"large-port":        func(c *NetworkConfig) { c.Address = "127.0.0.1:65536" },
		"padded-port":       func(c *NetworkConfig) { c.Address = "127.0.0.1:00443" },
		"unspecified":       func(c *NetworkConfig) { c.Address = "0.0.0.0:443" },
		"multicast":         func(c *NetworkConfig) { c.Address = "224.0.0.1:443" },
		"mapped-ip":         func(c *NetworkConfig) { c.Address = "[::ffff:127.0.0.1]:443" },
		"zone":              func(c *NetworkConfig) { c.Address = "[fe80::1%lo]:443" },
		"uppercase-name":    func(c *NetworkConfig) { c.ServerName = "Approval.test" },
		"wildcard-name":     func(c *NetworkConfig) { c.ServerName = "*.test" },
		"empty-name":        func(c *NetworkConfig) { c.ServerName = "" },
		"invalid-label":     func(c *NetworkConfig) { c.ServerName = "-bad.test" },
		"zero-pin":          func(c *NetworkConfig) { clear(c.ServerCertificate[:]) },
		"nil-roots":         func(c *NetworkConfig) { c.Roots = nil },
		"empty-roots":       func(c *NetworkConfig) { c.Roots = x509.NewCertPool() },
		"nil-peers":         func(c *NetworkConfig) { c.Peers = nil },
		"nil-clock":         func(c *NetworkConfig) { c.Clock = nil },
		"no-chain":          func(c *NetworkConfig) { c.Certificates = nil },
		"bad-certificate":   func(c *NetworkConfig) { c.Certificates = [][]byte{{1, 2, 3}} },
		"large-certificate": func(c *NetworkConfig) { c.Certificates = [][]byte{make([]byte, 65537)} },
		"long-chain":        func(c *NetworkConfig) { c.Certificates = make([][]byte, 5) },
		"wrong-key-binding": func(c *NetworkConfig) { c.Binding.SPKI = sha256.Sum256([]byte("wrong public key")) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c, signer, _ := networkFixture(t, "valid")
			change(&c)
			if n, err := newNetworkExchange(c, signer); n != nil || err != channel.ErrDenied {
				t.Fatal("configuration accepted")
			}
			if signer.count.Load() != 0 {
				t.Fatal("constructor signed")
			}
		})
	}
}
func TestNetworkRequestRejections(t *testing.T) {
	for _, name := range []string{"magic", "epoch", "role", "binding", "actor", "creator", "root-actor", "root-creator", "same-pid", "digest", "nonce", "nil-context", "no-deadline", "long-deadline", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			c, signer, _ := networkFixture(t, "valid")
			n, err := newNetworkExchange(c, signer)
			if err != nil {
				t.Fatal(err)
			}
			r := networkRequest(c.Binding)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			switch name {
			case "magic":
				r[0] ^= 1
			case "epoch":
				clear(r[8:16])
			case "role":
				binary.BigEndian.PutUint32(r[16:20], 3)
			case "binding":
				r[20] ^= 1
			case "actor":
				binary.BigEndian.PutUint32(r[52:56], 0xffffffff)
			case "creator":
				clear(r[60:64])
			case "root-actor":
				clear(r[56:60])
			case "root-creator":
				clear(r[64:68])
			case "same-pid":
				copy(r[52:56], r[60:64])
			case "digest":
				clear(r[68:100])
			case "nonce":
				clear(r[100:])
			case "nil-context":
				ctx = nil
			case "no-deadline":
				ctx = context.Background()
			case "long-deadline":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(context.Background(), 6*time.Second)
				defer stop()
			case "cancelled":
				cancel()
			}
			if p, err := n.Exchange(ctx, r); err != channel.ErrDenied || p != ([120]byte{}) || signer.count.Load() != 0 {
				t.Fatal("request rejection failed")
			}
		})
	}
}
func TestNetworkRechecksTimeAfterPeerApproval(t *testing.T) {
	c, signer, _ := networkFixture(t, "valid")
	var expired atomic.Bool
	c.Clock = clockFunc(func(context.Context) (time.Time, error) {
		if expired.Load() {
			return now.Add(2 * time.Hour), nil
		}
		return now, nil
	})
	c.Peers = peerFunc(func(context.Context, channel.Binding, [32]byte) error { expired.Store(true); return nil })
	n, err := newNetworkExchange(c, signer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if p, err := n.Exchange(ctx, networkRequest(c.Binding)); err != channel.ErrDenied || p != ([120]byte{}) || signer.count.Load() != 0 {
		t.Fatal("expired certificates accepted after approval")
	}
}
func TestNetworkCopiesPublicCertificates(t *testing.T) {
	c, signer, _ := networkFixture(t, "valid")
	n, err := newNetworkExchange(c, signer)
	if err != nil {
		t.Fatal(err)
	}
	c.Certificates[0][0] ^= 1
	c.Roots = x509.NewCertPool()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err = n.Exchange(ctx, networkRequest(c.Binding)); err != nil {
		t.Fatal("caller mutated public certificate snapshot")
	}
}
func TestNetworkStalledClockCapacity(t *testing.T) {
	c, signer, _ := networkFixture(t, "valid")
	entered := make(chan struct{}, 32)
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	c.Clock = clockFunc(func(context.Context) (time.Time, error) { entered <- struct{}{}; <-release; return now, nil })
	n, err := newNetworkExchange(c, signer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 32)
	for i := 0; i < 32; i++ {
		go func() { _, err := n.Exchange(ctx, networkRequest(c.Binding)); done <- err }()
	}
	for i := 0; i < 32; i++ {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("clocks did not enter")
		}
	}
	cancel()
	for i := 0; i < 32; i++ {
		if <-done != channel.ErrDenied {
			t.Fatal("late clock accepted")
		}
	}
	if len(networkSlots) != 32 {
		t.Fatal("stalled capacity released")
	}
	fresh, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if _, err = n.Exchange(fresh, networkRequest(c.Binding)); err != channel.ErrDenied {
		t.Fatal("capacity bypass")
	}
	once.Do(func() { close(release) })
	deadline := time.Now().Add(time.Second)
	for len(networkSlots) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(networkSlots) != 0 {
		t.Fatal("capacity leaked")
	}
}

func TestNetworkProcessGuardRejectsBeforePrivateTLS(t *testing.T) {
	c, signer, _ := networkFixture(t, "valid")
	c.PostExec = &ExecutionRegistryPostExecGuard{}
	network, err := newNetworkExchange(c, signer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := network.Exchange(ctx, networkRequest(c.Binding)); err == nil {
		t.Fatal("invalid process guard accepted")
	}
	if signer.count.Load() != 0 {
		t.Fatal("failed guard reached private TLS signer")
	}
}

func TestNetworkDeviceAssociationRejectsBeforeSigning(t *testing.T) {
	c, signer, _ := networkFixture(t, "valid")
	c.DeviceIdentity = channel.TPMDeviceIdentity{ObjectDevice: 1, Inode: 2, DeviceNumber: 3}
	if n, err := newNetworkExchange(c, signer); err != channel.ErrDenied || n != nil || signer.count.Load() != 0 {
		t.Fatal("software signer accepted for device-required transport")
	}
	c.DeviceIdentity = channel.TPMDeviceIdentity{}
	n, err := newNetworkExchange(c, signer)
	if err != nil {
		t.Fatal(err)
	}
	n.deviceIdentity = channel.TPMDeviceIdentity{ObjectDevice: 1, Inode: 2, DeviceNumber: 3}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if n.current(ctx) != channel.ErrDenied || signer.count.Load() != 0 {
		t.Fatal("live device gate accepted software signer")
	}
}
