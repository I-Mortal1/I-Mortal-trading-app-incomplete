package bridgeauthority

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	channel "imortal.local/tee-channel"
	"math/big"
	"testing"
)

func TestInvalidConfiguration(t *testing.T) {
	cases := map[string]func(*Config){
		"nil-key":           func(c *Config) { c.Key = nil },
		"wrong-curve":       func(c *Config) { c.Key = &ecdsa.PublicKey{Curve: elliptic.P384(), X: big.NewInt(1), Y: big.NewInt(1)} },
		"nil-coordinate":    func(c *Config) { c.Key = &ecdsa.PublicKey{Curve: elliptic.P256(), X: nil, Y: big.NewInt(1)} },
		"off-curve":         func(c *Config) { c.Key = &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)} },
		"wrong-fingerprint": func(c *Config) { c.AuthoritySPKI[0] ^= 1 },
		"zero-fingerprint":  func(c *Config) { clear(c.AuthoritySPKI[:]) },
		"zero-epoch":        func(c *Config) { c.Epoch = 0 },
		"nil-clock":         func(c *Config) { c.Clock = nil },
		"nil-transport":     func(c *Config) { c.Transport = nil },
		"profile":           func(c *Config) { c.Binding.Profile = "accept-all" },
		"low-handle":        func(c *Config) { c.Binding.Handle = 0x80000000 },
		"high-handle":       func(c *Config) { c.Binding.Handle = 0x82000000 },
		"zero-spki":         func(c *Config) { clear(c.Binding.SPKI[:]) },
		"zero-name":         func(c *Config) { clear(c.Binding.Name[:]) },
		"zero-policy":       func(c *Config) { clear(c.Binding.Policy[:]) },
		"zero-workload":     func(c *Config) { clear(c.Binding.Workload[:]) },
		"zero-bootstrap":    func(c *Config) { clear(c.Binding.Bootstrap[:]) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c, _ := config(t)
			change(&c)
			a, err := New(c)
			if a != nil || err != channel.ErrDenied {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestEveryBindingFieldChangesSubject(t *testing.T) {
	c, _ := config(t)
	original := bindingHash(c.Binding)
	seen := map[[32]byte]bool{original: true}
	mutations := []func(*channel.Binding){
		func(b *channel.Binding) { b.Profile = channel.Profile }, func(b *channel.Binding) { b.Handle++ },
		func(b *channel.Binding) { b.SPKI[31]++ }, func(b *channel.Binding) { b.Name[33]++ },
		func(b *channel.Binding) { b.Policy[31]++ }, func(b *channel.Binding) { b.Workload[31]++ }, func(b *channel.Binding) { b.Bootstrap[31]++ },
	}
	for i := 0; i < 10; i++ {
		index := i
		mutations = append(mutations, func(b *channel.Binding) { b.BootPCRs[index][31]++ })
	}
	for i, change := range mutations {
		b := c.Binding
		change(&b)
		digest := bindingHash(b)
		if seen[digest] {
			t.Fatalf("binding field %d omitted", i)
		}
		seen[digest] = true
	}
}
