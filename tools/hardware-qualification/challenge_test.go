package qualification

import (
	"encoding/binary"
	"testing"
)

func publicChallenge() PublicChallenge {
	return PublicChallenge{Run: [32]byte{1}, Nonce: [32]byte{2}, Workload: [32]byte{3}, Peer: [32]byte{4}, Account: [32]byte{5}, Epoch: 1, Started: 1700000000, Expires: 1700000005, Platform: TestLinux, Scenario: TestTLSHandshake}
}
func TestChallengePlatforms(t *testing.T) {
	for _, platform := range []TestPlatform{TestWindows, TestLinux, TestAndroid, TestIOS, TestMacOS, TestBrowser} {
		c := publicChallenge()
		c.Platform = platform
		v := fixture(t)
		frame, e := BindPublicChallenge(v, c)
		if e != nil || MatchPublicChallenge(v, c, frame[:]) != nil || binary.BigEndian.Uint32(frame[248:252]) != uint32(platform) {
			t.Fatal("public platform binding failed")
		}
	}
}
func TestChallengePurposes(t *testing.T) {
	for _, item := range []struct {
		purpose  string
		scenario TestScenario
	}{
		{"test-channel-server", TestTLSHandshake}, {"test-channel-client", TestTLSHandshake},
		{"test-registry-receipt", TestRegistryReply}, {"test-admission", TestLauncherAdmission},
	} {
		c := publicChallenge()
		c.Scenario = item.scenario
		v := fixture(t)
		v.Purpose = item.purpose
		if _, e := BindPublicChallenge(v, c); e != nil {
			t.Fatal("test role rejected")
		}
		for _, other := range []TestScenario{TestTLSHandshake, TestRegistryReply, TestLauncherAdmission} {
			if other == item.scenario {
				continue
			}
			c.Scenario = other
			if _, e := BindPublicChallenge(v, c); e != ErrDenied {
				t.Fatal("cross-purpose scope admitted")
			}
		}
	}
}
func TestChallengeDenials(t *testing.T) {
	cases := map[string]func(*PublicChallenge){
		"run": func(c *PublicChallenge) { c.Run = [32]byte{} }, "nonce": func(c *PublicChallenge) { c.Nonce = [32]byte{} },
		"workload": func(c *PublicChallenge) { c.Workload = [32]byte{} }, "peer": func(c *PublicChallenge) { c.Peer = [32]byte{} },
		"account": func(c *PublicChallenge) { c.Account = [32]byte{} }, "epoch-zero": func(c *PublicChallenge) { c.Epoch = 0 },
		"epoch-overflow": func(c *PublicChallenge) { c.Epoch = 1 << 63 }, "started": func(c *PublicChallenge) { c.Started = 0 },
		"expired": func(c *PublicChallenge) { c.Expires = c.Started }, "inverted": func(c *PublicChallenge) { c.Expires = c.Started - 1 },
		"long-window": func(c *PublicChallenge) { c.Expires = c.Started + 6 }, "utc-overflow": func(c *PublicChallenge) { c.Expires = 253402300800 },
		"platform-zero": func(c *PublicChallenge) { c.Platform = 0 }, "platform-unknown": func(c *PublicChallenge) { c.Platform = 7 },
		"scenario-zero": func(c *PublicChallenge) { c.Scenario = 0 }, "scenario-unknown": func(c *PublicChallenge) { c.Scenario = 4 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := publicChallenge()
			change(&c)
			frame, e := BindPublicChallenge(fixture(t), c)
			if e != ErrDenied || frame != (ChallengeFrame{}) {
				t.Fatal("invalid test scope admitted")
			}
		})
	}
}
func TestChallengeEveryByteBound(t *testing.T) {
	v, c := fixture(t), publicChallenge()
	frame, e := BindPublicChallenge(v, c)
	if e != nil {
		t.Fatal(e)
	}
	for i := range frame {
		altered := frame
		altered[i] ^= 1
		if MatchPublicChallenge(v, c, altered[:]) != ErrDenied {
			t.Fatal("changed byte admitted")
		}
	}
	if MatchPublicChallenge(v, c, frame[:255]) != ErrDenied || MatchPublicChallenge(v, c, append(frame[:], 0)) != ErrDenied {
		t.Fatal("frame length admitted")
	}
}
func TestChallengeIdentityRevalidated(t *testing.T) {
	v, c := fixture(t), publicChallenge()
	frame, e := BindPublicChallenge(v, c)
	if e != nil {
		t.Fatal(e)
	}
	v.KeyVersion = "different-public-reference-0002"
	if MatchPublicChallenge(v, c, frame[:]) != ErrDenied {
		t.Fatal("identity substitution admitted")
	}
	v.Provider = "software"
	if out, e := BindPublicChallenge(v, c); e != ErrDenied || out != (ChallengeFrame{}) {
		t.Fatal("unvalidated identity admitted")
	}
}

func TestChallengeEveryContextFieldBound(t *testing.T) {
	cases := map[string]func(*PublicChallenge){
		"run": func(c *PublicChallenge) { c.Run[0] ^= 128 }, "nonce": func(c *PublicChallenge) { c.Nonce[0] ^= 128 },
		"workload": func(c *PublicChallenge) { c.Workload[0] ^= 128 }, "peer": func(c *PublicChallenge) { c.Peer[0] ^= 128 },
		"account": func(c *PublicChallenge) { c.Account[0] ^= 128 }, "epoch": func(c *PublicChallenge) { c.Epoch++ },
		"started": func(c *PublicChallenge) { c.Started++ }, "expires": func(c *PublicChallenge) { c.Expires-- },
		"platform": func(c *PublicChallenge) { c.Platform = TestWindows },
	}
	v, c := fixture(t), publicChallenge()
	frame, e := BindPublicChallenge(v, c)
	if e != nil {
		t.Fatal(e)
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			other := c
			change(&other)
			if _, e := BindPublicChallenge(v, other); e != nil {
				t.Fatal("invalid substitution fixture")
			}
			if MatchPublicChallenge(v, other, frame[:]) != ErrDenied {
				t.Fatal("cross-context frame admitted")
			}
		})
	}
}

func TestChallengeWireLayout(t *testing.T) {
	c := publicChallenge()
	frame, e := BindPublicChallenge(fixture(t), c)
	if e != nil {
		t.Fatal(e)
	}
	for i, expected := range [][32]byte{c.Run, c.Nonce, c.Workload, c.Peer, c.Account} {
		var got [32]byte
		copy(got[:], frame[64+i*32:96+i*32])
		if got != expected {
			t.Fatal("public digest offset")
		}
	}
	if binary.BigEndian.Uint64(frame[224:232]) != c.Epoch || binary.BigEndian.Uint64(frame[232:240]) != c.Started || binary.BigEndian.Uint64(frame[240:248]) != c.Expires || binary.BigEndian.Uint32(frame[252:]) != uint32(c.Scenario) {
		t.Fatal("public scalar offset")
	}
}
