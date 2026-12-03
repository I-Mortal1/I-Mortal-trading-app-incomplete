package qualification

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
)

// TestPlatform is explicit test scope, not evidence a native adapter exists.
type TestPlatform uint32

const (
	TestWindows TestPlatform = iota + 1
	TestLinux
	TestAndroid
	TestIOS
	TestMacOS
	TestBrowser
)

type TestScenario uint32

const (
	TestTLSHandshake TestScenario = iota + 1
	TestRegistryReply
	TestLauncherAdmission
)

// PublicChallenge contains public factory context only. Values must later be
// independently admitted; nonzero caller-supplied hashes do not establish truth.
// UTC fields constrain syntax, not freshness. No account/wallet/key is enrolled.
type PublicChallenge struct {
	Run, Nonce, Workload, Peer, Account [32]byte
	Epoch, Started, Expires             uint64
	Platform                            TestPlatform
	Scenario                            TestScenario
}

type ChallengeFrame [256]byte

// BindPublicChallenge constructs a test-only, domain-separated public request.
// It grants no right to sign any digest, message, wallet action or transaction.
// No receipt verifier, hardware adapter, storage, clock or authority is supplied.
func BindPublicChallenge(identity PublicIdentity, challenge PublicChallenge) (ChallengeFrame, error) {
	var zero ChallengeFrame
	canonical, err := json.Marshal(identity)
	if err != nil {
		return zero, ErrDenied
	}
	// Never trust a manually constructed or modified exported metadata struct.
	if _, err = ParsePublicIdentity(canonical); err != nil {
		return zero, ErrDenied
	}
	if challenge.Run == ([32]byte{}) || challenge.Nonce == ([32]byte{}) ||
		challenge.Workload == ([32]byte{}) || challenge.Peer == ([32]byte{}) || challenge.Account == ([32]byte{}) ||
		challenge.Epoch == 0 || challenge.Epoch >= 1<<63 || challenge.Started == 0 ||
		challenge.Expires > 253402300799 || challenge.Expires <= challenge.Started || challenge.Expires-challenge.Started > 5 ||
		challenge.Platform < TestWindows || challenge.Platform > TestBrowser {
		return zero, ErrDenied
	}
	switch challenge.Scenario {
	case TestTLSHandshake:
		if identity.Purpose != "test-channel-client" && identity.Purpose != "test-channel-server" {
			return zero, ErrDenied
		}
	case TestRegistryReply:
		if identity.Purpose != "test-registry-receipt" {
			return zero, ErrDenied
		}
	case TestLauncherAdmission:
		if identity.Purpose != "test-admission" {
			return zero, ErrDenied
		}
	default:
		return zero, ErrDenied
	}
	var out ChallengeFrame
	copy(out[:32], "I_MORTAL:HW-QUAL-CHALLENGE:V1\x00")
	identityHash := sha256.Sum256(canonical)
	for i, value := range [][32]byte{identityHash, challenge.Run, challenge.Nonce, challenge.Workload, challenge.Peer, challenge.Account} {
		copy(out[32+i*32:64+i*32], value[:])
	}
	binary.BigEndian.PutUint64(out[224:232], challenge.Epoch)
	binary.BigEndian.PutUint64(out[232:240], challenge.Started)
	binary.BigEndian.PutUint64(out[240:248], challenge.Expires)
	binary.BigEndian.PutUint32(out[248:252], uint32(challenge.Platform))
	binary.BigEndian.PutUint32(out[252:256], uint32(challenge.Scenario))
	return out, nil
}

// MatchPublicChallenge matches against separately supplied expected context.
// It never adopts identity/scope from a received frame or authorizes its use.
func MatchPublicChallenge(identity PublicIdentity, expected PublicChallenge, raw []byte) error {
	frame, err := BindPublicChallenge(identity, expected)
	if err != nil || len(raw) != len(frame) || subtle.ConstantTimeCompare(frame[:], raw) != 1 {
		return ErrDenied
	}
	return nil
}
