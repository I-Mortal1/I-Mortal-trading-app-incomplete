// Package consumehandoff defines I_Mortal unregistered public handoff frames.
// It performs no peer authentication, signing, storage, clock, network or OS I/O.
// Decoding a report is never authorization or proof of a durable reservation.
package consumehandoff

import (
	"crypto/sha256"
	"encoding/binary"
)

const FrameSize = 224
const requestDomain = "I_MORTAL:CONSUME-REQUEST:V1\x00"
const reportDomain = "I_MORTAL:CONSUME-REPORT:V1\x00"
const latestUTCSecond = 253402300799

type invalidFrameError string

func (e invalidFrameError) Error() string { return string(e) }

const ErrInvalid invalidFrameError = "I_Mortal invalid public consume handoff"

// Digest contains public identity/challenge/claim hashes, never execution keys.
type Digest [32]byte
type Frame [FrameSize]byte

// Request is supplied by an independently admitted factory, never trusted just
// because a caller constructed it. UTC fields are bounded syntax, not freshness.
type Request struct {
	Epoch, Started, Expires uint64
	AuthorityNamespace      Digest
	ReservationKey          Digest
	ClaimDigest             Digest
	Challenge               Digest
	ConsumerBinding         Digest
}

func domain(s string) (out Digest) { copy(out[:], s); return }

func EncodeRequest(r Request) (Frame, error) {
	var out Frame
	if r.Epoch == 0 || r.Epoch >= 1<<63 || r.Started == 0 || r.Expires > latestUTCSecond ||
		r.Expires <= r.Started || r.Expires-r.Started > 5 ||
		r.AuthorityNamespace == (Digest{}) || r.ReservationKey == (Digest{}) ||
		r.ClaimDigest == (Digest{}) || r.Challenge == (Digest{}) || r.ConsumerBinding == (Digest{}) {
		return out, ErrInvalid
	}
	d := domain(requestDomain)
	copy(out[:32], d[:])
	binary.BigEndian.PutUint64(out[32:40], r.Epoch)
	binary.BigEndian.PutUint64(out[40:48], r.Started)
	binary.BigEndian.PutUint64(out[48:56], r.Expires)
	// 56..64 reserved zero. All remaining fields are public fixed-size digests.
	for i, value := range []Digest{r.AuthorityNamespace, r.ReservationKey, r.ClaimDigest, r.Challenge, r.ConsumerBinding} {
		copy(out[64+i*32:96+i*32], value[:])
	}
	return out, nil
}

// MatchExpectedRequest requires the separately admitted exact request, including
// its namespace and challenge. Wire fields cannot choose a different scope.
func MatchExpectedRequest(expected Request, raw []byte) error {
	wire, err := EncodeRequest(expected)
	if err != nil || len(raw) != FrameSize {
		return ErrInvalid
	}
	var observed Frame
	copy(observed[:], raw)
	if observed != wire {
		return ErrInvalid
	}
	return nil
}

type ClaimedOutcome uint32

const (
	ClaimedCommitted ClaimedOutcome = 1
	ClaimedDenied    ClaimedOutcome = 2
	ClaimedUncertain ClaimedOutcome = 3
)

// Observation is an unsigned parsed claim, not an authenticated burn receipt,
// peer identity, current-trust decision or signing/transaction capability.
type Observation struct{ outcome ClaimedOutcome }

func (o Observation) ClaimedOutcome() ClaimedOutcome { return o.outcome }

// ParseUnsignedReport binds syntax to expected public factory context. It does
// not trust a self-reported consumer identity. The future transport must verify
// actual creator/writer, exact current authority and durable outcome separately.
func ParseUnsignedReport(expected Request, raw []byte) (Observation, error) {
	var zero Observation
	request, err := EncodeRequest(expected)
	if err != nil || len(raw) != FrameSize {
		return zero, ErrInvalid
	}
	var wire Frame
	copy(wire[:], raw)
	var prefix Digest
	copy(prefix[:], wire[:32])
	if prefix != domain(reportDomain) {
		return zero, ErrInvalid
	}
	requestHash := sha256.Sum256(request[:])
	var observedHash Digest
	copy(observedHash[:], wire[32:64])
	if observedHash != requestHash {
		return zero, ErrInvalid
	}
	for i, value := range []Digest{expected.ReservationKey, expected.ClaimDigest, expected.Challenge, expected.ConsumerBinding} {
		var observed Digest
		copy(observed[:], wire[64+i*32:96+i*32])
		if observed != value {
			return zero, ErrInvalid
		}
	}
	if binary.BigEndian.Uint64(wire[192:200]) != expected.Epoch {
		return zero, ErrInvalid
	}
	outcome := ClaimedOutcome(binary.BigEndian.Uint32(wire[200:204]))
	if outcome < ClaimedCommitted || outcome > ClaimedUncertain {
		return zero, ErrInvalid
	}
	for _, value := range wire[204:] {
		if value != 0 {
			return zero, ErrInvalid
		}
	}
	return Observation{outcome: outcome}, nil
}
