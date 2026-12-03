package consumehandoff

import "sync/atomic"

// Attempt is a zero-initialized noncopyable LOCAL parsing lifecycle, not a
// durable nonce registry. No reset/refund/retry or transport callback is exposed.
// A new object cannot bypass the separately required global replay service.
// Callers keep raw input stable for the duration of each call.
type Attempt struct {
	phase    atomic.Uint32 // unused, preparing, waiting, terminal
	expected Request
}

func (a *Attempt) Begin(expected Request) (Frame, error) {
	var zero Frame
	if a == nil {
		return zero, ErrInvalid
	}
	if !a.phase.CompareAndSwap(0, 1) {
		a.phase.Store(3)
		return zero, ErrInvalid
	}
	wire, err := EncodeRequest(expected)
	if err != nil {
		a.phase.Store(3)
		return zero, ErrInvalid
	}
	a.expected = expected
	if !a.phase.CompareAndSwap(1, 2) {
		return zero, ErrInvalid
	}
	return wire, nil
}

// Finish always retires this attempt, including malformed/uncertain reports and
// calls made before Begin. Success means parsed unsigned metadata only.
func (a *Attempt) Finish(raw []byte) (Observation, error) {
	if a == nil {
		return Observation{}, ErrInvalid
	}
	if a.phase.Swap(3) != 2 {
		return Observation{}, ErrInvalid
	}
	return ParseUnsignedReport(a.expected, raw)
}
