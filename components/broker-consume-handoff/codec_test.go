package consumehandoff

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func publicRequest() Request {
	return Request{Epoch: 7, Started: 1700000000, Expires: 1700000005,
		AuthorityNamespace: Digest{1}, ReservationKey: Digest{2}, ClaimDigest: Digest{3}, Challenge: Digest{4}, ConsumerBinding: Digest{5}}
}

// Test-only unsigned frame construction. No signing or key material exists.
func publicReport(r Request, outcome ClaimedOutcome) Frame {
	request, err := EncodeRequest(r)
	if err != nil {
		panic(err)
	}
	var out Frame
	d := domain(reportDomain)
	copy(out[:32], d[:])
	h := sha256.Sum256(request[:])
	copy(out[32:64], h[:])
	for i, value := range []Digest{r.ReservationKey, r.ClaimDigest, r.Challenge, r.ConsumerBinding} {
		copy(out[64+i*32:96+i*32], value[:])
	}
	binary.BigEndian.PutUint64(out[192:200], r.Epoch)
	binary.BigEndian.PutUint32(out[200:204], uint32(outcome))
	return out
}

func TestGoldenPublicRequest(t *testing.T) {
	r := publicRequest()
	wire, err := EncodeRequest(r)
	if err != nil || MatchExpectedRequest(r, wire[:]) != nil {
		t.Fatal("canonical request rejected")
	}
	if len(requestDomain) > 32 || len(reportDomain) > 32 || requestDomain == reportDomain {
		t.Fatal("domain collision")
	}
	h := sha256.Sum256(wire[:])
	if hex.EncodeToString(h[:]) != "992ffe923da09797a730f2c026f6e4ac188412fcbc1ccceb7b4b7325e38d145b" {
		t.Fatal("Python reference digest mismatch")
	}
}

func TestEveryRequestByteBoundToExpected(t *testing.T) {
	r := publicRequest()
	wire, _ := EncodeRequest(r)
	for index := range wire {
		t.Run(fmt.Sprint(index), func(t *testing.T) {
			changed := wire
			changed[index] ^= 0x80
			if MatchExpectedRequest(r, changed[:]) != ErrInvalid {
				t.Fatal("altered request accepted")
			}
		})
	}
}

func TestEveryReportByteBoundOrCanonical(t *testing.T) {
	r := publicRequest()
	wire := publicReport(r, ClaimedCommitted)
	for index := range wire {
		t.Run(fmt.Sprint(index), func(t *testing.T) {
			changed := wire
			changed[index] ^= 0x80
			observation, err := ParseUnsignedReport(r, changed[:])
			if err != ErrInvalid || observation.ClaimedOutcome() != 0 {
				t.Fatal("altered report accepted or output leaked")
			}
		})
	}
}

func TestEveryTruncatedFrameDenied(t *testing.T) {
	r := publicRequest()
	request, _ := EncodeRequest(r)
	report := publicReport(r, ClaimedCommitted)
	for size := 0; size < FrameSize; size++ {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			if MatchExpectedRequest(r, request[:size]) != ErrInvalid {
				t.Fatal("truncated request accepted")
			}
			if observation, err := ParseUnsignedReport(r, report[:size]); err != ErrInvalid || observation.ClaimedOutcome() != 0 {
				t.Fatal("truncated report accepted")
			}
		})
	}
}

func TestOversizedAndWrongPurposeFramesDenied(t *testing.T) {
	r := publicRequest()
	request, _ := EncodeRequest(r)
	report := publicReport(r, ClaimedCommitted)
	for _, size := range []int{225, 256, 4096} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			if MatchExpectedRequest(r, append(request[:], make([]byte, size-FrameSize)...)) != ErrInvalid {
				t.Fatal("oversize request accepted")
			}
			if _, err := ParseUnsignedReport(r, append(report[:], make([]byte, size-FrameSize)...)); err != ErrInvalid {
				t.Fatal("oversize report accepted")
			}
		})
	}
	if MatchExpectedRequest(r, report[:]) != ErrInvalid {
		t.Fatal("report used as request")
	}
	if _, err := ParseUnsignedReport(r, request[:]); err != ErrInvalid {
		t.Fatal("request used as report")
	}
}

func TestInvalidRequestFieldsDenyAndZeroOutput(t *testing.T) {
	cases := map[string]func(*Request){
		"epoch-zero": func(r *Request) { r.Epoch = 0 }, "epoch-large": func(r *Request) { r.Epoch = 1 << 63 },
		"start-zero": func(r *Request) { r.Started = 0 }, "equal-times": func(r *Request) { r.Expires = r.Started },
		"backward": func(r *Request) { r.Expires = r.Started - 1 }, "over-budget": func(r *Request) { r.Expires = r.Started + 6 },
		"utc-overflow": func(r *Request) { r.Started = latestUTCSecond; r.Expires = latestUTCSecond + 1 },
		"namespace":    func(r *Request) { r.AuthorityNamespace = Digest{} }, "reservation": func(r *Request) { r.ReservationKey = Digest{} },
		"claim": func(r *Request) { r.ClaimDigest = Digest{} }, "challenge": func(r *Request) { r.Challenge = Digest{} },
		"consumer": func(r *Request) { r.ConsumerBinding = Digest{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := publicRequest()
			mutate(&r)
			if out, err := EncodeRequest(r); err != ErrInvalid || out != (Frame{}) {
				t.Fatal("invalid request encoded")
			}
			if _, err := ParseUnsignedReport(r, make([]byte, FrameSize)); err != ErrInvalid {
				t.Fatal("invalid expected context accepted")
			}
		})
	}
}

func TestIndependentExpectedScopeCannotBeSubstituted(t *testing.T) {
	r := publicRequest()
	wire := publicReport(r, ClaimedCommitted)
	for _, field := range []string{"namespace", "reservation", "claim", "challenge", "consumer", "epoch", "start", "expiry"} {
		t.Run(field, func(t *testing.T) {
			other := r
			switch field {
			case "namespace":
				other.AuthorityNamespace[0]++
			case "reservation":
				other.ReservationKey[0]++
			case "claim":
				other.ClaimDigest[0]++
			case "challenge":
				other.Challenge[0]++
			case "consumer":
				other.ConsumerBinding[0]++
			case "epoch":
				other.Epoch++
			case "start":
				other.Started++
			case "expiry":
				other.Expires--
			}
			if _, err := ParseUnsignedReport(other, wire[:]); err != ErrInvalid {
				t.Fatal("different scope accepted")
			}
		})
	}
}

func TestOutcomesAreUnsignedMetadata(t *testing.T) {
	r := publicRequest()
	for _, outcome := range []ClaimedOutcome{ClaimedCommitted, ClaimedDenied, ClaimedUncertain} {
		t.Run(fmt.Sprint(outcome), func(t *testing.T) {
			wire := publicReport(r, outcome)
			observation, err := ParseUnsignedReport(r, wire[:])
			if err != nil || observation.ClaimedOutcome() != outcome {
				t.Fatal("canonical unsigned outcome rejected")
			}
		})
	}
	for _, outcome := range []ClaimedOutcome{0, 4, ^ClaimedOutcome(0)} {
		wire := publicReport(r, outcome)
		if observation, err := ParseUnsignedReport(r, wire[:]); err != ErrInvalid || observation.ClaimedOutcome() != 0 {
			t.Fatal("unknown outcome accepted")
		}
	}
}

func TestAttemptTerminalLifecycle(t *testing.T) {
	r := publicRequest()
	wire := publicReport(r, ClaimedCommitted)
	t.Run("one-finish", func(t *testing.T) {
		var a Attempt
		if _, err := a.Begin(r); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Finish(wire[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Finish(wire[:]); err != ErrInvalid {
			t.Fatal("finish retry accepted")
		}
		if _, err := a.Begin(r); err != ErrInvalid {
			t.Fatal("attempt reset")
		}
	})
	t.Run("early-finish", func(t *testing.T) {
		var a Attempt
		if _, err := a.Finish(wire[:]); err != ErrInvalid {
			t.Fatal("early finish accepted")
		}
		if _, err := a.Begin(r); err != ErrInvalid {
			t.Fatal("early finish refunded")
		}
	})
	t.Run("invalid-begin", func(t *testing.T) {
		var a Attempt
		if _, err := a.Begin(Request{}); err != ErrInvalid {
			t.Fatal("empty scope accepted")
		}
		if _, err := a.Begin(r); err != ErrInvalid {
			t.Fatal("invalid begin refunded")
		}
	})
	t.Run("invalid-finish", func(t *testing.T) {
		var a Attempt
		a.Begin(r)
		if _, err := a.Finish(nil); err != ErrInvalid {
			t.Fatal("empty report accepted")
		}
		if _, err := a.Finish(wire[:]); err != ErrInvalid {
			t.Fatal("invalid finish refunded")
		}
	})
	t.Run("duplicate-begin", func(t *testing.T) {
		var a Attempt
		a.Begin(r)
		if _, err := a.Begin(r); err != ErrInvalid {
			t.Fatal("duplicate begin accepted")
		}
		if _, err := a.Finish(wire[:]); err != ErrInvalid {
			t.Fatal("duplicate begin not terminal")
		}
	})
	t.Run("copied-context", func(t *testing.T) {
		var a Attempt
		expected := r
		a.Begin(expected)
		expected.Challenge[0]++
		if _, err := a.Finish(wire[:]); err != nil {
			t.Fatal("caller altered copied context")
		}
	})
	t.Run("uncertainty-not-refunded", func(t *testing.T) {
		var a Attempt
		a.Begin(r)
		unknown := publicReport(r, ClaimedUncertain)
		if got, err := a.Finish(unknown[:]); err != nil || got.ClaimedOutcome() != ClaimedUncertain {
			t.Fatal("uncertainty metadata lost")
		}
		if _, err := a.Finish(wire[:]); err != ErrInvalid {
			t.Fatal("uncertainty refunded")
		}
	})
	var absent *Attempt
	if _, err := absent.Begin(r); err != ErrInvalid {
		t.Fatal("nil attempt begin")
	}
	if _, err := absent.Finish(wire[:]); err != ErrInvalid {
		t.Fatal("nil attempt finish")
	}
}

func TestConcurrentFinishOneParsedObservation(t *testing.T) {
	r := publicRequest()
	wire := publicReport(r, ClaimedCommitted)
	var a Attempt
	a.Begin(r)
	var winners atomic.Uint32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.Finish(wire[:]); err == nil {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("multiple local parse outcomes")
	}
}

func TestBeginFinishRaceIsTerminal(t *testing.T) {
	r := publicRequest()
	wire := publicReport(r, ClaimedCommitted)
	for i := 0; i < 128; i++ {
		var a Attempt
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); a.Begin(r) }()
		go func() { defer wg.Done(); a.Finish(wire[:]) }()
		wg.Wait()
		if _, err := a.Finish(wire[:]); err != ErrInvalid {
			t.Fatal("race revived attempt")
		}
	}
}
