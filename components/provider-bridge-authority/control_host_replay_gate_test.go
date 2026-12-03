package bridgeauthority

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestControlHostReplayGateNonceScope(t *testing.T) {
	p, c, r := exactPolicyFixture(t)
	b := &fixtureControlBurner{seen: map[[32]byte]bool{}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	g, _ := NewControlHostReplayGate(p, [32]byte{1}, b)
	if g.CheckAndBurn(ctx, c[:], r[:]) != nil {
		t.Fatal("first burn")
	}
	// Trusted test expectation for a different operation, same authority+nonce.
	p2 := *p
	binary.BigEndian.PutUint32(p2.prefix[16:20], ControlHostCurrent)
	r2 := r
	copy(r2[:100], p2.prefix[:])
	g2, _ := NewControlHostReplayGate(&p2, [32]byte{1}, b)
	if g2.CheckAndBurn(ctx, c[:], r2[:]) == nil {
		t.Fatal("operation reset nonce")
	}
	r2[131] = 1
	g3, _ := NewControlHostReplayGate(&p2, [32]byte{1}, b)
	if g3.CheckAndBurn(ctx, c[:], r2[:]) != nil {
		t.Fatal("fresh nonce")
	}
	g4, _ := NewControlHostReplayGate(p, [32]byte{2}, b)
	if g4.CheckAndBurn(ctx, c[:], r[:]) != nil {
		t.Fatal("authority namespace")
	}
}

type fixtureControlBurner struct {
	mu     sync.Mutex
	seen   map[[32]byte]bool
	calls  int
	mode   int
	cancel context.CancelFunc
}

func (b *fixtureControlBurner) BurnControlHostNonce(ctx context.Context, key, digest [32]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	if b.seen[key] {
		return errors.New("duplicate")
	}
	b.seen[key] = true
	if b.cancel != nil {
		b.cancel()
	}
	if b.mode == 1 {
		return errors.New("uncertain after commit")
	}
	if b.mode == 2 {
		panic("storage fault")
	}
	return nil
}
func TestControlHostReplayGateSingleAttemptAndConcurrentReplay(t *testing.T) {
	p, c, r := exactPolicyFixture(t)
	b := &fixtureControlBurner{seen: map[[32]byte]bool{}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	success := 0
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g, e := NewControlHostReplayGate(p, [32]byte{1}, b)
			if e != nil {
				t.Error(e)
				return
			}
			if g.CheckAndBurn(ctx, c[:], r[:]) == nil {
				mu.Lock()
				success++
				mu.Unlock()
			}
			if g.CheckAndBurn(ctx, c[:], r[:]) == nil {
				t.Error("gate reused")
			}
		}()
	}
	wg.Wait()
	if success != 1 || b.calls != 32 {
		t.Fatalf("success=%d calls=%d", success, b.calls)
	}
}
func TestControlHostReplayGateUncertainPanicAndCancellation(t *testing.T) {
	for _, mode := range []int{1, 2, 3} {
		p, c, r := exactPolicyFixture(t)
		b := &fixtureControlBurner{seen: map[[32]byte]bool{}, mode: mode}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if mode == 3 {
			b.cancel = cancel
		}
		g, _ := NewControlHostReplayGate(p, [32]byte{1}, b)
		if g.CheckAndBurn(ctx, c[:], r[:]) == nil {
			t.Fatal("fault accepted")
		}
		cancel()
		ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
		g2, _ := NewControlHostReplayGate(p, [32]byte{1}, b)
		if g2.CheckAndBurn(ctx2, c[:], r[:]) == nil {
			t.Fatal("burn forgotten")
		}
		cancel2()
	}
}
func TestControlHostReplayGateInvalidInputNeverCallsStorage(t *testing.T) {
	for _, mode := range []int{0, 1, 2, 3, 4} {
		p, c, r := exactPolicyFixture(t)
		b := &fixtureControlBurner{seen: map[[32]byte]bool{}}
		g, _ := NewControlHostReplayGate(p, [32]byte{1}, b)
		var ctx context.Context = context.Background()
		var cancel context.CancelFunc
		switch mode {
		case 0:
			ctx = nil
		case 1:
		case 2:
			ctx, cancel = context.WithTimeout(ctx, 6*time.Second)
		case 3:
			ctx, cancel = context.WithCancel(ctx)
			cancel()
		case 4:
			ctx, cancel = context.WithTimeout(ctx, time.Second)
			r[20] ^= 1
		}
		if g.CheckAndBurn(ctx, c[:], r[:]) == nil || b.calls != 0 {
			t.Fatal("invalid input reached storage")
		}
		if cancel != nil {
			cancel()
		}
	}
	p, _, _ := exactPolicyFixture(t)
	if g, e := NewControlHostReplayGate(p, [32]byte{}, &fixtureControlBurner{}); g != nil || e == nil {
		t.Fatal("zero authority")
	}
	if g, e := NewControlHostReplayGate(p, [32]byte{1}, nil); g != nil || e == nil {
		t.Fatal("no storage")
	}
}
