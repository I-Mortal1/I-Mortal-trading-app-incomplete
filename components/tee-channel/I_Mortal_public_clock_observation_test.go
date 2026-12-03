package teechannel

import (
	"context"
	"testing"
	"time"
)

// Public time observations only: no keys, signatures, hardware or approvals.
type imortalObservationClock func(context.Context) (time.Time, error)

func (f imortalObservationClock) Now(c context.Context) (time.Time, error) { return f(c) }

type imortalDelayedClockContext struct {
	context.Context
	deadline time.Time
}

func (c imortalDelayedClockContext) Deadline() (time.Time, bool) { return c.deadline, true }

func TestI_MortalClockObservationLateDoesNotCommit(t *testing.T) {
	c := &serverSessionClock{delegate: imortalObservationClock(func(context.Context) (time.Time, error) {
		time.Sleep(30 * time.Millisecond)
		return time.Unix(1800000000, 0), nil
	})}
	ctx := imortalDelayedClockContext{context.Background(), time.Now().Add(10 * time.Millisecond)}
	if _, err := c.Now(ctx); err == nil {
		t.Error("late observation accepted before cancellation notification")
	}
	if !c.last.IsZero() {
		t.Error("late callback changed history")
	}
}
func TestI_MortalClockObservationBusyDenies(t *testing.T) {
	c := &serverSessionClock{delegate: imortalObservationClock(func(context.Context) (time.Time, error) { return time.Unix(1800000000, 0), nil })}
	c.mutex.Lock()
	done := make(chan error, 1)
	go func() { _, err := c.Now(context.Background()); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("busy history accepted")
		}
		c.mutex.Unlock()
	case <-time.After(250 * time.Millisecond):
		c.mutex.Unlock()
		<-done
		t.Error("busy history queued")
	}
}
func TestI_MortalClockObservationRollbackDenied(t *testing.T) {
	value := time.Unix(1800000000, 0)
	c := &serverSessionClock{delegate: imortalObservationClock(func(context.Context) (time.Time, error) { return value, nil })}
	if got, err := c.Now(context.Background()); err != nil || got != value {
		t.Fatal("public observation rejected")
	}
	value = value.Add(-time.Second)
	if _, err := c.Now(context.Background()); err == nil {
		t.Fatal("rollback accepted")
	}
	if c.last != value.Add(time.Second) {
		t.Fatal("denial changed history")
	}
}
func TestI_MortalClockObservationPanicDenied(t *testing.T) {
	c := &serverSessionClock{delegate: imortalObservationClock(func(context.Context) (time.Time, error) { panic("public fixture") })}
	if _, err := c.Now(context.Background()); err == nil {
		t.Fatal("panic accepted")
	}
	if !c.last.IsZero() {
		t.Fatal("panic changed history")
	}
}
