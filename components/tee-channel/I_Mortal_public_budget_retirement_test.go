package teechannel

import (
	"context"
	"testing"
	"time"
)

// Public invalid Context fixtures only; not a signer or global replay registry.
func TestI_MortalHandshakeBudgetCannotRevive(t *testing.T) {
	for _, present := range []bool{false, true} {
		name := "without-deadline"
		if present {
			name = "with-deadline"
		}
		t.Run(name, func(t *testing.T) {
			end := time.Now().Add(time.Second)
			parent := &imortalMutableParent{Context: context.Background(), end: end, present: present}
			b, err := newServerHandshakeBudget(parent)
			if err != nil {
				t.Fatal(err)
			}
			parent.change(end, !present)
			if b.current() {
				t.Fatal("changed parent accepted")
			}
			parent.change(end, present)
			if b.current() {
				t.Error("restoring context revived denied budget")
			}
			child, cancel, err := b.phaseContext()
			defer cancel()
			if child != nil || err != ErrDenied {
				t.Error("denied budget obtained new phase")
			}
		})
	}
}
