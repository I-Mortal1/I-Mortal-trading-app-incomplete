package bridgeauthority

import (
	"context"
	"time"
)

// I_Mortal local elapsed-time budget only, never authenticated UTC or approval.
// A callback or delayed cancellation notification cannot extend the inherited
// deadline. This does not interrupt blocked callbacks; an external guardian is
// still mandatory. No caller-selected clock, endpoint or executable is exposed.
func networkDeadlineCurrent(ctx context.Context, expected time.Time) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(expected)
	return ok && deadline.Equal(expected) && remaining > 0 && remaining <= 5*time.Second
}
