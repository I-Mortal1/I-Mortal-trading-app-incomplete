package bridgeauthority

import (
	"context"
	channel "imortal.local/tee-channel"
	"time"
)

// Shared TLS clock callback. It supplies no clock authority or signing provider.
func networkTLSClock(ctx context.Context, deadline time.Time, clock channel.Clock) func() time.Time {
	return func() time.Time {
		if clock == nil || !networkDeadlineCurrent(ctx, deadline) {
			panic(channel.ErrDenied)
		}
		now, err := clock.Now(ctx)
		if err != nil || !networkDeadlineCurrent(ctx, deadline) {
			panic(channel.ErrDenied)
		}
		return now
	}
}
