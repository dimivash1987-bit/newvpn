package cli

import (
	"context"
	"os/signal"
)

// NotifyContext завершается по Ctrl+C и, на Unix, по SIGTERM.
func NotifyContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), signals()...)
}
