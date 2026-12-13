//go:build !windows

package agent

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func RunAsService(run func(context.Context) error) error {
	return RunAsNamedService("SSLGuardAgent", run)
}

func RunAsNamedService(_ string, run func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}
