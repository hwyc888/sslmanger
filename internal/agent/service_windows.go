//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

type serviceProgram struct {
	name string
	run  func(context.Context) error
}

func RunAsService(run func(context.Context) error) error {
	return RunAsNamedService("SSLGuardAgent", run)
}

func RunAsNamedService(name string, run func(context.Context) error) error {
	if name == "" {
		return fmt.Errorf("Windows service name is required")
	}
	interactive, err := svc.IsAnInteractiveSession()
	if err != nil {
		return err
	}
	if interactive {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return run(ctx)
	}
	return svc.Run(name, &serviceProgram{name: name, run: run})
}

func (p *serviceProgram) Execute(args []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.run(ctx) }()
	status := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	changes <- status
	for {
		select {
		case err := <-done:
			if errors.Is(err, errAgentUpgradeRestart) {
				return false, 0
			}
			if err != nil {
				if logger, logErr := eventlog.Open(p.name); logErr == nil {
					_ = logger.Error(1, fmt.Sprintf("SSLGuard Agent service worker failed: %v", err))
					_ = logger.Close()
				}
				return true, 1
			}
			return false, 0
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				changes <- status
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending, WaitHint: 20000}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}
