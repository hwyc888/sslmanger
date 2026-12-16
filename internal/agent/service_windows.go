//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
)

type serviceProgram struct {
	logPath string
	run     func(context.Context) error
}

func RunAsService(run func(context.Context) error) error {
	return RunAsServiceWithLog("", run)
}

func RunAsServiceWithLog(logPath string, run func(context.Context) error) error {
	return RunAsNamedServiceWithLog("SSLGuardAgent", logPath, run)
}

func RunAsNamedService(name string, run func(context.Context) error) error {
	return RunAsNamedServiceWithLog(name, "", run)
}

func RunAsNamedServiceWithLog(name, logPath string, run func(context.Context) error) error {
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
	return svc.Run(name, &serviceProgram{logPath: logPath, run: run})
}

func writeServiceFailureLog(path string, serviceErr error) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintf(file, "%s ERROR %v\n", time.Now().UTC().Format(time.RFC3339Nano), serviceErr)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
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
				_ = writeServiceFailureLog(p.logPath, err)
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
