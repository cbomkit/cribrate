package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/cbomkit/cbomkit-coverage-cli/cmd"
)

func main() {
	// Forward shutdown signals to artifact downloads and adapter processes.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Keep failures on stderr and preserve the CLI's existing error exit status.
	if err := cmd.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "cbomkit-coverage: %v\n", err)
		os.Exit(2)
	}
}
