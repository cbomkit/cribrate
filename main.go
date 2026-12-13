package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/cbomkit/cribrate/cmd"
)

func main() {
	// Forward shutdown signals to artifact downloads and adapter processes.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Keep failures on stderr. Commands may choose their status, such as check's 1 for a
	// coverage regression; every other failure exits with 2.
	if err := cmd.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "cribrate: %v\n", err)
		var exit *cmd.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.Code)
		}
		os.Exit(2)
	}
}
