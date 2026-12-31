/*
©AngelaMos | 2026
main.go

Entry point of the nadezhda command line

Ctrl-C and SIGTERM do not kill the process. They cancel the context that the
command gets, so a new command has to watch it or cannot be stopped that way.
Any error ends the program with exit status 1.

Connects to:
  root.go - rootCmd is the command tree that run executes
*/

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := rootCmd.ExecuteContext(ctx); err != nil {
		return 1
	}
	return 0
}
