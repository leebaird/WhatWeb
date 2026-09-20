package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/leebaird/WhatWeb/internal/cli"
)

var version = "0.6.4-dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(cli.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, version))
}
