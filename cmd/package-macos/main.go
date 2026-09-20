package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/leebaird/WhatWeb/internal/macospackage"
)

func main() {
	var options macospackage.Options
	flag.StringVar(&options.Binary, "binary", "", "Darwin executable")
	flag.StringVar(&options.Tools, "tools", "", "Darwin helper executable")
	flag.StringVar(&options.Version, "version", "", "package version")
	flag.StringVar(&options.Arch, "arch", "", "amd64 or arm64")
	flag.StringVar(&options.Output, "output", "", "output .pkg path")
	flag.StringVar(&options.Source, "source", ".", "documentation source directory")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := macospackage.Build(ctx, options); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
