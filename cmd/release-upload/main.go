package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/leebaird/WhatWeb/internal/release"
)

func main() {
	var o release.Options
	flag.StringVar(&o.Repository, "repository", "", "owner/repository")
	flag.StringVar(&o.Tag, "tag", "", "version tag")
	flag.StringVar(&o.Commit, "commit", "", "expected full commit SHA")
	flag.StringVar(&o.Directory, "directory", "", "artifact directory")
	flag.Parse()
	o.Token = os.Getenv("GITHUB_TOKEN")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if err := release.Upload(ctx, o); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Draft release created; review it before publishing.")
}
