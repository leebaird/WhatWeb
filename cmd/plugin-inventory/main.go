// plugin-inventory audits a legacy source tree without executing plugin code.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/leebaird/WhatWeb/internal/migration"
)

func main() {
	root := flag.String("source", ".", "legacy source directory")
	flag.Parse()
	catalog, err := migration.Import(os.DirFS(*root))
	if err == nil {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(catalog)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
