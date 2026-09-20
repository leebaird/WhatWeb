// Package macospackage builds unsigned native installers using Apple's tools.
package macospackage

import (
	"bytes"
	"context"
	"debug/macho"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
)

const identifier = "org.whatweb.cli"

var versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$`)

type Options struct{ Binary, Tools, Version, Arch, Output, Source string }

func Validate(options Options) error {
	if !versionPattern.MatchString(options.Version) {
		return errors.New("package version must be a semantic version without a v prefix")
	}
	if options.Arch != "amd64" && options.Arch != "arm64" {
		return errors.New("package architecture must be amd64 or arm64")
	}
	if options.Binary == "" || options.Output == "" || options.Source == "" {
		return errors.New("binary, source directory, and output are required")
	}
	return nil
}
func Build(ctx context.Context, options Options) error {
	if err := Validate(options); err != nil {
		return err
	}
	if runtime.GOOS != "darwin" {
		return errors.New("native PKG construction requires macOS")
	}
	binary, err := macho.Open(options.Binary)
	if err != nil {
		return fmt.Errorf("read Mach-O binary: %w", err)
	}
	expected := macho.CpuAmd64
	if options.Arch == "arm64" {
		expected = macho.CpuArm64
	}
	if binary.Cpu != expected || binary.Type != macho.TypeExec {
		_ = binary.Close()
		return errors.New("binary architecture or executable type does not match package")
	}
	if err := binary.Close(); err != nil {
		return err
	}
	directory, err := os.MkdirTemp("", "whatweb-pkg-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	root := filepath.Join(directory, "root")
	files := []struct {
		source, destination string
		mode                os.FileMode
	}{
		{options.Binary, "usr/local/bin/whatweb", 0755},
		{filepath.Join(options.Source, "LICENSE"), "usr/local/share/doc/whatweb/LICENSE", 0644},
		{filepath.Join(options.Source, "NOTICE"), "usr/local/share/doc/whatweb/NOTICE", 0644},
		{filepath.Join(options.Source, "README.md"), "usr/local/share/doc/whatweb/README.md", 0644},
		{filepath.Join(options.Source, "INSTALL.md"), "usr/local/share/doc/whatweb/INSTALL.md", 0644},
		{filepath.Join(options.Source, "whatweb.1"), "usr/local/share/man/man1/whatweb.1", 0644},
		{filepath.Join(options.Source, "whatweb.xsl"), "usr/local/share/doc/whatweb/whatweb.xsl", 0644},
	}
	documents, err := filepath.Glob(filepath.Join(options.Source, "docs", "*.md"))
	if err != nil {
		return err
	}
	for _, document := range documents {
		files = append(files, struct {
			source, destination string
			mode                os.FileMode
		}{document, "usr/local/share/doc/whatweb/docs/" + filepath.Base(document), 0644})
	}
	examples, err := filepath.Glob(filepath.Join(options.Source, "examples", "*.json"))
	if err != nil {
		return err
	}
	for _, example := range examples {
		files = append(files, struct {
			source, destination string
			mode                os.FileMode
		}{example, "usr/local/share/doc/whatweb/examples/" + filepath.Base(example), 0644})
	}
	if options.Tools != "" {
		tool, err := macho.Open(options.Tools)
		if err != nil {
			return err
		}
		valid := tool.Cpu == expected && tool.Type == macho.TypeExec
		if err := tool.Close(); err != nil {
			return err
		}
		if !valid {
			return errors.New("helper architecture does not match package")
		}
		files = append(files, struct {
			source, destination string
			mode                os.FileMode
		}{options.Tools, "usr/local/bin/whatweb-tools", 0755})
	}
	for _, file := range files {
		if err := copyFile(file.source, filepath.Join(root, file.destination), file.mode); err != nil {
			return err
		}
	}
	component := filepath.Join(directory, "component.pkg")
	if err := run(ctx, "/usr/bin/pkgbuild", "--root", root, "--identifier", identifier, "--version", options.Version, "--install-location", "/", "--ownership", "recommended", component); err != nil {
		return err
	}
	distribution := filepath.Join(directory, "Distribution.xml")
	if err := os.WriteFile(distribution, []byte(Distribution(options.Version, options.Arch)), 0600); err != nil {
		return err
	}
	output, err := filepath.Abs(options.Output)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(output); err == nil {
		return errors.New("package output already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return run(ctx, "/usr/bin/productbuild", "--distribution", distribution, "--package-path", directory, output)
}
func run(ctx context.Context, path string, args ...string) error {
	command := exec.CommandContext(ctx, path, args...) // #nosec G204 G702 -- fixed Apple executables; arguments are never shell-evaluated.
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s failed: %w: %s", filepath.Base(path), err, output)
	}
	return nil
}
func copyFile(source, destination string, mode os.FileMode) error {
	input, err := os.Open(source) // #nosec G304 -- explicit local build input, never scanned content.
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("package input must be a regular file")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil { // #nosec G301 -- public installation paths inside a private temporary directory.
		return err
	}
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 -- destination is inside the temporary package root.
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	return errors.Join(copyErr, closeErr)
}
func Distribution(version, arch string) string {
	architecture := "x86_64"
	if arch == "arm64" {
		architecture = "arm64"
	}
	version = escape(version)
	return `<?xml version="1.0" encoding="UTF-8"?>
<installer-gui-script minSpecVersion="2">
  <title>WhatWeb</title>
  <options customize="never" require-scripts="false" hostArchitectures="` + architecture + `"/>
  <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
  <choices-outline><line choice="whatweb"/></choices-outline>
  <choice id="whatweb" visible="false"><pkg-ref id="` + identifier + `"/></choice>
  <pkg-ref id="` + identifier + `" version="` + version + `" onConclusion="none">component.pkg</pkg-ref>
</installer-gui-script>
`
}
func escape(value string) string {
	var buffer bytes.Buffer
	_ = xml.EscapeText(&buffer, []byte(value))
	return buffer.String()
}
