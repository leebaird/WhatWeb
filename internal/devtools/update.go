package devtools

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/leebaird/WhatWeb/internal/geodata"
)

const downloadLimit int64 = 128 << 20

// Rankings include provider placeholders such as _wildcard_.ph. Preserve these
// inert names without treating them as valid scan URLs or changing rank order.
var rankedName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,253}$`)

// Update downloads only when explicitly invoked. Outputs are staged privately
// and installed together, so interrupted downloads cannot corrupt a database.
func Update(ctx context.Context, kind, destination string) error {
	endpoint := "https://tranco-list.eu/top-1m.csv.zip"
	attribution := "Tranco, https://tranco-list.eu/. Includes Cisco Umbrella, Majestic (CC BY 3.0), Farsight, CrUX (CC BY-SA 4.0), and Cloudflare Radar (CC BY-NC 4.0). See https://tranco-list.eu/ for current terms."
	if kind == "country" {
		endpoint = "https://download.db-ip.com/free/dbip-country-lite-" + time.Now().UTC().Format("2006-01") + ".csv.gz"
		attribution = "IP Geolocation by DB-IP, https://db-ip.com/. CC BY 4.0: https://creativecommons.org/licenses/by/4.0/"
	}
	if kind != "country" && kind != "domains" {
		return errors.New("unknown update type")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 3 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil {
			return errors.New("unsafe data-source redirect")
		}
		return nil
	}}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("data-source download failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("data source returned HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, downloadLimit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > downloadLimit {
		return errors.New("data-source download exceeds 128 MiB")
	}
	return writeUpdate(kind, destination, data, res.Request.URL, res.Header.Get("Last-Modified"), attribution)
}
func writeUpdate(kind, destination string, data []byte, source *url.URL, modified, attribution string) error {
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("update destination already exists; choose a new directory")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	directory, err := os.MkdirTemp(filepath.Dir(destination), ".whatweb-data-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	switch kind {
	case "domains":
		reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return err
		}
		if len(reader.File) != 1 || reader.File[0].Name != "top-1m.csv" || reader.File[0].UncompressedSize64 > uint64(downloadLimit) {
			return errors.New("unexpected ranking archive layout")
		}
		file, err := reader.File[0].Open()
		if err != nil {
			return err
		}
		domains, parseErr := readDomains(io.LimitReader(file, downloadLimit+1))
		err = errors.Join(parseErr, file.Close())
		if err != nil {
			return err
		}
		for _, n := range []int{10, 100, 1000, 1000000} {
			name := "top-" + strconv.Itoa(n) + ".txt"
			if err := os.WriteFile(filepath.Join(directory, name), []byte(strings.Join(domains[:min(n, len(domains))], "\n")+"\n"), 0600); err != nil {
				return err
			}
		}
	case "country":
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return err
		}
		decoded, readErr := io.ReadAll(io.LimitReader(reader, downloadLimit+1))
		err = errors.Join(readErr, reader.Close())
		if err != nil {
			return err
		}
		if int64(len(decoded)) > downloadLimit {
			return errors.New("country data exceeds 128 MiB")
		}
		if _, err := geodata.Read(bytes.NewReader(decoded)); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(directory, "country.csv"), decoded, 0600); err != nil {
			return err
		}
	default:
		return errors.New("unknown update type")
	}
	digest := sha256.Sum256(data)
	provenance, err := json.MarshalIndent(map[string]string{"source": source.String(), "downloaded_at": time.Now().UTC().Format(time.RFC3339), "last_modified": modified, "download_sha256": hex.EncodeToString(digest[:]), "attribution": attribution}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(directory, "source.json"), append(provenance, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(directory, destination)
}
func readDomains(input io.Reader) ([]string, error) {
	reader := csv.NewReader(input)
	reader.FieldsPerRecord = 2
	var domains []string
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		rank, err := strconv.Atoi(row[0])
		if err != nil || rank != len(domains)+1 {
			return nil, errors.New("non-consecutive domain rank")
		}
		if !rankedName.MatchString(row[1]) {
			return nil, fmt.Errorf("invalid ranked domain at rank %d", rank)
		}
		domains = append(domains, strings.ToLower(row[1]))
		if len(domains) > 1_000_000 {
			return nil, errors.New("too many ranked domains")
		}
	}
	if len(domains) == 0 {
		return nil, errors.New("empty ranking")
	}
	return domains, nil
}
