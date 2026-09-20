package detector

import (
	_ "embed"
	"encoding/binary"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/leebaird/WhatWeb/internal/fingerprint"
)

//go:embed country-ips.dat
var countryRanges []byte

//go:embed country-codes.txt
var countryNames string

var countries = func() map[string]string {
	names := make(map[string]string)
	for line := range strings.SplitSeq(countryNames, "\n") {
		fields := strings.Split(line, ",")
		if len(fields) > 1 {
			names[fields[1]] = fields[0]
		}
	}
	return names
}()
var charsetMeta, _ = fingerprint.CompilePattern(`<meta[^>]+Content-Type[^>]+>`, 1)
var charsetName, _ = fingerprint.CompilePattern(`charset=['"]?([a-zA-Z0-9_-]+)`, 1)

func native(name string, target fingerprint.Target, ip netip.Addr) []fingerprint.Match {
	switch name {
	case "sophos-redirect":
		if target.Headers["server"] != "Sophos Email Appliance" {
			return nil
		}
		u, err := url.Parse(target.Headers["location"])
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			return []fingerprint.Match{{"string": u.Host, "certainty": 100}}
		}
	case "country":
		if !ip.Is4() {
			return nil
		}
		bytes := ip.As4()
		value := binary.BigEndian.Uint32(bytes[:])
		n := len(countryRanges) / 10
		i := sort.Search(n, func(i int) bool { return binary.BigEndian.Uint32(countryRanges[i*10+4:i*10+8]) >= value })
		if i == n || binary.BigEndian.Uint32(countryRanges[i*10:i*10+4]) > value {
			return nil
		}
		code := string(countryRanges[i*10+8 : i*10+10])
		return []fingerprint.Match{{"string": countries[code], "module": code, "certainty": 100}}
	case "charset":
		name := "ASCII"
		tags := charsetMeta.FindAll(target.Body, 1)
		if len(tags) > 0 {
			values := charsetName.FindAll(*tags[0][0], 1)
			if len(values) > 0 {
				name = strings.ToUpper(*values[0][1])
			}
		}
		return []fingerprint.Match{{"string": name, "certainty": 100}}
	}
	return nil
}
