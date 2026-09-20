package scanner

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/leebaird/WhatWeb/internal/fingerprint"
)

var packetStatus = regexp.MustCompile(`^HTTP/1\.[0-9] ([0-9]{3}) `)

// FileResponse accepts saved HTML and saved HTTP packets. File input has no
// remote origin, so detector requests cannot inherit a fabricated base URL.
func FileResponse(data []byte) (fingerprint.Target, error) {
	body := strings.ToValidUTF8(string(data), "")
	headers := make(http.Header)
	status := 0
	raw := ""
	first, rest, found := strings.Cut(body, "\r\n\r\n")
	if match := packetStatus.FindStringSubmatch(first); found && match != nil {
		status, _ = strconv.Atoi(match[1])
		lines := strings.Split(first, "\r\n")
		raw = strings.Join(lines, "\n") + "\r\n\r\n"
		for _, line := range lines[1:] {
			name, value, ok := strings.Cut(line, ":")
			if ok {
				headers.Add(name, strings.TrimLeft(value, " \t"))
			}
		}
		if rest != "" {
			body = rest
		}
	}
	return fingerprint.NewTarget(&url.URL{}, status, headers, []byte(body), raw), nil
}
