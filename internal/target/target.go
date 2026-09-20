// Package target normalizes scan targets without changing case-sensitive paths
// or dropping query parameters. Address ranges are expanded lazily.
package target

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// Target is either an HTTP URL or a local response-body file.
type Target struct {
	URL  *url.URL
	File string
}

func (t Target) String() string {
	if t.URL != nil {
		return t.URL.String()
	}
	return t.File
}

// Options controls the legacy URL transformations.
type Options struct {
	Prefix  string
	Suffix  string
	Pattern string
}

// Lines reads input-file targets, ignoring blank lines, comments, and a UTF-8
// BOM. The caller owns r. Scanner limits prevent unbounded line allocations.
func Lines(r io.Reader) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		scanner := bufio.NewScanner(r)
		scanner.Buffer(make([]byte, 4096), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
			if line != "" && !strings.HasPrefix(line, "#") && !yield(line, nil) {
				return
			}
		}
		if err := scanner.Err(); err != nil {
			yield("", fmt.Errorf("read targets: %w", err))
		}
	}
}

// Expand yields targets without materializing an address range. Bare hostnames
// and IPs yield HTTP and HTTPS; explicit ports and paths yield HTTP only.
func Expand(ctx context.Context, input string, options Options) iter.Seq2[Target, error] {
	return func(yield func(Target, error) bool) {
		input = strings.TrimSpace(input)
		if input == "" {
			return
		}
		start, end, isRange, err := addressRange(input)
		if err != nil {
			yield(Target{}, err)
			return
		}
		emit := func(value string) bool {
			if err := ctx.Err(); err != nil {
				yield(Target{}, err)
				return false
			}
			targets, err := normalize(value, options)
			if err != nil {
				return yield(Target{}, err)
			}
			for _, target := range targets {
				if !yield(target, nil) {
					return false
				}
			}
			return true
		}
		if !isRange {
			emit(input)
			return
		}
		for address := start; address.IsValid() && address.Compare(end) <= 0; address = address.Next() {
			if !emit(address.String()) {
				return
			}
		}
	}
}

func normalize(input string, options Options) ([]Target, error) {
	if info, err := os.Stat(input); err == nil && info.Mode().IsRegular() {
		return []Target{{File: input}}, nil
	}
	if options.Pattern != "" {
		input = strings.ReplaceAll(options.Pattern, "%insert%", input)
	}
	input = options.Prefix + input + options.Suffix
	dual := false
	if !strings.Contains(input, "://") {
		host, path, hasPath := strings.Cut(input, "/")
		if address, err := netip.ParseAddr(host); err == nil && address.Is6() {
			host = "[" + host + "]"
		}
		input = host
		if hasPath {
			input += "/" + path
		}
		_, _, portErr := net.SplitHostPort(host)
		dual = !hasPath && portErr != nil
		input = "http://" + input
	}
	u, err := ParseURL(input)
	if err != nil {
		return nil, err
	}
	result := []Target{{URL: u}}
	if dual {
		secure := *u
		secure.Scheme = "https"
		result = append(result, Target{URL: &secure})
	}
	return result, nil
}

// ParseURL validates HTTP targets and normalizes international hostnames. It
// deliberately preserves the path's case, escaping, and query string.
func ParseURL(raw string) (*url.URL, error) {
	if strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return nil, errors.New("URL contains control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		// url.Parse errors include the input, which can contain credentials.
		return nil, errors.New("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("URL scheme must be http or https")
	}
	if u.Opaque != "" || u.Hostname() == "" {
		return nil, errors.New("URL must have a hostname")
	}
	host := u.Hostname()
	if address, err := netip.ParseAddr(host); err == nil {
		host = address.String()
	} else {
		host, err = idna.Lookup.ToASCII(host)
		if err != nil || host == "" || strings.ContainsAny(host, " :/\\[]") {
			return nil, errors.New("invalid hostname")
		}
		host = strings.ToLower(host)
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("port must be between 1 and 65535")
		}
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	u.Fragment = ""
	u.RawFragment = ""
	return u, nil
}

func addressRange(input string) (start, end netip.Addr, isRange bool, err error) {
	if strings.Contains(input, "/") && !strings.ContainsAny(input, ":abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		prefix, parseErr := netip.ParsePrefix(input)
		if parseErr != nil || !prefix.Addr().Is4() {
			return start, end, true, errors.New("invalid IPv4 CIDR target")
		}
		start = prefix.Masked().Addr()
		bytes := start.As4()
		for bit := prefix.Bits(); bit < 32; bit++ {
			bytes[bit/8] |= 1 << (7 - bit%8)
		}
		return start, netip.AddrFrom4(bytes), true, nil
	}
	left, right, found := strings.Cut(input, "-")
	if !found {
		return start, end, false, nil
	}
	start, err = netip.ParseAddr(left)
	if err != nil || !start.Is4() {
		return netip.Addr{}, end, false, nil
	}
	if !strings.Contains(right, ".") {
		lastDot := strings.LastIndexByte(left, '.')
		right = left[:lastDot+1] + right
	}
	end, err = netip.ParseAddr(right)
	if err != nil || !end.Is4() || start.Compare(end) > 0 {
		return start, end, true, errors.New("invalid IPv4 address range")
	}
	return start, end, true, nil
}
