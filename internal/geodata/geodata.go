// Package geodata reads bounded, non-overlapping DB-IP country ranges.
package geodata

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
)

type Range struct {
	Start, End netip.Addr
	Country    string
}
type Database struct{ Ranges []Range }

func Load(path string) (*Database, error) {
	f, err := os.Open(path) // #nosec G304 -- explicitly selected country database.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return nil, errors.New("country database must be a regular file at most 128 MiB")
	}
	return Read(f)
}
func Read(input io.Reader) (*Database, error) {
	reader := csv.NewReader(io.LimitReader(input, 128<<20))
	reader.FieldsPerRecord = 3
	db := &Database{}
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("country CSV: %w", err)
		}
		start, e1 := netip.ParseAddr(row[0])
		end, e2 := netip.ParseAddr(row[1])
		code := strings.ToUpper(row[2])
		if e1 != nil || e2 != nil || start.Zone() != "" || end.Zone() != "" || start.BitLen() != end.BitLen() || start.Compare(end) > 0 || len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
			return nil, errors.New("invalid country range")
		}
		db.Ranges = append(db.Ranges, Range{start, end, code})
		if len(db.Ranges) > 2_000_000 {
			return nil, errors.New("too many country ranges")
		}
	}
	if len(db.Ranges) == 0 {
		return nil, errors.New("empty country database")
	}
	slices.SortFunc(db.Ranges, func(a, b Range) int { return a.Start.Compare(b.Start) })
	for i := 1; i < len(db.Ranges); i++ {
		if db.Ranges[i-1].End.Compare(db.Ranges[i].Start) >= 0 {
			return nil, errors.New("overlapping country ranges")
		}
	}
	return db, nil
}
func (d *Database) Lookup(ip netip.Addr) string {
	ip = ip.Unmap()
	i := sort.Search(len(d.Ranges), func(i int) bool { return d.Ranges[i].End.Compare(ip) >= 0 })
	if i < len(d.Ranges) && d.Ranges[i].Start.Compare(ip) <= 0 {
		return d.Ranges[i].Country
	}
	return ""
}

// SamplerIPv4 prepares a uniform sampler over a country's IPv4 address space.
func (d *Database) SamplerIPv4(country string) (func() (netip.Addr, error), error) {
	country = strings.ToUpper(country)
	type interval struct {
		start         uint32
		offset, limit uint64
	}
	var ranges []interval
	var total uint64
	for _, r := range d.Ranges {
		if r.Country != country || !r.Start.Is4() {
			continue
		}
		a, b := r.Start.As4(), r.End.As4()
		first, last := binary.BigEndian.Uint32(a[:]), binary.BigEndian.Uint32(b[:])
		offset := total
		total += uint64(last) - uint64(first) + 1
		ranges = append(ranges, interval{first, offset, total})
	}
	if total == 0 {
		return nil, errors.New("country has no IPv4 ranges")
	}
	maximum := new(big.Int).SetUint64(total)
	return func() (netip.Addr, error) {
		choice, err := rand.Int(rand.Reader, maximum)
		if err != nil {
			return netip.Addr{}, err
		}
		value := choice.Uint64()
		i := sort.Search(len(ranges), func(i int) bool { return ranges[i].limit > value })
		address := uint64(ranges[i].start) + value - ranges[i].offset
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], uint32(address)) // #nosec G115 -- address is within the validated IPv4 interval.
		return netip.AddrFrom4(out), nil
	}, nil
}
