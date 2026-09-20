package geodata

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRangeBoundariesAndIPv6(t *testing.T) {
	db, err := Read(strings.NewReader("192.0.2.1,192.0.2.3,GB\n2001:db8::1,2001:db8::ffff,US\n"))
	if err != nil {
		t.Fatal(err)
	}
	for input, want := range map[string]string{"192.0.2.0": "", "192.0.2.1": "GB", "192.0.2.3": "GB", "192.0.2.4": "", "2001:db8::abcd": "US", "2001:db9::1": ""} {
		if got := db.Lookup(netip.MustParseAddr(input)); got != want {
			t.Errorf("%s: %s", input, got)
		}
	}
	sample, err := db.SamplerIPv4("GB")
	if err != nil {
		t.Fatal(err)
	}
	for range 50 {
		ip, err := sample()
		if err != nil || db.Lookup(ip) != "GB" {
			t.Fatalf("sample=%s err=%v", ip, err)
		}
	}
	for _, input := range []string{"", "192.0.2.3,192.0.2.1,GB\n", "192.0.2.1,192.0.2.3,GB\n192.0.2.2,192.0.2.5,US\n", "192.0.2.1,::1,GB\n"} {
		if _, err := Read(strings.NewReader(input)); err == nil {
			t.Errorf("invalid ranges accepted: %s", input)
		}
	}
}
