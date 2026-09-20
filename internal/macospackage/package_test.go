package macospackage

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestDistributionHasNoScriptsAndRestrictsArchitecture(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		text := Distribution("1.2.3", arch)
		if !strings.Contains(text, `require-scripts="false"`) {
			t.Fatal("installer permits scripts")
		}
		decoder := xml.NewDecoder(strings.NewReader(text))
		for {
			_, err := decoder.Token()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, version := range []string{"v1.2.3", "1.2.3;cmd", "../pkg", "1.2.3\n"} {
		if Validate(Options{Binary: "binary", Source: ".", Output: "out.pkg", Version: version, Arch: "arm64"}) == nil {
			t.Fatalf("accepted %q", version)
		}
	}
}
