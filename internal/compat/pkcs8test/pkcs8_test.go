package pkcs8test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/youmark/pkcs8" // Resolved to the local standard-library adapter by go.mod.
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// OpenSSL-generated throwaway Ed25519 key, encrypted with test-password using
// PBES2, PBKDF2-HMAC-SHA256, and AES-256-CBC. It is never used as a real identity.
//
//go:embed testdata/encrypted.pem
var encryptedPEM []byte

func TestStandardLibraryAdapter(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := pkcs8.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := x509.MarshalPKCS8PrivateKey(parsed)
	if err != nil || !bytes.Equal(der, roundTrip) {
		t.Fatalf("key did not round-trip: %v", err)
	}
	if _, err := pkcs8.ParsePKCS8PrivateKey([]byte("malformed")); err == nil {
		t.Fatal("malformed key accepted")
	}
	block, _ := pem.Decode(encryptedPEM)
	if block == nil {
		t.Fatal("invalid encrypted key fixture")
	}
	for _, password := range []string{"", "test-password", "wrong-password"} {
		_, err := pkcs8.ParsePKCS8PrivateKey(block.Bytes, []byte(password))
		if err == nil {
			t.Fatal("encrypted key accepted")
		}
		if password != "" && !strings.Contains(err.Error(), "use an unencrypted PKCS#8 key") {
			t.Fatalf("missing conversion guidance: %v", err)
		}
	}
}

func TestMongoDBCertificateConfiguration(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "whatweb-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certificate, certificate, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, encrypted := range []bool{false, true} {
		t.Run(map[bool]string{false: "unencrypted", true: "encrypted"}[encrypted], func(t *testing.T) {
			data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
			if encrypted {
				data = append(data, encryptedPEM...)
			} else {
				data = append(data, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
			}
			path := filepath.Join(t.TempDir(), "client.pem")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			query := url.Values{"tls": {"true"}, "tlsCertificateKeyFile": {path}}
			if encrypted {
				query.Set("tlsCertificateKeyFilePassword", "test-password")
			}
			// ApplyURI parses the local key without contacting a MongoDB server.
			config := options.Client().ApplyURI("mongodb://localhost/?" + query.Encode())
			err := config.Validate()
			if encrypted {
				if err == nil || !strings.Contains(err.Error(), "use an unencrypted PKCS#8 key") {
					t.Fatalf("expected adapter rejection, got %v", err)
				}
			} else if err != nil || config.TLSConfig == nil || len(config.TLSConfig.Certificates) != 1 {
				t.Fatalf("unencrypted client key was not configured: %v", err)
			}
		})
	}
}
