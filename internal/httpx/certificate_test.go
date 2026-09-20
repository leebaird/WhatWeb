package httpx

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClientCertificateAndMutualTLS(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 1 {
			t.Error("missing client identity")
		}
		w.WriteHeader(204)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	identity := server.TLS.Certificates[0]
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, encrypted := range []bool{false, true} {
		der, err := x509.MarshalPKCS8PrivateKey(identity.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
		if encrypted {
			block, err = x509.EncryptPEMBlock(rand.Reader, block.Type, der, []byte("correct passphrase"), x509.PEMCipherAES256) //nolint:staticcheck // Test read-only compatibility with legacy PEM encryption.
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
		pair, err := LoadCertificate(certPath, keyPath, "correct passphrase")
		if err != nil {
			t.Fatal(err)
		}
		config := DefaultConfig()
		config.Certificate = &pair
		config.Insecure = true
		client, err := New(config)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(server.URL)
		res, err := client.Fetch(t.Context(), Request{URL: u})
		client.Close()
		if err != nil || res.Status != 204 {
			t.Fatalf("response=%v error=%v", res, err)
		}
		if encrypted {
			if _, err := LoadCertificate(certPath, keyPath, "wrong"); err == nil {
				t.Fatal("wrong key password accepted")
			}
		}
	}
}

func TestEncryptedPKCS8ClientKeyRejected(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte("certificate input"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("encrypted input")}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"", "password"} {
		if _, err := LoadCertificate(certPath, keyPath, password); err == nil || !strings.Contains(err.Error(), "use an unencrypted PKCS#8 key") {
			t.Fatalf("expected explicit encrypted-key rejection, got %v", err)
		}
	}
}
