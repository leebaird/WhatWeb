package httpx

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
)

// LoadCertificate accepts PEM chains and unencrypted or legacy PEM-encrypted
// keys. Encrypted PKCS#8 is unsupported by the standard library.
func LoadCertificate(certPath, keyPath, password string) (tls.Certificate, error) {
	certificate, err := readCredential(certPath)
	if err != nil {
		return tls.Certificate{}, errors.New("cannot read client certificate")
	}
	keyPEM, err := readCredential(keyPath)
	if err != nil {
		return tls.Certificate{}, errors.New("cannot read client private key")
	}
	defer clear(keyPEM)
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return tls.Certificate{}, errors.New("client private key is not PEM")
	}
	defer clear(block.Bytes)
	if block.Type == "ENCRYPTED PRIVATE KEY" {
		return tls.Certificate{}, errors.New("encrypted PKCS#8 client keys are unsupported; use an unencrypted PKCS#8 key")
	} else if x509.IsEncryptedPEMBlock(block) { //nolint:staticcheck // Read-only compatibility with existing encrypted PEM keys.
		pass := []byte(password)
		defer clear(pass)
		der, err := x509.DecryptPEMBlock(block, pass) //nolint:staticcheck // No weak encryption is generated; users may supply legacy keys.
		if err != nil {
			return tls.Certificate{}, errors.New("cannot decrypt client private key")
		}
		defer clear(der)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: der})
		defer clear(keyPEM)
	}
	pair, err := tls.X509KeyPair(certificate, keyPEM)
	if err != nil {
		return tls.Certificate{}, errors.New("client certificate and private key are invalid or do not match")
	}
	return pair, nil
}
func readCredential(path string) ([]byte, error) {
	file, err := os.Open(path) // #nosec G304 -- explicit local credential path, never derived from scanned content.
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, errors.New("credential file exceeds 1 MiB")
	}
	return data, nil
}
