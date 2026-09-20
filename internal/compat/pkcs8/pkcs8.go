// Package pkcs8 supplies the MongoDB driver's private-key parser using crypto/x509.
// It deliberately does not implement password-based PKCS#8 decryption.
package pkcs8

import (
	"crypto/x509"
	"errors"
)

// ParsePKCS8PrivateKey accepts unencrypted PKCS#8 DER. The password parameter
// exists only to satisfy the driver's interface; nonempty passwords are rejected.
func ParsePKCS8PrivateKey(der []byte, passwords ...[]byte) (any, error) {
	for _, password := range passwords {
		if len(password) != 0 {
			return nil, errors.New("encrypted PKCS#8 keys are unsupported; use an unencrypted PKCS#8 key")
		}
	}
	return x509.ParsePKCS8PrivateKey(der)
}
