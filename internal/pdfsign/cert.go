package pdfsign

// A self-signed X.509 certificate for the Adobe-compatible format (D52).
// PDF readers expect the signer's certificate inside the CMS signature.
// We have no certificate authority, so each certificate is signed by its
// own key, with OUR signer: x509.CreateCertificate only encodes the
// certificate and calls rsaSigner.Sign for the signature.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"
)

const (
	// certOrganization marks the certificate as ours and self-signed, so a
	// reader showing the certificate doesn't suggest any authority vouched
	// for it.
	certOrganization = "SecureStore (self-signed)"
	// certValidity is how long a certificate is valid from the signing
	// time. Readers check the signing time is inside it.
	certValidity = 10 * 365 * 24 * time.Hour
	// certClockSkew backdates NotBefore so a reader whose clock is a bit
	// behind still sees the certificate as valid.
	certClockSkew = time.Hour
)

// selfSignedCert returns the DER certificate for priv's public key, issued
// to and by the signer: CN = username, serialNumber = user ID. It is made
// fresh for each signature (a random serial each time), so nothing about it
// needs storing.
func selfSignedCert(priv *rsa.PrivateKey, id Identity, now time.Time) ([]byte, error) {
	// A random 127-bit positive serial (RFC 5280 allows up to 20 bytes).
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("pdfsign: certificate serial: %w", err)
	}
	serial.Add(serial, big.NewInt(1)) // never 0

	cn := cleanName(id.Username)
	if cn == "" {
		cn = "SecureStore user"
	}
	name := pkix.Name{
		CommonName:   cn,
		Organization: []string{certOrganization},
		SerialNumber: id.UserID.Hex(),
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               name,
		Issuer:                name,
		NotBefore:             now.Add(-certClockSkew).UTC(),
		NotAfter:              now.Add(certValidity).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SignatureAlgorithm:    x509.SHA256WithRSA,
	}
	// CreateCertificate hashes the to-be-signed part with SHA-256 and calls
	// rsaSigner.Sign, i.e. our signDigest. (It then re-checks the result
	// with crypto/rsa before returning: a library check of our output, not
	// a replacement for our own logic.)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, rsaSigner{priv: priv})
	if err != nil {
		return nil, fmt.Errorf("pdfsign: create certificate: %w", err)
	}
	return der, nil
}

// checkSelfSigned verifies a certificate's self-signature with OUR
// verifyDigest, so the certificate a PDF reader shows was made by the
// holder of the signing key and not swapped in afterwards.
func checkSelfSigned(cert *x509.Certificate) error {
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: certificate key is not RSA", ErrUnsupportedFormat)
	}
	if cert.SignatureAlgorithm != x509.SHA256WithRSA {
		return fmt.Errorf("%w: certificate signature algorithm %v", ErrUnsupportedFormat, cert.SignatureAlgorithm)
	}
	return verifyDigest(pub, sha256Sum(cert.RawTBSCertificate), cert.Signature)
}

// sha256Sum is SHA-256 of b as a slice.
func sha256Sum(b []byte) []byte {
	d := sha256.Sum256(b)
	return d[:]
}
