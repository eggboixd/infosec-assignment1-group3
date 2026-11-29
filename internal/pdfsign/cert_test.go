package pdfsign

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"
)

func TestSelfSignedCert(t *testing.T) {
	ana, budi, _ := testSigners(t)
	der, err := selfSignedCert(ana.priv, ana.id, signTime)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !ana.priv.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("certificate holds another key")
	}
	if cert.Subject.CommonName != "ana" || cert.Subject.SerialNumber != ana.id.UserID.Hex() ||
		cert.Subject.String() != cert.Issuer.String() || cert.IsCA ||
		cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment {
		t.Fatalf("unexpected certificate fields: %+v", cert.Subject)
	}
	if !cert.NotBefore.Before(signTime) || !cert.NotAfter.After(signTime.Add(9*365*24*time.Hour)) {
		t.Fatalf("validity %v – %v", cert.NotBefore, cert.NotAfter)
	}
	if cert.SerialNumber.Sign() <= 0 {
		t.Fatal("serial must be positive")
	}

	// Our verifier and crypto/x509's (test-only reference) both accept the
	// self-signature our signer made.
	if err := checkSelfSigned(cert); err != nil {
		t.Fatalf("checkSelfSigned: %v", err)
	}
	// (CheckSignatureFrom would refuse: it requires the parent to be a CA,
	// and this certificate deliberately is not one.)
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Fatalf("crypto/x509 rejects our certificate signature: %v", err)
	}

	// Fresh serial each time.
	der2, _ := selfSignedCert(ana.priv, ana.id, signTime)
	cert2, _ := x509.ParseCertificate(der2)
	if cert2.SerialNumber.Cmp(cert.SerialNumber) == 0 {
		t.Fatal("serial reused")
	}

	// A certificate whose signature was made by another key fails.
	forged, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := selfSignedCert(budi.priv, ana.id, signTime)
	otherCert, _ := x509.ParseCertificate(other)
	forged.Signature = otherCert.Signature
	if err := checkSelfSigned(forged); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("swapped certificate signature: %v", err)
	}
}

func TestSelfSignedCertEmptyName(t *testing.T) {
	ana, _, _ := testSigners(t)
	id := ana.id
	id.Username = "‮\x00"
	der, err := selfSignedCert(ana.priv, id, signTime)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	if cert.Subject.CommonName != "SecureStore user" {
		t.Fatalf("CN = %q", cert.Subject.CommonName)
	}
}
