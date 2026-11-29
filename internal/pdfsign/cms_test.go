package pdfsign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
)

func mustSignCMS(t testing.TB, raw []byte, s signer) []byte {
	t.Helper()
	out, err := signPDF(context.Background(), raw, s.priv, s.id, signTime, FormatCMS)
	if err != nil {
		t.Fatalf("sign CMS: %v", err)
	}
	return out
}

// holeContents returns the decoded /Contents of the newest signature.
func holeContents(t *testing.T, pdf []byte) ([4]int64, []byte) {
	t.Helper()
	br := byteRangeOf(t, pdf)
	b, err := hex.DecodeString(string(pdf[br[1]+1 : br[2]-1]))
	if err != nil {
		t.Fatal(err)
	}
	return br, b
}

// withContents writes c (zero-padded) into the newest signature's hole,
// keeping every offset, so only the CMS decides the outcome.
func withContents(t *testing.T, pdf, c []byte) []byte {
	t.Helper()
	br := byteRangeOf(t, pdf)
	room := int(br[2]-br[1]-2) / 2
	if len(c) > room {
		t.Fatalf("contents %d bytes, room %d", len(c), room)
	}
	out := bytes.Clone(pdf)
	h := make([]byte, 2*room)
	for i := range h {
		h[i] = '0'
	}
	hex.Encode(h, c)
	copy(out[br[1]+1:], h)
	return out
}

func TestCMSRoundTrip(t *testing.T) {
	ana, budi, dir := testSigners(t)
	for name, raw := range fixtures(t) {
		for _, s := range []signer{ana, budi} {
			out := mustSignCMS(t, raw, s)
			rep := mustVerify(t, out, dir)
			if rep.Status != StatusValid || len(rep.Signatures) != 1 {
				t.Fatalf("%s/%s: %+v", name, s.id.Username, rep)
			}
			sig := rep.Signatures[0]
			if !sig.Valid || sig.Format != FormatCMS || !sig.KeyMatches || !sig.CoversWholeFile ||
				sig.SignerID != s.id.UserID || sig.SignerName != s.id.Username || !sig.SignedAt.Equal(signTime) {
				t.Fatalf("%s/%s: %+v", name, s.id.Username, sig)
			}
			if !bytes.Contains(out, []byte("/Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached")) {
				t.Fatalf("%s: not marked as adbe.pkcs7.detached", name)
			}
		}
	}
}

// Independent checks of the CMS we produce, with test-only references:
// crypto/rsa for the signature over the signed attributes, crypto/x509 for
// the certificate, and the attribute encoding rules.
func TestCMSStdlibCrossCheck(t *testing.T) {
	ana, _, _ := testSigners(t)
	out := mustSignCMS(t, simplePDF(), ana)
	br, contents := holeContents(t, out)

	p, err := parseCMS(contents)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.messageDigest, signedDigest(out, br)) {
		t.Fatal("messageDigest is not SHA-256 of the ByteRange")
	}
	attrsDigest := sha256Sum(p.attrsSET)
	if err := rsa.VerifyPKCS1v15(&ana.priv.PublicKey, crypto.SHA256, attrsDigest, p.signature); err != nil {
		t.Fatalf("crypto/rsa rejects the CMS signature: %v", err)
	}
	if err := p.cert.CheckSignature(x509.SHA256WithRSA, p.cert.RawTBSCertificate, p.cert.Signature); err != nil {
		t.Fatalf("crypto/x509 rejects the certificate: %v", err)
	}
	// The signed attributes are a DER SET: elements in sorted order.
	var attrs []asn1.RawValue
	if _, err := asn1.UnmarshalWithParams(p.attrsSET, &attrs, "set"); err != nil || len(attrs) != 3 {
		t.Fatalf("attributes: %d, %v", len(attrs), err)
	}
	for i := 1; i < len(attrs); i++ {
		if bytes.Compare(attrs[i-1].FullBytes, attrs[i].FullBytes) > 0 {
			t.Fatal("signed attributes are not in DER order")
		}
	}
	if len(bytes.TrimRight(contents, "\x00")) > cmsContentsSize/2 {
		t.Fatalf("CMS is %d bytes; placeholder margin too small", len(bytes.TrimRight(contents, "\x00")))
	}
}

// pdfcpu has its own signature validator (not allowed in production code:
// the logic must be ours). As a test-only third-party opinion, it must not
// report problems with our CMS signature.
func TestCMSPdfcpuCrossCheck(t *testing.T) {
	ana, _, _ := testSigners(t)
	// The real time, so the certificate is valid "now" for pdfcpu too.
	out, err := signPDF(context.Background(), simplePDF(), ana.priv, ana.id, time.Now(), FormatCMS)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "signed.pdf")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	results, err := api.ValidateSignatures(context.Background(), path, true, pdfcpuConf())
	if err != nil {
		t.Fatalf("pdfcpu: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("pdfcpu found %d signatures", len(results))
	}
	r := results[0]
	t.Logf("pdfcpu: status=%v reason=%v modified=%v problems=%v", r.Status, r.Reason, r.DocModified, r.Problems)
	// Integrity: pdfcpu's own check says the document wasn't modified and
	// the signature isn't invalid. (Trust stays "unknown": the certificate
	// is self-signed, which is expected.)
	if r.DocModified != model.False || r.Status == model.SignatureStatusInvalid {
		t.Errorf("pdfcpu disagrees:\n%s", r.String())
	}
	if strings.Contains(strings.ToLower(r.String()), "document has been modified") {
		t.Errorf("pdfcpu: %s", r.String())
	}
}

func TestCMSTampering(t *testing.T) {
	ana, budi, dir := testSigners(t)
	out := mustSignCMS(t, simplePDF(), ana)
	br, contents := holeContents(t, out)
	cmsLen := len(bytes.TrimRight(contents, "\x00"))
	hello := int64(bytes.Index(out, []byte("Hello")))

	// Budi's CMS over the same bytes, in a PDF that names Ana: the
	// certificate's key isn't Ana's registered key.
	budiCert, _ := selfSignedCert(budi.priv, ana.id, signTime)
	budiCMS, err := buildCMS(budi.priv, budiCert, signedDigest(out, br), signTime)
	if err != nil {
		t.Fatal(err)
	}
	// Ana's real key, but the certificate names Budi.
	wrongNameCert, _ := selfSignedCert(ana.priv, budi.id, signTime)
	wrongName, _ := buildCMS(ana.priv, wrongNameCert, signedDigest(out, br), signTime)
	// Ana's key and name, but a CMS over a different digest.
	otherDigest, _ := buildCMS(ana.priv, mustCert(t, ana), sha256Sum([]byte("something else")), signTime)

	flipped := bytes.Clone(contents)
	flipped[cmsLen-5] ^= 0x01 // inside the RSA signature value
	padded := bytes.Clone(contents)
	padded[len(padded)-1] = 1

	cases := map[string]struct {
		raw  []byte
		want error
	}{
		"range 1 changed":        {flipAt(out, hello, 'J'), ErrBadSignature},
		"signature bit flipped":  {withContents(t, out, flipped), ErrBadSignature},
		"zeroed":                 {zeroHole(out, br), ErrMalformedSignature},
		"non-zero padding":       {withContents(t, out, padded), ErrMalformedSignature},
		"last 10 bytes zeroed":   {withContents(t, out, contents[:cmsLen-10]), ErrBadSignature},
		"cut in half":            {withContents(t, out, contents[:cmsLen/2]), ErrMalformedSignature},
		"another key's CMS":      {withContents(t, out, budiCMS), ErrKeyMismatch},
		"certificate names Budi": {withContents(t, out, wrongName), ErrMalformedSignature},
		"digest of other bytes":  {withContents(t, out, otherDigest), ErrBadSignature},
		"raw RSA instead of CMS": {withContents(t, out, mustRaw(t, ana, out, br)), ErrMalformedSignature},
	}
	for name, tc := range cases {
		rep, err := verifyPDF(context.Background(), tc.raw, dir)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		s := rep.Signatures[0]
		if s.Valid || rep.Status != StatusInvalid || !errors.Is(s.Problem, tc.want) {
			t.Errorf("%s: status %s problem %v, want %v", name, rep.Status, s.Problem, tc.want)
		}
	}

	// Our identity entries removed (renamed, same length): a CMS signature
	// from another program, whose signer we don't know.
	foreign := bytes.Replace(out, []byte("/"+keyKeyFP), []byte("/SecureStore.KeyXX"), 1)
	rep := mustVerify(t, foreign, dir)
	if s := rep.Signatures[0]; s.Valid || !errors.Is(s.Problem, ErrUnknownSigner) {
		t.Errorf("foreign CMS: %+v", s)
	}
}

func mustCert(t *testing.T, s signer) []byte {
	t.Helper()
	der, err := selfSignedCert(s.priv, s.id, signTime)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func mustRaw(t *testing.T, s signer, pdf []byte, br [4]int64) []byte {
	t.Helper()
	sig, err := signDigest(s.priv, signedDigest(pdf, br))
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// cmsVariant builds CMS structures the way buildCMS does, with one thing
// changed, to check that parseCMS refuses each.
type cmsVariant struct {
	noSignedAttrs, attachedContent, twoSigners bool
	digestAlg, sigAlg                          asn1.ObjectIdentifier
	attrs                                      func(b *derBuilder, digest []byte) [][]byte
	sid                                        func(b *derBuilder, cert *x509.Certificate) []byte
	outerType                                  asn1.ObjectIdentifier
}

func (v cmsVariant) build(t *testing.T, s signer, digest []byte) []byte {
	t.Helper()
	certDER := mustCert(t, s)
	cert, _ := x509.ParseCertificate(certDER)
	var b derBuilder
	digestAlg, sigAlg, outer := oidSHA256, oidRSAEncryption, oidSignedData
	if v.digestAlg != nil {
		digestAlg = v.digestAlg
	}
	if v.sigAlg != nil {
		sigAlg = v.sigAlg
	}
	if v.outerType != nil {
		outer = v.outerType
	}
	attrParts := [][]byte{
		b.seq(b.marshal(oidContentType), b.setOf(b.marshal(oidData))),
		b.seq(b.marshal(oidMessageDigest), b.setOf(b.marshal(digest))),
	}
	if v.attrs != nil {
		attrParts = v.attrs(&b, digest)
	}
	attrs := b.setOf(attrParts...)
	sig, err := signDigest(s.priv, sha256Sum(attrs))
	if err != nil {
		t.Fatal(err)
	}
	implicit := bytes.Clone(attrs)
	implicit[0] = 0xA0
	if v.noSignedAttrs {
		implicit = nil
	}
	sid := b.seq(cert.RawIssuer, b.marshal(cert.SerialNumber))
	if v.sid != nil {
		sid = v.sid(&b, cert)
	}
	si := b.seq(b.marshal(1), sid, b.algorithm(digestAlg), implicit, b.algorithm(sigAlg), b.marshal(sig))
	infos := [][]byte{si}
	if v.twoSigners {
		infos = append(infos, si)
	}
	encap := b.seq(b.marshal(oidData))
	if v.attachedContent {
		encap = b.seq(b.marshal(oidData), b.ctx0(b.marshal([]byte("content"))))
	}
	sd := b.seq(b.marshal(1), b.setOf(b.algorithm(digestAlg)), encap, b.ctx0(certDER), b.wrap(asn1.ClassUniversal, asn1.TagSet, infos...))
	out := b.seq(b.marshal(outer), b.ctx0(sd))
	if b.err != nil {
		t.Fatal(b.err)
	}
	return out
}

func TestParseCMSRejects(t *testing.T) {
	ana, _, _ := testSigners(t)
	digest := sha256Sum([]byte("ranges"))
	good := cmsVariant{}.build(t, ana, digest)
	if _, err := parseCMS(good); err != nil {
		t.Fatalf("baseline variant: %v", err)
	}
	sha1OID := asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	cases := map[string]struct {
		v    cmsVariant
		want error
	}{
		"no signed attributes": {cmsVariant{noSignedAttrs: true}, ErrMalformedSignature},
		"attached content":     {cmsVariant{attachedContent: true}, ErrMalformedSignature},
		"two signers":          {cmsVariant{twoSigners: true}, ErrMalformedSignature},
		"SHA-1 digest":         {cmsVariant{digestAlg: sha1OID}, ErrUnsupportedFormat},
		"other signature alg":  {cmsVariant{sigAlg: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}}, ErrUnsupportedFormat},
		"not signedData":       {cmsVariant{outerType: oidData}, ErrMalformedSignature},
		"no message digest": {cmsVariant{attrs: func(b *derBuilder, d []byte) [][]byte {
			return [][]byte{b.seq(b.marshal(oidContentType), b.setOf(b.marshal(oidData)))}
		}}, ErrMalformedSignature},
		"no content type": {cmsVariant{attrs: func(b *derBuilder, d []byte) [][]byte {
			return [][]byte{b.seq(b.marshal(oidMessageDigest), b.setOf(b.marshal(d)))}
		}}, ErrMalformedSignature},
		"content type not data": {cmsVariant{attrs: func(b *derBuilder, d []byte) [][]byte {
			return [][]byte{
				b.seq(b.marshal(oidContentType), b.setOf(b.marshal(oidSignedData))),
				b.seq(b.marshal(oidMessageDigest), b.setOf(b.marshal(d))),
			}
		}}, ErrMalformedSignature},
		"two message digests": {cmsVariant{attrs: func(b *derBuilder, d []byte) [][]byte {
			return [][]byte{
				b.seq(b.marshal(oidContentType), b.setOf(b.marshal(oidData))),
				b.seq(b.marshal(oidMessageDigest), b.setOf(b.marshal(d), b.marshal(sha256Sum(d)))),
			}
		}}, ErrMalformedSignature},
		"short message digest": {cmsVariant{attrs: func(b *derBuilder, d []byte) [][]byte {
			return [][]byte{
				b.seq(b.marshal(oidContentType), b.setOf(b.marshal(oidData))),
				b.seq(b.marshal(oidMessageDigest), b.setOf(b.marshal(d[:20]))),
			}
		}}, ErrMalformedSignature},
		"signer certificate missing": {cmsVariant{sid: func(b *derBuilder, c *x509.Certificate) []byte {
			return b.seq(c.RawIssuer, b.marshal(42))
		}}, ErrMalformedSignature},
	}
	for name, tc := range cases {
		if _, err := parseCMS(tc.v.build(t, ana, digest)); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	for name, raw := range map[string][]byte{
		"empty":         nil,
		"garbage":       []byte("not ASN.1 at all"),
		"trailing junk": append(bytes.Clone(good), 0x01),
		"truncated":     good[:len(good)-1],
	} {
		if _, err := parseCMS(raw); !errors.Is(err, ErrMalformedSignature) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// Zero padding after the CMS is fine: that's how it sits in /Contents.
	if _, err := parseCMS(append(bytes.Clone(good), make([]byte, 100)...)); err != nil {
		t.Errorf("zero padding: %v", err)
	}
}

// Formats can be mixed in one document: each signature is checked in its
// own format.
func TestMixedFormats(t *testing.T) {
	ana, budi, dir := testSigners(t)
	for name, raw := range fixtures(t) {
		one := mustSign(t, raw, ana)       // in-app
		two := mustSignCMS(t, one, budi)   // CMS
		three := mustSign(t, two, budi)    // in-app again
		four := mustSignCMS(t, three, ana) // CMS again
		rep := mustVerify(t, four, dir)
		if rep.Status != StatusValid || len(rep.Signatures) != 4 {
			t.Fatalf("%s: %+v", name, rep)
		}
		want := []Format{FormatInApp, FormatCMS, FormatInApp, FormatCMS}
		for i, s := range rep.Signatures {
			if !s.Valid || s.Format != want[i] || (i < 3) != s.CoveredByLater {
				t.Fatalf("%s: signature %d: %+v", name, i, s)
			}
		}
	}
}

func TestSignPDFUnknownFormat(t *testing.T) {
	ana, _, _ := testSigners(t)
	for _, f := range []Format{FormatUnknown, "pgp"} {
		if _, err := signPDF(context.Background(), simplePDF(), ana.priv, ana.id, time.Now(), f); !errors.Is(err, ErrUnsupportedFormat) {
			t.Errorf("%q: %v", f, err)
		}
	}
}
