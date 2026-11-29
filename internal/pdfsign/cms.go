package pdfsign

// CMS SignedData (RFC 5652) for /SubFilter /adbe.pkcs7.detached (D52),
// the format Adobe Reader, Foxit, pdfsig and pyHanko check. The CMS is
// "detached": it carries no content, only a hash of it.
//
//	ContentInfo { id-signedData, [0] EXPLICIT SignedData {
//	  version 1, digestAlgorithms { sha256 }, encapContentInfo { id-data },
//	  certificates [0] { our self-signed certificate },
//	  signerInfos { SignerInfo {
//	    version 1, sid { issuer, serial }, digestAlgorithm sha256,
//	    signedAttrs [0] { contentType = id-data,
//	                      signingTime,
//	                      messageDigest = SHA-256(the PDF's ByteRange bytes) },
//	    signatureAlgorithm rsaEncryption,
//	    signature = RSASSA-PKCS1-v1_5(SHA-256(DER of signedAttrs as a SET)) } } } }
//
// encoding/asn1 only encodes and decodes the structures; the signature is
// our signDigest and is checked with our verifyDigest. Nothing here uses a
// CMS library.

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"
)

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
)

const (
	// cmsContentsSize is the space reserved in /Contents for the CMS, in
	// bytes. Ours is about 1.7 KiB (a 3072-bit certificate and signature);
	// 8 KiB leaves room, as Adobe's own signatures reserve similar space.
	cmsContentsSize = 8192
	// maxCMSCerts bounds the certificates we parse from an untrusted CMS.
	maxCMSCerts = 4
)

// errCMS marks a structurally broken CMS. It wraps ErrMalformedSignature.
var errCMS = fmt.Errorf("%w: CMS", ErrMalformedSignature)

// --- building -------------------------------------------------------------

// tlv encodes one DER element with the given class, tag and content.
func tlv(class, tag int, compound bool, content []byte) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: content})
}

// derBuilder collects the first encoding error, so building code reads as
// a straight sequence of steps.
type derBuilder struct{ err error }

func (b *derBuilder) wrap(class, tag int, parts ...[]byte) []byte {
	if b.err != nil {
		return nil
	}
	out, err := tlv(class, tag, true, bytes.Join(parts, nil))
	b.err = err
	return out
}

func (b *derBuilder) seq(parts ...[]byte) []byte {
	return b.wrap(asn1.ClassUniversal, asn1.TagSequence, parts...)
}

// setOf encodes a SET OF with its elements in DER order (X.690 §11.6:
// sorted by their encodings). For SET OF Attribute this order is what the
// signature covers, so it must be canonical.
func (b *derBuilder) setOf(parts ...[]byte) []byte {
	sorted := append([][]byte(nil), parts...)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i], sorted[j]) < 0 })
	return b.wrap(asn1.ClassUniversal, asn1.TagSet, sorted...)
}

// ctx0 is a [0] constructed context tag around parts (EXPLICIT [0] when
// parts is one element, IMPLICIT [0] for a SET OF when parts are its items).
func (b *derBuilder) ctx0(parts ...[]byte) []byte {
	return b.wrap(asn1.ClassContextSpecific, 0, parts...)
}

func (b *derBuilder) marshal(v any) []byte {
	if b.err != nil {
		return nil
	}
	out, err := asn1.Marshal(v)
	b.err = err
	return out
}

// algorithm is an AlgorithmIdentifier with NULL parameters, the form RFC
// 3370 and RFC 4055 use for SHA-256 and rsaEncryption.
func (b *derBuilder) algorithm(oid asn1.ObjectIdentifier) []byte {
	return b.seq(b.marshal(oid), []byte{0x05, 0x00})
}

// signedAttributes returns the DER SET of signed attributes (tag 0x31),
// which is what the signature covers.
func signedAttributes(messageDigest []byte, signingTime time.Time) ([]byte, error) {
	var b derBuilder
	set := b.setOf(
		b.seq(b.marshal(oidContentType), b.setOf(b.marshal(oidData))),
		// UTCTime for 1950–2049, as RFC 5652 §11.3 requires.
		b.seq(b.marshal(oidSigningTime), b.setOf(b.marshal(signingTime.UTC().Truncate(time.Second)))),
		b.seq(b.marshal(oidMessageDigest), b.setOf(b.marshal(messageDigest))),
	)
	return set, b.err
}

// buildCMS returns a detached CMS SignedData over messageDigest (SHA-256 of
// the PDF's signed byte ranges), signed by priv, with certDER embedded.
func buildCMS(priv *rsa.PrivateKey, certDER, messageDigest []byte, signingTime time.Time) ([]byte, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("pdfsign: own certificate: %w", err)
	}
	attrs, err := signedAttributes(messageDigest, signingTime)
	if err != nil {
		return nil, err
	}
	// RFC 5652 §5.4: the signature covers the DER of the attributes with
	// their SET tag, even though they are stored with an IMPLICIT [0] tag.
	sig, err := signDigest(priv, sha256Sum(attrs))
	if err != nil {
		return nil, err
	}
	implicitAttrs := bytes.Clone(attrs)
	implicitAttrs[0] = 0xA0 // [0] IMPLICIT, constructed; length bytes unchanged

	var b derBuilder
	signerInfo := b.seq(
		b.marshal(1), // version 1: sid is issuerAndSerialNumber
		b.seq(cert.RawIssuer, b.marshal(cert.SerialNumber)),
		b.algorithm(oidSHA256),
		implicitAttrs,
		b.algorithm(oidRSAEncryption),
		b.marshal(sig),
	)
	signedData := b.seq(
		b.marshal(1),
		b.setOf(b.algorithm(oidSHA256)),
		b.seq(b.marshal(oidData)), // detached: no eContent
		b.ctx0(certDER),           // certificates [0] IMPLICIT SET OF Certificate
		b.setOf(signerInfo),
	)
	contentInfo := b.seq(b.marshal(oidSignedData), b.ctx0(signedData))
	return contentInfo, b.err
}

// --- parsing --------------------------------------------------------------

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo cmsEncapContentInfo
	Certificates     asn1.RawValue   `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue   `asn1:"optional,tag:1"`
	SignerInfos      []cmsSignerInfo `asn1:"set"`
}

type cmsEncapContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type cmsSignerInfo struct {
	Version            int
	SID                cmsIssuerAndSerial
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type cmsIssuerAndSerial struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

// parsedCMS is what verification needs from a CMS signature.
type parsedCMS struct {
	cert          *x509.Certificate
	attrsSET      []byte // signed attributes as a SET: what the signature covers
	messageDigest []byte
	signature     []byte
}

// parseCMS decodes a detached CMS SignedData with one signer, as in a
// PDF's /Contents (followed only by zero padding). Anything else is
// ErrMalformedSignature, or ErrUnsupportedFormat for valid CMS we don't
// handle (other algorithms, a signer identified by key ID).
func parseCMS(contents []byte) (*parsedCMS, error) {
	var ci cmsContentInfo
	rest, err := asn1.Unmarshal(contents, &ci)
	if err != nil || !allZero(rest) || !ci.ContentType.Equal(oidSignedData) {
		return nil, errCMS
	}
	// For a RawValue with "explicit", encoding/asn1 keeps the [0] wrapper
	// in FullBytes; the SignedData itself is its content.
	var sd cmsSignedData
	if rest, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil || len(rest) != 0 {
		return nil, errCMS
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidData) || len(sd.EncapContentInfo.EContent.FullBytes) != 0 {
		return nil, fmt.Errorf("%w: not detached id-data", errCMS)
	}
	if len(sd.SignerInfos) != 1 {
		return nil, fmt.Errorf("%w: %d signers", errCMS, len(sd.SignerInfos))
	}
	si := sd.SignerInfos[0]
	if si.Version != 1 {
		return nil, fmt.Errorf("%w: signer info version %d", ErrUnsupportedFormat, si.Version)
	}
	if !si.DigestAlgorithm.Algorithm.Equal(oidSHA256) {
		return nil, fmt.Errorf("%w: digest %v", ErrUnsupportedFormat, si.DigestAlgorithm.Algorithm)
	}
	if a := si.SignatureAlgorithm.Algorithm; !a.Equal(oidRSAEncryption) && !a.Equal(oidSHA256WithRSA) {
		return nil, fmt.Errorf("%w: signature algorithm %v", ErrUnsupportedFormat, a)
	}

	cert, err := findSignerCert(sd.Certificates.Bytes, si.SID)
	if err != nil {
		return nil, err
	}

	// Signed attributes are required: without them the signature would be
	// over the content hash directly, and contentType could be anything.
	raw := si.SignedAttrs.FullBytes
	if len(raw) == 0 || raw[0] != 0xA0 {
		return nil, fmt.Errorf("%w: no signed attributes", errCMS)
	}
	attrsSET := bytes.Clone(raw)
	attrsSET[0] = 0x31
	var attrs []cmsAttribute
	if rest, err := asn1.UnmarshalWithParams(attrsSET, &attrs, "set"); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: signed attributes", errCMS)
	}
	digest, err := checkAttributes(attrs)
	if err != nil {
		return nil, err
	}
	return &parsedCMS{cert: cert, attrsSET: attrsSET, messageDigest: digest, signature: si.Signature}, nil
}

// findSignerCert returns the certificate in certs (the contents of the
// [0] IMPLICIT SET OF Certificate) that the signer identifier names.
func findSignerCert(certs []byte, sid cmsIssuerAndSerial) (*x509.Certificate, error) {
	if sid.SerialNumber == nil {
		return nil, fmt.Errorf("%w: signer identifier", errCMS)
	}
	for n := 0; len(certs) > 0; n++ {
		if n == maxCMSCerts {
			return nil, fmt.Errorf("%w: too many certificates", errCMS)
		}
		var rv asn1.RawValue
		var err error
		if certs, err = asn1.Unmarshal(certs, &rv); err != nil {
			return nil, fmt.Errorf("%w: certificate list", errCMS)
		}
		cert, err := x509.ParseCertificate(rv.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: certificate", errCMS)
		}
		if bytes.Equal(cert.RawIssuer, sid.Issuer.FullBytes) && cert.SerialNumber.Cmp(sid.SerialNumber) == 0 {
			return cert, nil
		}
	}
	return nil, fmt.Errorf("%w: signer's certificate not included", errCMS)
}

// checkAttributes requires exactly one contentType (= id-data) and one
// messageDigest (32 bytes), and at most one signingTime. It returns the
// message digest.
func checkAttributes(attrs []cmsAttribute) ([]byte, error) {
	var digest []byte
	seen := map[string]bool{}
	for _, a := range attrs {
		key := a.Type.String()
		if seen[key] {
			return nil, fmt.Errorf("%w: duplicate attribute %s", errCMS, key)
		}
		seen[key] = true
		if (a.Type.Equal(oidContentType) || a.Type.Equal(oidMessageDigest) || a.Type.Equal(oidSigningTime)) && len(a.Values) != 1 {
			return nil, fmt.Errorf("%w: attribute %s must have one value", errCMS, key)
		}
		switch {
		case a.Type.Equal(oidContentType):
			var ct asn1.ObjectIdentifier
			if rest, err := asn1.Unmarshal(a.Values[0].FullBytes, &ct); err != nil || len(rest) != 0 || !ct.Equal(oidData) {
				return nil, fmt.Errorf("%w: content type", errCMS)
			}
		case a.Type.Equal(oidMessageDigest):
			if rest, err := asn1.Unmarshal(a.Values[0].FullBytes, &digest); err != nil || len(rest) != 0 || len(digest) != 32 {
				return nil, fmt.Errorf("%w: message digest", errCMS)
			}
		}
	}
	if !seen[oidContentType.String()] || digest == nil {
		return nil, fmt.Errorf("%w: missing content type or message digest", errCMS)
	}
	return digest, nil
}

// verifyCMS checks a parsed CMS signature against the registered key pub
// (whose fingerprint the caller has already matched with the PDF) and the
// SHA-256 of the PDF's signed byte ranges.
func verifyCMS(p *parsedCMS, pub *rsa.PublicKey, signerID string, rangesDigest []byte) error {
	// The certificate must hold the registered key, name the same user, and
	// be self-signed by that key with our verifier: then the certificate a
	// PDF reader shows can't have been swapped in by someone else.
	if !pub.Equal(p.cert.PublicKey) {
		return ErrKeyMismatch
	}
	if p.cert.Subject.SerialNumber != signerID {
		return fmt.Errorf("%w: certificate names another user", ErrMalformedSignature)
	}
	if err := checkSelfSigned(p.cert); err != nil {
		if errors.Is(err, ErrUnsupportedFormat) {
			return err
		}
		return fmt.Errorf("%w: certificate self-signature", ErrMalformedSignature)
	}
	// The signed attributes bind the PDF bytes; the signature binds the
	// attributes.
	if !bytes.Equal(p.messageDigest, rangesDigest) {
		return ErrBadSignature
	}
	return verifyDigest(pub, sha256Sum(p.attrsSET), p.signature)
}
