package pdfsign

import (
	"context"
	"crypto/rsa"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// maxSampleLine is the longest line samplePagePDF accepts. At 12 pt
// Helvetica it fits the 468 pt between the 72 pt margins of a Letter page,
// even in capitals (about 0.67 em per glyph).
const maxSampleLine = 56

// pdfLiteral escapes text for a PDF literal string "( ... )". An unescaped
// "(" or ")" changes where the string ends, so the operators after it are
// read as text (PDF 32000-1 §7.3.4.2).
var pdfLiteral = strings.NewReplacer(`\`, `\\`, `(`, `\(`, `)`, `\)`)

// samplePagePDF is a one-page PDF with several lines of text explaining
// what it is. Everything in it is synthetic.
func samplePagePDF(t *testing.T, lines ...string) []byte {
	t.Helper()
	var cs strings.Builder
	cs.WriteString("BT /F1 12 Tf 72 740 Td 18 TL")
	for _, l := range lines {
		if len(l) > maxSampleLine {
			t.Fatalf("sample line is %d characters, over %d: %q", len(l), maxSampleLine, l)
		}
		fmt.Fprintf(&cs, " (%s) Tj T*", pdfLiteral.Replace(l))
	}
	cs.WriteString(" ET")
	s := cs.String()
	return buildPDF([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(s), s),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}, 1)
}

// replacePageText appends an incremental update that gives page 1 new
// content: the "incremental saving attack" a verifier must flag.
func replacePageText(t *testing.T, signed []byte, text string) []byte {
	t.Helper()
	doc, err := readPDF(context.Background(), signed)
	if err != nil {
		t.Fatal(err)
	}
	prev, isStream, err := lastXRef(signed)
	if err != nil {
		t.Fatal(err)
	}
	page, pageRef, err := doc.firstPage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, rootRef, _ := doc.catalog()
	nr := doc.nextObjectNumber()
	cs := fmt.Sprintf("BT /F1 12 Tf 72 740 Td (%s) Tj ET", pdfLiteral.Replace(text))
	pageBody, err := objectBody(withEntry(page, "Contents", ref(nr, 0)))
	if err != nil {
		t.Fatal(err)
	}
	u := &incrementalUpdate{
		base: signed, prevXRef: prev, xrefStream: isStream, nextNr: nr + 1,
		root: rootRef, info: doc.xref.Info, id: doc.xref.ID,
		objects: []updateObject{
			{nr: nr, body: []byte(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(cs), cs))},
			{nr: pageRef.ObjectNumber.Value(), gen: pageRef.GenerationNumber.Value(), body: pageBody},
		},
	}
	w, err := u.write()
	if err != nil {
		t.Fatal(err)
	}
	return w.out
}

// TestWriteReaderSamples writes three signed PDFs for opening in Adobe
// Reader or another viewer. It runs only when PDFSIGN_READER_SAMPLES_DIR
// is set (for example to out/, which is git-ignored). The keys are
// throwaway keys generated for this run, and the content is synthetic.
func TestWriteReaderSamples(t *testing.T) {
	dirPath := os.Getenv("PDFSIGN_READER_SAMPLES_DIR")
	if dirPath == "" {
		t.Skip("set PDFSIGN_READER_SAMPLES_DIR to write reader samples")
	}
	a, b, _ := testKeys(t)
	ana := signer{Identity{UserID: bson.NewObjectID(), Username: "Ana Sample"}, a}
	budi := signer{Identity{UserID: bson.NewObjectID(), Username: "Budi Sample"}, b}
	dir := fakeKeys{pubs: map[bson.ObjectID]*rsa.PublicKey{ana.id.UserID: &a.PublicKey, budi.id.UserID: &b.PublicKey}}
	now := time.Now()
	sign := func(raw []byte, s signer) []byte {
		out, err := signPDF(context.Background(), raw, s.priv, s.id, now, FormatCMS)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := func(title string) []byte {
		return samplePagePDF(t,
			"SecureStore sample: "+title,
			"Synthetic content, no personal data.",
			"Signed with throwaway test keys:",
			"CMS adbe.pkcs7.detached, RSA-3072, SHA-256,",
			"self-signed certificate.",
			"Expected in a viewer: not modified since signing,",
			"signer identity unknown (self-signed).",
		)
	}

	one := sign(base("signed by Ana"), ana)
	two := sign(sign(base("signed by Ana, then Budi"), ana), budi)
	modified := replacePageText(t, sign(base("signed, then CHANGED"), ana), "This text was changed AFTER signing.")

	samples := []struct {
		name string
		data []byte
		want Status
	}{
		{"1-signed-by-ana.pdf", one, StatusValid},
		{"2-signed-by-ana-and-budi.pdf", two, StatusValid},
		{"3-modified-after-signing.pdf", modified, StatusModified},
	}
	if err := os.MkdirAll(dirPath, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, s := range samples {
		// Our own verdict on each sample, so the reader's can be compared.
		if rep := mustVerify(t, s.data, dir); rep.Status != s.want {
			t.Fatalf("%s: status %s, want %s", s.name, rep.Status, s.want)
		}
		if err := os.WriteFile(filepath.Join(dirPath, s.name), s.data, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s (%s by our verifier)", s.name, s.want)
	}
}
