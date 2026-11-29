# PDF signing: how to use `internal/pdfsign`

For `feature/pdf-signing-ui` (handlers, templates, sign button, verify page). The reasons behind every choice are in
[decisions.md](decisions.md), from D45. Keys come from [keypairs.md](keypairs.md).

> **Status:** implemented and tested on `feature/pdf-sign-core`. `SignFile` writes **CMS `adbe.pkcs7.detached`**
> signatures (`FormatCMS`, D52), so a signed PDF downloaded from the app also shows as signed in Adobe Reader, Foxit
> and other viewers. The verifier accepts both CMS and the app's original in-app format (`FormatInApp`, D49), even
> mixed in one document.

## What it does

- **Sign:** the owner picks one of their stored PDFs and re-enters their password. The app decrypts the PDF,
  signs it with the owner's **signing** key (`keypair.Signing`), and stores the signed copy as a **new file**,
  `<name>-signed.pdf`, in the **same application slot** as the original. In the checklist the signed copy becomes the
  slot's file, and the original moves to "Other files", where it can still be deleted. The signature is embedded in
  the PDF, so a downloaded signed PDF carries its own proof.
- **Verify:** for a stored file (`VerifyFile`) or any uploaded PDF (`VerifyUpload`, nothing stored). The result says
  whether each signature is valid, who signed and with which key fingerprint, whether the signature covers the whole
  file, and whether anything was added after signing.

## The API

```go
import "github.com/eggboixd/infosec-assignment1-group3/internal/pdfsign"

func NewService(files fileStore, keys signingKeys) *Service // pdfsign.NewService(filesSvc, keySvc)

type Identity struct {
	UserID   bson.ObjectID
	Username string
}

// Sign the owner's stored PDF. password is what the user just typed. Returns the NEW file's record
// (rec.ID for a redirect or flash message). Takes about 1–2 s (Argon2id + RSA-3072).
func (s *Service) SignFile(ctx context.Context, signer Identity, fileID bson.ObjectID, password string) (*files.FileRecord, error)

// Verify the owner's stored PDF. Another user's file ID is files.ErrNotFound.
func (s *Service) VerifyFile(ctx context.Context, ownerID, fileID bson.ObjectID) (*Report, error)

// Verify a PDF read from r (an upload on the verify page). Nothing is stored.
func (s *Service) VerifyUpload(ctx context.Context, r io.Reader) (*Report, error)

const MaxSize = 50 << 20 // largest PDF signed or verified (same as the files document limit)
```

Signing as the logged-in user: `pdfsign.Identity{UserID: user.ID, Username: user.Username}` from
`auth.CurrentUser(c)`. **Never take the signer from the form.** The service signs `fileID` only if `signer.UserID`
owns it.

### The report

```go
type Report struct {
	Status        Status            // the verdict on the whole document, show it first
	Signatures    []SignatureResult // oldest first
	FileSize      int64
	AppendedBytes int64             // bytes after the newest signature; with all signatures valid, > 0 means Modified
}

type SignatureResult struct {
	Index           int
	Format          Format    // FormatInApp ("securestore"), FormatCMS ("adbe.pkcs7.detached"), FormatUnknown ("")
	SignerID        bson.ObjectID
	SignerName      string    // username written in the PDF: a label, not proof
	Fingerprint     string    // "1a2b 3c4d …", same format as the profile's "My keys"
	KeyMatches      bool      // that fingerprint is the signer's registered signing key
	SignedAt        time.Time // the signer's claimed time (/M), not a trusted timestamp
	ByteRange       [4]int64
	RevisionEnd     int64
	CoversWholeFile bool
	CoveredByLater  bool      // the document was signed again later, and that signature covers this one
	Valid           bool
	Problem         error     // nil when Valid; see the table below
}
```

| `Status` | Meaning | Suggested text |
|---|---|---|
| `StatusValid` | Every signature verified with its signer's registered key, and the newest covers the whole file. | "Signed by *name* and not modified since." |
| `StatusModified` | Every signature verified, but `AppendedBytes` bytes were added after the newest one. Those bytes can change what a PDF viewer shows. | "The signature is valid for an earlier version, but the file was changed after signing." (warning colour, not green) |
| `StatusInvalid` | At least one signature failed or couldn't be checked. | "Signature not valid: *problem*." (error colour) |
| `StatusUnsigned` | No signatures. | "This PDF is not signed." |

For each signature, show **SignerName, Fingerprint, SignedAt (as "claimed signing time"), Valid and Problem**. For an
older signature with `CoveredByLater`, say "the document was signed again after this signature", which is normal
when two people sign.

`SignatureResult.Problem` values (compare with `errors.Is`):

| Problem | Meaning | Suggested text |
|---|---|---|
| `ErrBadSignature` | The signature doesn't match the signed bytes. | "The document was changed after signing, or the signature is forged." |
| `ErrByteRange` | The signed range is malformed or doesn't exclude exactly the signature. | "The signature doesn't cover the document properly." |
| `ErrMalformedSignature` | The signature data can't be parsed. | "The signature is damaged." |
| `ErrUnsupportedFormat` | Signed by another program in a format we don't check. | "Signed with a format this app can't verify." |
| `ErrUnknownSigner` | The signer isn't a user of this app, or has no signing key. | "Signer unknown." |
| `ErrKeyMismatch` | The key in the PDF isn't the signer's registered key. | "Signed with a key that doesn't belong to *name*." |

### Errors from the methods

These mean the call failed and there is no report. Compare with `errors.Is`. Error texts never contain keys,
passwords or file content, so they are safe to log next to a user ID and file ID.

| Error | From | Meaning | Status / text |
|---|---|---|---|
| `files.ErrNotFound` | SignFile, VerifyFile | No such file, **or another user's file** (deliberately the same). | 404 "File not found." |
| `keypair.ErrUnlock` | SignFile | Wrong password (or a damaged encrypted key; they can't be told apart, D44). | 401/422 "Wrong password." |
| `pdfsign.ErrRateLimited` | SignFile | Too many attempts. `errors.As(err, &rlErr)` gives `*RateLimitError` with `RetryAfter`. | 429 + `Retry-After` header, "Too many attempts, try again in N s." |
| `keypair.ErrNoKeys` | SignFile | The user has no keys yet. | 409 "Your keys are created at your next login." |
| `pdfsign.ErrNotPDF` | all | Not a PDF, empty, or unreadable (also a stored DOC/XLS). | 422 "This file is not a readable PDF." |
| `pdfsign.ErrEncrypted` | all | Password-protected PDF. | 422 "Password-protected PDFs can't be signed or verified." |
| `pdfsign.ErrUnsupportedPDF` | SignFile | Readable, but its structure can't be signed safely. | 422 "This PDF can't be signed. Try re-saving it (Print → Save as PDF)." |
| `pdfsign.ErrTooLarge` | all | Over `MaxSize` (or the signed copy would be). | 413 "PDF too large (max 50 MB)." |
| `pdfsign.ErrExistingSignatureInvalid` | SignFile | The PDF already has a signature that doesn't verify; we won't add ours to it. | 409 "This PDF has an invalid signature. Verify it to see why." |
| `pdfsign.ErrTooManySignatures` | all | More than 16 signatures (SignFile: already 16). | 409 / 422 "This PDF has too many signatures." |
| `files.ErrMIMENotAllowed` / `files.ErrTooLarge` | SignFile | Storing the signed copy failed the upload checks (should not happen for a valid PDF). | 422 / 413 |
| `crypto.ErrAuthentication`, `files.ErrCorrupt` | SignFile, VerifyFile | The stored encrypted file failed its integrity check (D9). | 422 "The stored file failed its integrity check." |
| `context.Canceled` / anything else | all | Client gone, MongoDB/MinIO error. | 500 generic, log it |

## Wiring it in

Declare the interface you need in **your** handler (CONTRIBUTING: consumers declare interfaces), so your tests can
use a fake:

```go
// in your handlers.go
type signer interface {
	SignFile(ctx context.Context, signer pdfsign.Identity, fileID bson.ObjectID, password string) (*files.FileRecord, error)
	VerifyFile(ctx context.Context, ownerID, fileID bson.ObjectID) (*pdfsign.Report, error)
	VerifyUpload(ctx context.Context, r io.Reader) (*pdfsign.Report, error)
}
```

In `cmd/server/main.go` (your branch adds this, so we don't both edit the file):

```go
pdfSignSvc := pdfsign.NewService(filesSvc, keySvc)
// ...Features: append yourpkg.NewHandler(pdfSignSvc)
```

`NewService` compiles only with the real `*files.Service` and `*keypair.Service` (a compile-time check in
`service.go`), so if it builds, the wiring is right.

## Rules for the UI (please don't break these)

1. **Ask for the password on every sign**, in a POST form, and pass it straight to `SignFile`. Don't store it, or
   anything derived from it, in the session, a cookie, a hidden field, a log or a variable that outlives the request
   (D44). Clear the field when the page is shown again.
2. **The signer is always the logged-in user** (`auth.CurrentUser`). File IDs come from the URL; `SignFile` and
   `VerifyFile` already scope them to that user. Don't add a "sign as" or "owner" field.
3. **Rate limits:** `SignFile` already limits each *user* to 5 **wrong passwords** per 5 minutes (successful
   signatures don't count) and then returns `ErrRateLimited` before doing any work, even for the right password.
   A per-IP limit in the handler, like auth's (D29), is welcome on top but not required.
4. **Only offer "Sign" for PDFs** (`rec.MIMEType == "application/pdf"` / a `.pdf` name). The service rejects
   anything else with `ErrNotPDF` anyway.
5. **Show `Status` first, and never show green for `StatusModified`.** A valid signature over an *earlier* version
   is the incremental-saving attack: the old signature still checks out, but the viewer shows the added content.
6. **Trust only `Valid` and `KeyMatches`, never `SignerName` alone.** Show the fingerprint, so users can compare it
   with the signer's profile ("My keys") or a fingerprint sent over WhatsApp.
   Tell users what to expect outside the app: Adobe Reader shows our signatures as intact ("not modified") but the
   signer's identity as **unknown**, because the certificate is self-signed rather than issued by an authority.
   That is correct, not an error. The app's verify page is where the registered key is checked.
7. **Call `SignedAt` "claimed signing time".** It comes from the signer's clock; there is no trusted timestamp.
8. **Verify page uploads:** read the multipart file and pass its reader to `VerifyUpload`. Don't save it, and don't
   render the uploaded PDF inline in our origin (downloads stay `Content-Disposition: attachment`).
   **Body limit:** `MAX_BODY_BYTES` is *not* the limit here. `maxBodySize` (`internal/web/middleware.go`) gives only
   `POST /files` the large limit; every other request, `POST /pdf/verify` included, is capped at `formBodyBytes`
   (64 KiB), so a real PDF upload would get 413. `web.Options` has no per-route limit today, so this branch must add
   one (e.g. a route → limit map in `web.Options`) and give `POST /pdf/verify` about `pdfsign.MaxSize + 1 MiB` (the
   extra MiB covers the multipart boundaries and headers), still capped by `MaxBodyBytes`. Keep it scoped to that
   one route; don't raise `formBodyBytes`. `MaxSize` (50 MiB) remains the PDF limit, enforced by `VerifyUpload`.
9. **Never log** passwords, PDF contents or report text that came from the PDF (`SignerName` is user-chosen). Log
   user IDs, file IDs and error values.

## Recipes

### Sign button

```go
user, _ := auth.CurrentUser(c)
id, err := bson.ObjectIDFromHex(c.Param("id"))   // 404 on error
var form struct {
	Password string `form:"password" binding:"required,max=256"`
}
// bind form → 422 on error
rec, err := h.svc.SignFile(c.Request.Context(), pdfsign.Identity{UserID: user.ID, Username: user.Username}, id, form.Password)
switch {
case err == nil:              // redirect (PRG, D24) to the file list, flash "Signed: saved as a new file"
case errors.Is(err, keypair.ErrUnlock):        // 422 "Wrong password."
case errors.Is(err, pdfsign.ErrRateLimited):   // 429, see RetryAfter
// ... the table above
}
```

### Verify a stored file

```go
rep, err := h.svc.VerifyFile(c.Request.Context(), user.ID, id)
// err: the table above. Otherwise render rep.Status, then one row per rep.Signatures.
```

## Testing your handlers

You don't need MongoDB, MinIO or real keys: implement your `signer` interface with a fake that returns a canned
`*pdfsign.Report` or one of the exported errors. To test error mapping, wrap them as the service does, for example
`fmt.Errorf("pdfsign: %w", keypair.ErrUnlock)` and `&pdfsign.RateLimitError{RetryAfter: time.Minute}`.

## What goes into the PDF (for the report and for debugging)

Signing appends one incremental update after the unchanged original (D48):

```text
N 0 obj   field + widget: /FT /Sig /Type /Annot /Subtype /Widget /Rect [0 0 0 0] /F 132 /T (SecureStore Signature N-1)
          /V (N-1) 0 R /P <page 1>
          the AcroForm (/Fields + this field, /SigFlags 3) and page 1's /Annots (+ this widget), rewritten
N-1 0 obj <</Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached      (default, D52)
          /ByteRange [0 a b c]       signed bytes: [0, a) and [b, b+c); b+c = end of the file
          /Contents <…16384 hex…>    the hole [a, b): a CMS SignedData (~1.7 KiB), then zero padding
          /M (D:20261128093015Z)     claimed signing time (UTC)
          /Name <FEFF…>              username, UTF-16BE
          /SecureStore.Signer (…)    signer's user ID (24 hex digits)
          /SecureStore.KeyFP <…>     SHA-256 fingerprint of the signing key, as on "My keys"
          >>
xref / xref stream, trailer with /Prev, startxref, %%EOF
```

The CMS in `/Contents` (RFC 5652, built with `encoding/asn1`; every signature is our own code, D45–D46):

```text
SignedData: digest SHA-256, detached id-data,
  certificate: self-signed, CN = username, O = "SecureStore (self-signed)", serialNumber = user ID,
               signed by our signer over SHA-256 of the certificate body
  SignerInfo:  signed attributes { contentType = id-data, signingTime,
                                   messageDigest = SHA-256(bytes [0,a) ‖ bytes [b,b+c)) }
               signature = RSASSA-PKCS1-v1_5(SHA-256(DER SET of the signed attributes))
```

The original in-app format (`/Filter /SecureStore /SubFilter /SecureStore.rsa_sha256.v1`, D49) has the same
dictionary entries, a 512-byte hole, and the raw signature
`RSASSA-PKCS1-v1_5(SHA-256(bytes [0,a) ‖ bytes [b,b+c)))` in `/Contents`. It is still verified, but no longer
written by `SignFile`.

## Checking with other tools (optional, Docker)

The test suite can write signed samples (throwaway keys, synthetic content) for third-party checks:

```powershell
$dir = "$env:TEMP\pdfsign-samples"; New-Item -ItemType Directory -Force $dir | Out-Null
$env:PDFSIGN_SAMPLES_DIR = $dir; go test ./internal/pdfsign -run TestWriteSamples; Remove-Item Env:PDFSIGN_SAMPLES_DIR
docker run --rm -v "${dir}:/w" debian:stable-slim sh -c "apt-get update -qq && apt-get install -y -qq qpdf poppler-utils >/dev/null && for f in /w/*-signed*.pdf; do qpdf --check `$f; pdfsig `$f; done"
```

The samples are `*-cms-signed*.pdf` (the default format) and `*-signed*.pdf` (in-app). What to expect:

- `qpdf --check`: "No syntax or stream encoding errors found" for all of them.
- `pdfsig` on CMS samples: "Signature is Valid.", SHA-256, `adbe.pkcs7.detached`, the signer's name, and
  "Certificate issuer is unknown" (self-signed). Give it an NSS database to avoid an `NSS_Init` warning:
  `apt-get install libnss3-tools`, `mkdir -p /root/.pki/nssdb && certutil -N -d sql:/root/.pki/nssdb --empty-password`,
  then `pdfsig -nssdir sql:/root/.pki/nssdb file.pdf`.
- `pdfsig` on in-app samples: the type is "unknown" and "Not total document signed", and it exits non-zero, because
  poppler only reads CMS. It is not a coverage problem: the ranges end at the file size.
- pyHanko on CMS samples, "The signature is cryptographically sound" and "untrusted" (self-signed):

  ```powershell
  docker run --rm -v "${dir}:/w:ro" python:3.12-slim sh -c "pip install -q pyhanko pyhanko-cli && pyhanko sign validate --no-revocation-check --pretty-print /w/classic-xref-cms-signed.pdf"
  ```

### Opening a signed PDF in Adobe Reader

Open the file and look at the signature panel (the pen icon, or the blue bar "At least one signature has
problems"). Expected (from how Adobe treats self-signed certificates; the exact wording varies by version, so
confirm it when you first try):

- "Signature validity is UNKNOWN", "Document has not been modified since this signature was applied", and "Signer's
  identity is unknown because it has not been included in your list of trusted certificates". Those are the correct
  results for a self-signed certificate.
- If anything is changed after signing (try editing and saving incrementally), Adobe reports the modification.
- Optionally, to see a green check: Signature Properties → Show Signer's Certificate → Trust → Add to Trusted
  Certificates. Do this only after comparing the certificate's public key fingerprint with the app's, because it
  tells Adobe to trust whoever holds that key.

Fuzzing (Linux/Docker recommended), with a short minimisation time so progress doesn't pause for a minute after
every new input:

```powershell
docker run --rm -v "${PWD}:/src" -w /src golang:1.27.1 go test ./internal/pdfsign -run XXX -fuzz FuzzVerifyPDF -fuzztime 2m -fuzzminimizetime 2s
```
