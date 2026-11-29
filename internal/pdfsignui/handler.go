// Package pdfsignui adapts PDF signing and verification to the web UI.
package pdfsignui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/eggboixd/infosec-assignment1-group3/internal/auth"
	"github.com/eggboixd/infosec-assignment1-group3/internal/crypto"
	"github.com/eggboixd/infosec-assignment1-group3/internal/files"
	"github.com/eggboixd/infosec-assignment1-group3/internal/keypair"
	"github.com/eggboixd/infosec-assignment1-group3/internal/pdfsign"
)

const (
	msgBadSignForm = "Enter your password to sign this PDF."
	msgNotFound    = "We couldn't find that file."
	msgWrongPass   = "Wrong password."
	msgNoKeys      = "Your signing keys are not available yet. Log in again and try once more."
	msgRateLimited = "Too many signing attempts. Try again later."
	msgNotPDF      = "This file is not a readable PDF."
	msgEncrypted   = "Password-protected PDFs can't be signed or verified."
	msgUnsupported = "This PDF can't be signed safely. Try re-saving it (Print → Save as PDF)."
	msgTooLarge    = "PDF too large (max 50 MB)."
	msgBadExisting = "This PDF has an invalid signature. Verify it to see why."
	msgTooMany     = "This PDF has too many signatures."
	msgIntegrity   = "The stored file failed its integrity check."
	msgServer      = "Something went wrong on our side. Please try again."
	msgBadUpload   = "Choose a PDF file to verify."
)

// signer is the exact service contract consumed by these handlers.
type signer interface {
	SignFile(ctx context.Context, signer pdfsign.Identity, fileID bson.ObjectID, password string) (*files.FileRecord, error)
	VerifyFile(ctx context.Context, ownerID, fileID bson.ObjectID) (*pdfsign.Report, error)
	VerifyUpload(ctx context.Context, r io.Reader) (*pdfsign.Report, error)
}

// Handler serves PDF signing and verification pages.
type Handler struct{ svc signer }

// NewHandler returns a Handler for the PDF signing service.
func NewHandler(svc signer) *Handler { return &Handler{svc: svc} }

type signForm struct {
	Password string `form:"password" binding:"required,max=256"`
}

type signatureView struct {
	Number          int
	Format          string
	SignerName      string
	Fingerprint     string
	SignedAt        string
	Valid           bool
	KeyMatches      bool
	CoversWholeFile bool
	CoveredByLater  bool
	Problem         string
}

type reportView struct {
	Status        pdfsign.Status
	StatusTitle   string
	StatusText    string
	FileSize      int64
	AppendedBytes int64
	Signatures    []signatureView
}

func makeReportView(rep *pdfsign.Report) reportView {
	v := reportView{Status: rep.Status, FileSize: rep.FileSize, AppendedBytes: rep.AppendedBytes}
	switch rep.Status {
	case pdfsign.StatusValid:
		signerName := "unknown signer"
		if len(rep.Signatures) > 0 && rep.Signatures[len(rep.Signatures)-1].SignerName != "" {
			signerName = rep.Signatures[len(rep.Signatures)-1].SignerName
		}
		v.StatusTitle = "Signature valid"
		v.StatusText = fmt.Sprintf("Signed by %s. Every signature matches its registered signing key, and the newest signature covers the whole file.", signerName)
	case pdfsign.StatusModified:
		v.StatusTitle, v.StatusText = "File changed after signing", "The signature is valid for an earlier version, but bytes were added afterward. Those bytes may change what a PDF viewer shows."
	case pdfsign.StatusInvalid:
		v.StatusTitle, v.StatusText = "Signature not valid", "At least one signature failed verification or could not be checked. See the details below."
	default:
		v.StatusTitle, v.StatusText = "Unsigned PDF", "This PDF does not contain a signature."
	}
	for i, sig := range rep.Signatures {
		row := signatureView{
			Number: i + 1, Format: string(sig.Format), SignerName: sig.SignerName,
			Fingerprint: sig.Fingerprint, Valid: sig.Valid, KeyMatches: sig.KeyMatches,
			CoversWholeFile: sig.CoversWholeFile, CoveredByLater: sig.CoveredByLater,
		}
		if !sig.SignedAt.IsZero() {
			row.SignedAt = sig.SignedAt.UTC().Format("2 Jan 2006, 15:04:05 UTC")
		}
		row.Problem = problemText(sig.Problem)
		v.Signatures = append(v.Signatures, row)
	}
	return v
}

func problemText(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, pdfsign.ErrBadSignature):
		return "The document was changed after signing, or the signature is forged."
	case errors.Is(err, pdfsign.ErrByteRange):
		return "The signature doesn't cover the document properly."
	case errors.Is(err, pdfsign.ErrMalformedSignature):
		return "The signature data is damaged."
	case errors.Is(err, pdfsign.ErrUnsupportedFormat):
		return "This signature format can't be verified by this app."
	case errors.Is(err, pdfsign.ErrUnknownSigner):
		return "The signer is unknown."
	case errors.Is(err, pdfsign.ErrKeyMismatch):
		return "This signature uses a key that doesn't match the signer's registered key."
	default:
		return "This signature could not be verified."
	}
}

// sign handles POST /files/:id/sign. The password is used only for this call.
func (h *Handler) sign(c *gin.Context) {
	user, ok := auth.CurrentUser(c)
	if !ok {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	id, err := bson.ObjectIDFromHex(c.Param("id"))
	if err != nil {
		renderError(c, user, http.StatusNotFound, msgNotFound)
		return
	}
	var form signForm
	if err := c.ShouldBind(&form); err != nil {
		renderError(c, user, http.StatusUnprocessableEntity, msgBadSignForm)
		return
	}
	_, err = h.svc.SignFile(c.Request.Context(), pdfsign.Identity{UserID: user.ID, Username: user.Username}, id, form.Password)
	form.Password = ""
	if err == nil {
		slog.Info("pdfsignui: signed file", "user_id", user.ID.Hex(), "file_id", id.Hex())
		c.Redirect(http.StatusSeeOther, "/files?signed=1")
		return
	}
	if c.Request.Context().Err() != nil || errors.Is(err, context.Canceled) {
		slog.Info("pdfsignui: signing request cancelled", "user_id", user.ID.Hex(), "file_id", id.Hex())
		c.AbortWithStatus(http.StatusRequestTimeout)
		return
	}
	status, message := signError(err)
	if status == http.StatusInternalServerError {
		slog.Error("pdfsignui: sign", "user_id", user.ID.Hex(), "file_id", id.Hex(), "error", err)
	}
	if errors.Is(err, pdfsign.ErrRateLimited) {
		var rateErr *pdfsign.RateLimitError
		if errors.As(err, &rateErr) {
			seconds := max(int(rateErr.RetryAfter.Round(time.Second).Seconds()), 1)
			c.Header("Retry-After", strconv.Itoa(seconds))
			message = fmt.Sprintf("Too many signing attempts. Try again in %d s.", seconds)
		}
	}
	renderError(c, user, status, message)
}

func signError(err error) (int, string) {
	switch {
	case errors.Is(err, files.ErrNotFound):
		return http.StatusNotFound, msgNotFound
	case errors.Is(err, keypair.ErrUnlock):
		return http.StatusUnprocessableEntity, msgWrongPass
	case errors.Is(err, pdfsign.ErrRateLimited):
		return http.StatusTooManyRequests, msgRateLimited
	case errors.Is(err, keypair.ErrNoKeys):
		return http.StatusConflict, msgNoKeys
	case errors.Is(err, pdfsign.ErrNotPDF):
		return http.StatusUnprocessableEntity, msgNotPDF
	case errors.Is(err, pdfsign.ErrEncrypted):
		return http.StatusUnprocessableEntity, msgEncrypted
	case errors.Is(err, pdfsign.ErrUnsupportedPDF):
		return http.StatusUnprocessableEntity, msgUnsupported
	case errors.Is(err, pdfsign.ErrTooLarge), errors.Is(err, files.ErrTooLarge):
		return http.StatusRequestEntityTooLarge, msgTooLarge
	case errors.Is(err, pdfsign.ErrExistingSignatureInvalid):
		return http.StatusConflict, msgBadExisting
	case errors.Is(err, pdfsign.ErrTooManySignatures):
		return http.StatusConflict, msgTooMany
	case errors.Is(err, crypto.ErrAuthentication), errors.Is(err, files.ErrCorrupt):
		return http.StatusUnprocessableEntity, msgIntegrity
	case errors.Is(err, files.ErrMIMENotAllowed):
		return http.StatusUnprocessableEntity, msgNotPDF
	default:
		return http.StatusInternalServerError, msgServer
	}
}

// verifyFile handles GET /files/:id/verify.
func (h *Handler) verifyFile(c *gin.Context) {
	user, ok := auth.CurrentUser(c)
	if !ok {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	id, err := bson.ObjectIDFromHex(c.Param("id"))
	if err != nil {
		renderError(c, user, http.StatusNotFound, msgNotFound)
		return
	}
	rep, err := h.svc.VerifyFile(c.Request.Context(), user.ID, id)
	if err != nil {
		status, message := verifyError(err)
		if status == http.StatusInternalServerError {
			slog.Error("pdfsignui: verify stored file", "user_id", user.ID.Hex(), "file_id", id.Hex(), "error", err)
		}
		renderError(c, user, status, message)
		return
	}
	view := makeReportView(rep)
	h.renderReport(c, user, http.StatusOK, &view, false, "")
}

// verifyPage displays the upload form. The upload is never persisted.
func (h *Handler) verifyPage(c *gin.Context) {
	user, ok := auth.CurrentUser(c)
	if !ok {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	h.renderReport(c, user, http.StatusOK, nil, true, "")
}

// verifyUpload handles a PDF upload without saving it.
func (h *Handler) verifyUpload(c *gin.Context) {
	user, ok := auth.CurrentUser(c)
	if !ok {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	mr, err := c.Request.MultipartReader()
	if err != nil {
		h.renderReport(c, user, http.StatusBadRequest, nil, true, msgBadUpload)
		return
	}
	part, err := mr.NextPart()
	if err != nil || part.FormName() != "file" || part.FileName() == "" {
		if part != nil {
			_ = part.Close()
		}
		h.renderReport(c, user, http.StatusBadRequest, nil, true, msgBadUpload)
		return
	}
	defer part.Close()
	rep, err := h.svc.VerifyUpload(c.Request.Context(), io.LimitReader(part, pdfsign.MaxSize+1))
	if err != nil {
		status, message := verifyError(err)
		if status == http.StatusInternalServerError {
			slog.Error("pdfsignui: verify upload", "user_id", user.ID.Hex(), "error", err)
		}
		h.renderReport(c, user, status, nil, true, message)
		return
	}
	view := makeReportView(rep)
	h.renderReport(c, user, http.StatusOK, &view, true, "")
}

func verifyError(err error) (int, string) {
	var maxBytesErr *http.MaxBytesError
	switch {
	case errors.As(err, &maxBytesErr):
		return http.StatusRequestEntityTooLarge, msgTooLarge
	case errors.Is(err, files.ErrNotFound):
		return http.StatusNotFound, msgNotFound
	case errors.Is(err, pdfsign.ErrNotPDF):
		return http.StatusUnprocessableEntity, msgNotPDF
	case errors.Is(err, pdfsign.ErrEncrypted):
		return http.StatusUnprocessableEntity, msgEncrypted
	case errors.Is(err, pdfsign.ErrTooManySignatures):
		return http.StatusUnprocessableEntity, msgTooMany
	case errors.Is(err, pdfsign.ErrTooLarge):
		return http.StatusRequestEntityTooLarge, msgTooLarge
	case errors.Is(err, crypto.ErrAuthentication), errors.Is(err, files.ErrCorrupt):
		return http.StatusUnprocessableEntity, msgIntegrity
	default:
		return http.StatusInternalServerError, msgServer
	}
}

func (h *Handler) renderReport(c *gin.Context, user *auth.User, status int, report *reportView, upload bool, errMsg string) {
	c.HTML(status, "pdfverify.html", gin.H{
		"Title": "Verify PDF signatures", "User": user, "Report": report,
		"Upload": upload, "Error": errMsg,
	})
}

func renderError(c *gin.Context, user *auth.User, status int, message string) {
	c.HTML(status, "error.html", gin.H{"Title": "PDF signing", "User": user, "Status": status, "Message": message})
}
