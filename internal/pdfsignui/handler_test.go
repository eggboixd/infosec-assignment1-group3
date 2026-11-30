package pdfsignui

import (
	"bytes"
	"context"
	"errors"
	"html"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/eggboixd/infosec-assignment1-group3/internal/auth"
	"github.com/eggboixd/infosec-assignment1-group3/internal/files"
	"github.com/eggboixd/infosec-assignment1-group3/internal/keypair"
	"github.com/eggboixd/infosec-assignment1-group3/internal/pdfsign"
	"github.com/eggboixd/infosec-assignment1-group3/internal/web"
)

var uiTestUser = &auth.User{ID: bson.NewObjectID(), Username: "alice"}
var uiTestFileID = bson.NewObjectID()

type fakeSigner struct {
	signFn   func(context.Context, pdfsign.Identity, bson.ObjectID, string) (*files.FileRecord, error)
	verifyFn func(context.Context, bson.ObjectID, bson.ObjectID) (*pdfsign.Report, error)
	uploadFn func(context.Context, io.Reader) (*pdfsign.Report, error)
}

func (f fakeSigner) SignFile(ctx context.Context, who pdfsign.Identity, id bson.ObjectID, password string) (*files.FileRecord, error) {
	return f.signFn(ctx, who, id, password)
}

func (f fakeSigner) VerifyFile(ctx context.Context, ownerID, id bson.ObjectID) (*pdfsign.Report, error) {
	return f.verifyFn(ctx, ownerID, id)
}

func (f fakeSigner) VerifyUpload(ctx context.Context, r io.Reader) (*pdfsign.Report, error) {
	return f.uploadFn(ctx, r)
}

func testEngine(t *testing.T, svc signer) *gin.Engine {
	return testEngineWithMaxBody(t, svc, 2<<20)
}

func testEngineWithMaxBody(t *testing.T, svc signer, maxBody int64) *gin.Engine {
	t.Helper()
	engine, err := web.NewEngine(web.Options{
		Mode:         gin.TestMode,
		MaxBodyBytes: maxBody,
		BodyLimits:   map[string]int64{"/pdf/verify": pdfsign.MaxSize + (1 << 20)},
		Features:     []web.RouteRegistrar{NewHandler(svc)},
		RequireAuth:  func(c *gin.Context) { auth.SetCurrentUser(c, uiTestUser) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func perform(engine http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

func signedReport(status pdfsign.Status) *pdfsign.Report {
	return &pdfsign.Report{
		Status: status, FileSize: 2048, AppendedBytes: 17,
		Signatures: []pdfsign.SignatureResult{{
			Index: 0, Format: pdfsign.FormatInApp, SignerName: "alice",
			Fingerprint: "1a2b 3c4d", KeyMatches: true, Valid: true,
			SignedAt: time.Date(2026, 11, 28, 1, 2, 3, 0, time.UTC), CoversWholeFile: status == pdfsign.StatusValid,
		}},
	}
}

func TestSignFileUsesLoggedInIdentityAndRedirects(t *testing.T) {
	var gotIdentity pdfsign.Identity
	var gotID bson.ObjectID
	var gotPassword string
	engine := testEngine(t, fakeSigner{
		signFn: func(_ context.Context, identity pdfsign.Identity, id bson.ObjectID, password string) (*files.FileRecord, error) {
			gotIdentity, gotID, gotPassword = identity, id, password
			return &files.FileRecord{ID: bson.NewObjectID()}, nil
		},
	})
	form := url.Values{"password": {"correct horse battery"}}
	req := httptest.NewRequest(http.MethodPost, "/files/"+uiTestFileID.Hex()+"/sign", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := perform(engine, req)

	if res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/files?signed=1" {
		t.Fatalf("sign response = %d, Location %q; want 303 to /files?signed=1", res.Code, res.Header().Get("Location"))
	}
	if gotIdentity.UserID != uiTestUser.ID || gotIdentity.Username != uiTestUser.Username || gotID != uiTestFileID || gotPassword != "correct horse battery" {
		t.Fatalf("SignFile args = identity %+v, file %s, password %q", gotIdentity, gotID.Hex(), gotPassword)
	}
}

func TestSignFileWrongPasswordIsGenericAndDoesNotEchoPassword(t *testing.T) {
	const password = "not-the-right-password"
	engine := testEngine(t, fakeSigner{
		signFn: func(context.Context, pdfsign.Identity, bson.ObjectID, string) (*files.FileRecord, error) {
			return nil, errors.Join(errors.New("unlock failed"), keypair.ErrUnlock)
		},
	})
	form := url.Values{"password": {password}}
	req := httptest.NewRequest(http.MethodPost, "/files/"+uiTestFileID.Hex()+"/sign", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := perform(engine, req)
	if res.Code != http.StatusUnprocessableEntity || !strings.Contains(res.Body.String(), "Wrong password.") {
		t.Fatalf("wrong password response = %d, %s", res.Code, res.Body.String())
	}
	if strings.Contains(res.Body.String(), password) {
		t.Fatal("response echoed the submitted password")
	}
}

func TestVerifyStoredFileShowsStatusAndFingerprint(t *testing.T) {
	engine := testEngine(t, fakeSigner{
		verifyFn: func(_ context.Context, ownerID, id bson.ObjectID) (*pdfsign.Report, error) {
			if ownerID != uiTestUser.ID || id != uiTestFileID {
				t.Fatalf("VerifyFile args = %s, %s", ownerID.Hex(), id.Hex())
			}
			return signedReport(pdfsign.StatusValid), nil
		},
	})
	res := perform(engine, httptest.NewRequest(http.MethodGet, "/files/"+uiTestFileID.Hex()+"/verify", nil))
	for _, want := range []string{"Signature valid", "Signed by alice.", "Fingerprint (SHA-256)", "1a2b 3c4d", "Claimed signing time", "Registered key matches: yes"} {
		if !strings.Contains(res.Body.String(), want) {
			t.Errorf("verification page missing %q", want)
		}
	}
	if res.Code != http.StatusOK {
		t.Fatalf("verify response = %d", res.Code)
	}
}

func TestModifiedReportUsesWarningStyle(t *testing.T) {
	engine := testEngine(t, fakeSigner{
		verifyFn: func(context.Context, bson.ObjectID, bson.ObjectID) (*pdfsign.Report, error) {
			return signedReport(pdfsign.StatusModified), nil
		},
	})
	res := perform(engine, httptest.NewRequest(http.MethodGet, "/files/"+uiTestFileID.Hex()+"/verify", nil))
	body := res.Body.String()
	if !strings.Contains(body, `class="pdf-verdict pdf-verdict--modified"`) || !strings.Contains(body, "Bytes added after the newest signature") {
		t.Fatalf("modified report missing warning state: %s", body)
	}
	if strings.Contains(body, `pdf-verdict--valid`) {
		t.Fatal("modified report used the valid/green style")
	}
}

func TestVerifyUploadPassesPDFReaderWithoutStoringIt(t *testing.T) {
	pdf := []byte("fake-pdf-content")
	var got []byte
	engine := testEngine(t, fakeSigner{
		uploadFn: func(_ context.Context, r io.Reader) (*pdfsign.Report, error) {
			var err error
			got, err = io.ReadAll(r)
			return signedReport(pdfsign.StatusUnsigned), err
		},
	})
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "sample.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(pdf); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/pdf/verify", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	res := perform(engine, req)
	if res.Code != http.StatusOK || !bytes.Equal(got, pdf) || !strings.Contains(res.Body.String(), "Unsigned PDF") {
		t.Fatalf("upload verification = %d, bytes %q, body %s", res.Code, got, res.Body.String())
	}
}

func TestVerifyUploadAcceptsPDFLargerThanFormLimit(t *testing.T) {
	pdf := bytes.Repeat([]byte("p"), 100<<10)
	var gotSize int
	engine := testEngine(t, fakeSigner{
		uploadFn: func(_ context.Context, r io.Reader) (*pdfsign.Report, error) {
			data, err := io.ReadAll(r)
			gotSize = len(data)
			return signedReport(pdfsign.StatusUnsigned), err
		},
	})
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "sample.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(pdf); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/pdf/verify", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := perform(engine, request)
	if response.Code != http.StatusOK || gotSize != len(pdf) {
		t.Fatalf("upload response = %d, reader got %d bytes; want 200 and %d bytes", response.Code, gotSize, len(pdf))
	}
}

func TestVerifyErrorMapsMaxBytesError(t *testing.T) {
	status, message := verifyError(&http.MaxBytesError{Limit: 64 << 10})
	if status != http.StatusRequestEntityTooLarge || message != msgTooLarge {
		t.Fatalf("verifyError(MaxBytesError) = %d, %q; want 413, %q", status, message, msgTooLarge)
	}
}

func TestVerifyErrorMapsTooManySignatures(t *testing.T) {
	status, message := verifyError(errors.Join(errors.New("verify failed"), pdfsign.ErrTooManySignatures))
	if status != http.StatusUnprocessableEntity || message != msgTooMany {
		t.Fatalf("verifyError(ErrTooManySignatures) = %d, %q; want 422, %q", status, message, msgTooMany)
	}
}

func TestSignFileRateLimitSetsRetryAfter(t *testing.T) {
	engine := testEngine(t, fakeSigner{
		signFn: func(context.Context, pdfsign.Identity, bson.ObjectID, string) (*files.FileRecord, error) {
			return nil, &pdfsign.RateLimitError{RetryAfter: time.Minute}
		},
	})
	request := signRequest(uiTestFileID.Hex())
	response := perform(engine, request)
	body := html.UnescapeString(response.Body.String())
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "60" || !strings.Contains(body, "Try again in 60 s.") {
		t.Fatalf("rate limited sign = %d, Retry-After %q, body %q; want 429, 60 and a matching wait message", response.Code, response.Header().Get("Retry-After"), body)
	}
}

func TestSignFileCancellationReturnsRequestTimeout(t *testing.T) {
	engine := testEngine(t, fakeSigner{
		signFn: func(context.Context, pdfsign.Identity, bson.ObjectID, string) (*files.FileRecord, error) {
			return nil, context.Canceled
		},
	})
	response := perform(engine, signRequest(uiTestFileID.Hex()))
	if response.Code != http.StatusRequestTimeout {
		t.Fatalf("cancelled sign status = %d, want 408", response.Code)
	}
}

func TestVerifyStoredFileMapsMissingAndMalformedIDs(t *testing.T) {
	calls := 0
	engine := testEngine(t, fakeSigner{
		verifyFn: func(_ context.Context, ownerID, fileID bson.ObjectID) (*pdfsign.Report, error) {
			calls++
			if ownerID != uiTestUser.ID || fileID != uiTestFileID {
				t.Fatalf("VerifyFile args = owner %s, file %s", ownerID.Hex(), fileID.Hex())
			}
			return nil, files.ErrNotFound
		},
	})
	missing := perform(engine, httptest.NewRequest(http.MethodGet, "/files/"+uiTestFileID.Hex()+"/verify", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing file verify = %d, want 404: %s", missing.Code, missing.Body.String())
	}
	malformed := perform(engine, httptest.NewRequest(http.MethodGet, "/files/not-an-object-id/verify", nil))
	if malformed.Code != http.StatusNotFound {
		t.Fatalf("malformed ID verify = %d, want 404: %s", malformed.Code, malformed.Body.String())
	}
	if calls != 1 {
		t.Fatalf("VerifyFile called %d times, want only for the well-formed ID", calls)
	}
}

func TestSignFileMapsExpectedServiceErrors(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		status  int
		message string
	}{
		{"no keys", keypair.ErrNoKeys, http.StatusConflict, msgNoKeys},
		{"encrypted PDF", pdfsign.ErrEncrypted, http.StatusUnprocessableEntity, msgEncrypted},
		{"invalid existing signature", pdfsign.ErrExistingSignatureInvalid, http.StatusConflict, msgBadExisting},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := testEngine(t, fakeSigner{
				signFn: func(context.Context, pdfsign.Identity, bson.ObjectID, string) (*files.FileRecord, error) {
					return nil, tt.err
				},
			})
			response := perform(engine, signRequest(uiTestFileID.Hex()))
			if response.Code != tt.status || !strings.Contains(html.UnescapeString(response.Body.String()), tt.message) {
				t.Fatalf("sign error response = %d, want %d with %q: %s", response.Code, tt.status, tt.message, response.Body.String())
			}
		})
	}
}

func TestInvalidVerificationReportUsesAlertRole(t *testing.T) {
	engine := testEngine(t, fakeSigner{
		verifyFn: func(context.Context, bson.ObjectID, bson.ObjectID) (*pdfsign.Report, error) {
			return signedReport(pdfsign.StatusInvalid), nil
		},
	})
	response := perform(engine, httptest.NewRequest(http.MethodGet, "/files/"+uiTestFileID.Hex()+"/verify", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `class="pdf-verdict pdf-verdict--invalid" role="alert"`) {
		t.Fatalf("invalid report did not render as an alert: %d %s", response.Code, response.Body.String())
	}
}

func TestVerifyUploadRejectsInvalidMultipartInputs(t *testing.T) {
	engine := testEngine(t, fakeSigner{})
	plain := httptest.NewRequest(http.MethodPost, "/pdf/verify", strings.NewReader("not multipart"))
	plain.Header.Set("Content-Type", "text/plain")
	response := perform(engine, plain)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), msgBadUpload) {
		t.Fatalf("non-multipart upload = %d, want friendly 400: %s", response.Code, response.Body.String())
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("other", "not a file"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/pdf/verify", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response = perform(engine, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), msgBadUpload) {
		t.Fatalf("first multipart part not named file = %d, want friendly 400: %s", response.Code, response.Body.String())
	}
}

func TestVerifyUploadAcceptsNearMaximumPDFSize(t *testing.T) {
	const size = pdfsign.MaxSize - (1 << 20)
	pdf := bytes.Repeat([]byte("p"), size)
	var gotSize int64
	engine := testEngineWithMaxBody(t, fakeSigner{
		uploadFn: func(_ context.Context, r io.Reader) (*pdfsign.Report, error) {
			var err error
			gotSize, err = io.Copy(io.Discard, r)
			return signedReport(pdfsign.StatusUnsigned), err
		},
	}, pdfsign.MaxSize+(1<<20))
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "near-limit.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(pdf); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/pdf/verify", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := perform(engine, request)
	if response.Code != http.StatusOK || gotSize != int64(size) {
		t.Fatalf("near-limit upload = %d, VerifyUpload read %d bytes; want 200 and %d", response.Code, gotSize, size)
	}
}

func signRequest(id string) *http.Request {
	form := url.Values{"password": {"test-password"}}
	request := httptest.NewRequest(http.MethodPost, "/files/"+id+"/sign", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return request
}
