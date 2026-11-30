// Command server runs the encrypted file-storage web application.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/eggboixd/infosec-assignment1-group3/internal/applications"
	"github.com/eggboixd/infosec-assignment1-group3/internal/auth"
	"github.com/eggboixd/infosec-assignment1-group3/internal/benchmark"
	"github.com/eggboixd/infosec-assignment1-group3/internal/config"
	"github.com/eggboixd/infosec-assignment1-group3/internal/crypto"
	"github.com/eggboixd/infosec-assignment1-group3/internal/files"
	"github.com/eggboixd/infosec-assignment1-group3/internal/keypair"
	"github.com/eggboixd/infosec-assignment1-group3/internal/pdfsign"
	"github.com/eggboixd/infosec-assignment1-group3/internal/pdfsignui"
	"github.com/eggboixd/infosec-assignment1-group3/internal/platform/minio"
	"github.com/eggboixd/infosec-assignment1-group3/internal/platform/mongodb"
	"github.com/eggboixd/infosec-assignment1-group3/internal/profile"
	"github.com/eggboixd/infosec-assignment1-group3/internal/sharekey"
	"github.com/eggboixd/infosec-assignment1-group3/internal/sharing"
	"github.com/eggboixd/infosec-assignment1-group3/internal/web"
)

// startupTimeout bounds connecting to and preparing MongoDB and MinIO.
const startupTimeout = 30 * time.Second

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	if err := run(); err != nil {
		slog.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	// Cancelled on SIGINT or SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startCtx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()

	mongo, err := mongodb.Connect(startCtx, cfg.MongoURI, cfg.MongoDatabase)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := mongo.Close(closeCtx); err != nil {
			slog.Error("close mongodb", "error", err)
		}
	}()
	if err := mongodb.EnsureIndexes(startCtx, mongo.Database()); err != nil {
		return err
	}

	objects, err := minio.New(minio.Config{
		Endpoint:  cfg.MinIOEndpoint,
		AccessKey: cfg.MinIOAccessKey,
		SecretKey: cfg.MinIOSecretKey,
		UseSSL:    cfg.MinIOUseSSL,
		Bucket:    cfg.MinIOBucket,
	})
	if err != nil {
		return err
	}
	defer objects.Close()
	if err := objects.EnsureBucket(startCtx); err != nil {
		return err
	}

	enc, err := crypto.NewEnvelope(cfg.MasterKey)
	if err != nil {
		return err
	}

	// The NIK blind-index key is an HKDF subkey of the master key: it is
	// never stored, and the "nik-blind-index" label makes it unrelated to
	// every other key derived from the same master key.
	nikBlindKey, err := crypto.DeriveKey(cfg.MasterKey, "nik-blind-index")
	if err != nil {
		return err
	}

	// Same construction for the application blind index (D38).
	applicationIndexKey, err := crypto.DeriveKey(cfg.MasterKey, "application-blind-index")
	if err != nil {
		return err
	}

	// Authenticates users' public keys (D42). It can't unlock private keys:
	// those are encrypted under a key derived from each user's password.
	keypairMACKey, err := crypto.DeriveKey(cfg.MasterKey, "keypair-public-mac")
	if err != nil {
		return err
	}

	db := mongo.Database()
	benchStore := benchmark.NewStore(db.Collection(mongodb.BenchmarksCollection))

	keySvc, err := keypair.NewService(keypair.NewStore(db.Collection(mongodb.KeypairsCollection)), keypairMACKey)
	if err != nil {
		return err
	}

	users := auth.NewStore(db.Collection(mongodb.UsersCollection))
	authSvc := auth.NewService(users)
	sessions := auth.NewSessionManager(auth.NewSessionStore(db.Collection(mongodb.SessionsCollection)), cfg.SessionSecret, cfg.CookieSecure)
	profileSvc := profile.NewService(profile.NewStore(db.Collection(mongodb.ProfilesCollection)), enc, nikBlindKey, benchStore)
	filesSvc := files.NewService(files.NewStore(db.Collection(mongodb.FilesCollection)), objects, enc, benchStore)
	shareKeySvc, err := sharekey.NewService(sharekey.NewStore(db.Collection(mongodb.ShareKeysCollection)), keySvc,
		profile.NewStore(db.Collection(mongodb.ProfilesCollection)), files.NewStore(db.Collection(mongodb.FilesCollection)), objects, cfg.MasterKey)
	if err != nil {
		return err
	}
	shareSvc := sharing.NewService(sharing.NewStore(db.Collection(mongodb.ShareRequestsCollection)), users, keySvc, shareKeySvc)
	applicationsSvc := applications.NewService(applications.NewStore(db.Collection(mongodb.ApplicationsCollection)), profileSvc, filesSvc, enc, applicationIndexKey)
	pdfSignSvc := pdfsign.NewService(filesSvc, keySvc)

	engine, err := web.NewEngine(web.Options{
		Mode:         cfg.GinMode,
		MaxBodyBytes: cfg.MaxBodyBytes,
		BodyLimits:   map[string]int64{"/pdf/verify": pdfsign.MaxSize + (1 << 20)},
		HealthChecks: []web.HealthCheck{
			{Name: "mongodb", Pinger: mongo},
			{Name: "minio", Pinger: objects},
		},
		Session: auth.LoadSession(sessions),
		Features: []web.RouteRegistrar{
			applications.NewHandler(applicationsSvc),
			auth.NewHandler(authSvc, sessions).WithKeys(keySvc),
			profile.NewHandler(profileSvc).WithKeys(keySvc),
			keypair.NewHandler(keySvc),
			sharing.NewHandler(shareSvc),
			sharekey.NewHandler(shareKeySvc, shareSvc),
			files.NewHandler(filesSvc),
			pdfsignui.NewHandler(pdfSignSvc),
			benchmark.NewHandler(benchStore),
		},
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           engine,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No ReadTimeout or WriteTimeout: large video uploads and downloads
		// are streamed and can legitimately take minutes.
	}

	serveErr := make(chan error, 1)
	go func() {
		slog.Info("server listening", "addr", cfg.HTTPAddr)
		serveErr <- srv.ListenAndServe()
	}()

	select {
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
	}

	slog.Info("shutting down", "timeout", cfg.ShutdownTimeout.String())
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancelShutdown()
	// Shutdown stops accepting connections and waits for in-flight requests.
	// The deferred calls above then close the MinIO and MongoDB clients.
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	slog.Info("server stopped cleanly")
	return nil
}
