// Command wgroster is a self-service WireGuard configuration portal with an
// LDAP login, admin-managed endpoints and a live status dashboard.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wgroster/wgroster/internal/config"
	"github.com/wgroster/wgroster/internal/geoip"
	"github.com/wgroster/wgroster/internal/ipam"
	"github.com/wgroster/wgroster/internal/ldap"
	"github.com/wgroster/wgroster/internal/psk"
	"github.com/wgroster/wgroster/internal/store"
	"github.com/wgroster/wgroster/internal/web"
	"golang.org/x/crypto/bcrypt"
)

// version is the build version, injected at release time via -ldflags
// "-X main.version=...". It stays "dev" for local and untagged builds.
var version = "dev"

func main() {
	configPath := flag.String("config", "config.yaml", "path to the YAML configuration file")
	hashPassword := flag.Bool("hash-password", false, "read a password from stdin and print its bcrypt hash, then exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	backupPath := flag.String("backup", "", "write a consistent copy of the database to this new file, then exit (safe while the portal is running)")
	oidcUnbind := flag.String("oidc-unbind", "", "forget the single sign-on identity bound to this login, so its next SSO sign-in binds afresh, then exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	if *hashPassword {
		hashPasswordFromStdin()
		return
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	if *backupPath != "" {
		backupDatabase(cfg.Database, *backupPath)
		return
	}
	if *oidcUnbind != "" {
		unbindOIDC(cfg.Database, *oidcUnbind)
		return
	}

	pool, err := ipam.New(cfg.VPNCIDR...)
	if err != nil {
		log.Fatalf("ipam: %v", err)
	}

	st, err := store.Open(cfg.Database)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()
	if err := setupPSK(cfg, st); err != nil {
		log.Fatalf("psk: %v", err)
	}

	geo, err := geoip.New(cfg.GeoIPCityDB, cfg.GeoIPASNDB)
	if err != nil {
		log.Fatalf("geoip: %v", err)
	}
	defer geo.Close()

	srv, err := web.New(cfg, st, ldap.New(cfg.LDAP), pool, geo, version)
	if err != nil {
		log.Fatalf("web: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Run the server until a termination signal arrives, then shut down cleanly
	// so in-flight requests finish and the SQLite database is closed properly.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Background health-alert evaluation (no-op unless a webhook is configured).
	go srv.RunAlerts(ctx)
	// Expire stale pending machines (no-op unless pending_expiry_days is set).
	go srv.RunMaintenance(ctx)
	// Purge expired server-side sessions hourly.
	go srv.RunSessionGC(ctx)
	// Hold live sessions against the directory every 15 minutes: revoke those of
	// departed users, follow admin group changes (no-op without LDAP).
	go srv.RunSessionRecheck(ctx)

	go func() {
		log.Printf("wgroster %s listening on %s (vpn pool %s)", version, cfg.Listen, pool.CIDR())
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-ctx.Done()
	log.Print("shutting down…")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("graceful shutdown failed: %v", err)
	}
}

// setupPSK hands the preshared-key encryption key to the store and checks it
// against what the database holds. Starting without the key (or with the wrong
// one) while keys are stored would serve every migrated link without its key
// on one side or both, which breaks those tunnels: refuse to start instead.
func setupPSK(cfg *config.Config, st *store.Store) error {
	if cfg.PSKKeyBytes != nil {
		c, err := psk.NewCipher(cfg.PSKKeyBytes)
		if err != nil {
			return err
		}
		st.SetPSKCipher(c)
	}
	if cfg.PSKKeyPreviousBytes != nil {
		prev, err := psk.NewCipher(cfg.PSKKeyPreviousBytes)
		if err != nil {
			return err
		}
		n, err := st.ReencryptPSKs(prev)
		if err != nil {
			return fmt.Errorf("re-encrypt with the new psk_key: %w", err)
		}
		log.Printf("psk_key rotation: %d preshared key(s) re-encrypted with the new psk_key; remove psk_key_previous", n)
	}
	n, err := st.VerifyPSKs()
	if err != nil {
		return fmt.Errorf("%w; check psk_key / WG_PSK_KEY", err)
	}
	if cfg.PSKKeyBytes != nil {
		log.Printf("preshared keys enabled (%d stored)", n)
	}
	return nil
}

// backupDatabase copies the database at dbPath to dest and exits on failure.
// It needs no sqlite3 binary, so it also works inside the distroless image.
func backupDatabase(dbPath, dest string) {
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()
	if err := st.Backup(dest); err != nil {
		log.Fatalf("%v", err)
	}
	log.Printf("database backed up to %s", dest)
}

// unbindOIDC forgets the single sign-on identity bound to login: the way out
// when a user's account was recreated at the provider (new subject) and the
// portal refuses their sign-in.
func unbindOIDC(dbPath, login string) {
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()
	found, err := st.UnbindOIDCIdentity(ldap.FoldLogin(login))
	if err != nil {
		log.Fatalf("%v", err)
	}
	if !found {
		log.Printf("no single sign-on identity is bound to %q", login)
		return
	}
	if err := st.AddAudit("system", "oidc.identity_unbound", login); err != nil {
		log.Printf("audit: %v", err)
	}
	log.Printf("single sign-on identity of %q forgotten; its next sign-in binds afresh", login)
}

// hashPasswordFromStdin reads a single line from stdin and prints its bcrypt
// hash, suitable for local_admin.password_hash in the configuration.
func hashPasswordFromStdin() {
	fmt.Fprint(os.Stderr, "Password: ")
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		log.Fatal("no password provided")
	}
	password := strings.TrimRight(scanner.Text(), "\r\n")
	if password == "" {
		log.Fatal("empty password")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		log.Fatalf("hash: %v", err)
	}
	fmt.Println(string(hash))
}
