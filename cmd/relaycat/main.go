// Command relaycat is the single-binary RelayCat manager: CLI, local Vault,
// embedded Dashboard and forced-command SSH orchestration.
package main

import (
	"compress/gzip"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"relaycat/internal/artifacts"
	"relaycat/internal/audit"
	"relaycat/internal/backup"
	"relaycat/internal/bootstrap"
	"relaycat/internal/database"
	"relaycat/internal/provision"
	"relaycat/internal/remote"
	"relaycat/internal/server"
	"relaycat/internal/singbox"
	"relaycat/internal/ssh"
	"relaycat/internal/store"
	"relaycat/internal/tasks"
	"relaycat/internal/vault"
)

var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func defaultDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".relaycat"
	}
	return filepath.Join(home, ".relaycat")
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func usage() {
	fmt.Fprintf(os.Stderr, `RelayCat — local-first proxy server manager

Usage:
  relaycat serve   [--listen 127.0.0.1:8787] [--data-dir DIR]
  relaycat version
  relaycat doctor  [--data-dir DIR]
  relaycat backup  [--data-dir DIR] [--out FILE] [--force]
  relaycat restore [--data-dir DIR] --in FILE [--force]
  relaycat export  [--data-dir DIR] --device NAME_OR_ID [--format mihomo|surge|sip002|shadowrocket]
                   [--servers ID,ID] [--existing ID_OR_NAME,...] [--out FILE] [--force]
                   [--transit-name NAME] [--transit-mode include_all|selected]
                   [--transit-landing ID,ID] [--transit-entry ID,ID | --entry landing=entry]
                   [--output-override] [--override-group Proxies]

Run "relaycat <command> -h" for command flags.
`)
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	var err error
	switch args[0] {
	case "serve":
		err = cmdServe(args[1:])
	case "version":
		err = cmdVersion(args[1:])
	case "doctor":
		err = cmdDoctor(args[1:])
	case "backup":
		err = cmdBackup(args[1:])
	case "restore":
		err = cmdRestore(args[1:])
	case "export":
		err = cmdExport(args[1:])
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		usage()
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "relaycat:", err)
		return 1
	}
	return 0
}

func cmdVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Printf("relaycat %s (commit %s, built %s)\n", version, commit, date)
	fmt.Printf("pinned sing-box: %s\n", singbox.PinnedVersion)
	fmt.Printf("go: %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return nil
}

func validateLoopbackListen(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid listen port %q", portStr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on %q: RelayCat Dashboard only binds loopback (127.0.0.1, ::1 or localhost)", addr)
	}
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8787", "loopback listen address (127.0.0.1, ::1 or localhost only)")
	dataDirFlag := fs.String("data-dir", "", "data directory (default ~/.relaycat)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("serve takes no positional arguments")
	}
	if err := validateLoopbackListen(*listen); err != nil {
		return err
	}
	dataDir := *dataDirFlag
	if dataDir == "" {
		dataDir = defaultDataDir()
	}
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absData, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	if err := os.Chmod(absData, 0o700); err != nil {
		return fmt.Errorf("secure data directory permissions: %w", err)
	}
	dirLock, err := lockDataDir(absData)
	if err != nil {
		return err
	}
	defer dirLock.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dbPath := filepath.Join(absData, "relaycat.db")
	db, err := database.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Migrate(ctx); err != nil {
		return fmt.Errorf("database migration: %w", err)
	}
	v, err := vault.NewManager(ctx, db)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	st := store.New(db, v)
	auditLog := audit.New(db)
	taskMgr := tasks.NewManager(st, auditLog, 2)
	prov := &provision.Service{
		Store: st, Remote: &remote.Caller{Store: st}, Audit: auditLog,
		Artifacts: func(arch string) (bootstrap.Artifacts, error) {
			a, err := artifacts.Get(arch)
			if err != nil {
				return bootstrap.Artifacts{}, err
			}
			return bootstrap.Artifacts{RemoteGzip: a.RemoteGzip, HelperGzip: a.HelperGzip}, nil
		},
	}

	// Bind before constructing the allowlist so the exact port is known.
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *listen, err)
	}
	defer ln.Close()
	actualPort := ln.Addr().(*net.TCPAddr).Port
	host, _, _ := net.SplitHostPort(*listen)
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	allowedHosts := server.LoopbackAllowedHosts(host, actualPort)
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	httpSrv, err := server.New(server.Deps{
		Vault: v, Store: st, Audit: auditLog, Tasks: taskMgr, Provision: prov,
		AllowedHosts: allowedHosts, AppVersion: version, Logger: logger,
	})
	if err != nil {
		return err
	}
	if err := httpSrv.RegisterTaskRunners(); err != nil {
		return err
	}
	taskMgr.Start()
	defer taskMgr.Stop()
	httpSrv.StartBackground(ctx)

	httpServer := &http.Server{
		Handler:           httpSrv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      65 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	displayHost := host
	if strings.Contains(displayHost, ":") {
		displayHost = "[" + displayHost + "]"
	}
	url := fmt.Sprintf("http://%s:%d/", displayHost, actualPort)
	fmt.Printf("RelayCat %s is running at %s (Vault locked until unlocked in the Dashboard)\n", version, url)
	fmt.Printf("Data directory: %s\n", absData)
	fmt.Println("Press Ctrl+C to stop.")

	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.Serve(ln) }()
	select {
	case <-ctx.Done():
		fmt.Fprintln(os.Stderr, "shutting down RelayCat…")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		v.Lock()
		return nil
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	dataDirFlag := fs.String("data-dir", "", "data directory (default ~/.relaycat)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dataDir := *dataDirFlag
	if dataDir == "" {
		dataDir = defaultDataDir()
	}
	absData, _ := filepath.Abs(dataDir)
	problems := 0
	report := func(ok bool, label, detail string) {
		mark := "OK"
		if !ok {
			mark = "WARN"
			problems++
		}
		fmt.Printf("[%s] %s: %s\n", mark, label, detail)
	}
	fmt.Printf("RelayCat doctor — %s (%s/%s, commit %s)\n", version, runtime.GOOS, runtime.GOARCH, commit)
	fmt.Printf("Pinned sing-box: %s\n", singbox.PinnedVersion)
	// Embedded artifacts.
	for _, arch := range []string{"amd64", "arm64"} {
		a, err := artifacts.Get(arch)
		if err != nil {
			report(false, "artifacts/"+arch, err.Error())
			continue
		}
		bad := false
		for _, gz := range [][]byte{a.HelperGzip, a.RemoteGzip} {
			zr, err := gzip.NewReader(strings.NewReader(string(gz)))
			if err != nil {
				bad = true
				break
			}
			_, err = io.Copy(io.Discard, zr)
			_ = zr.Close()
			if err != nil {
				bad = true
				break
			}
		}
		if bad {
			report(false, "artifacts/"+arch, "embedded helper/remote gzip is corrupted")
		} else {
			report(true, "artifacts/"+arch, fmt.Sprintf("helper=%dB remote=%dB embedded", len(a.HelperGzip), len(a.RemoteGzip)))
		}
	}
	// SSH Agent.
	if auth, cleanup, err := sshmgr.AgentAuth(); err != nil {
		report(false, "ssh-agent", err.Error()+"（仅首次服务器探测/引导需要；日常管理使用 per-server 密钥）")
	} else {
		cleanup()
		_ = auth
		report(true, "ssh-agent", "system SSH Agent is reachable and has signing keys (private keys are never exported)")
	}
	// Data directory + database.
	info, err := os.Stat(absData)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Printf("[INFO] data-dir: %s does not exist yet (run 'relaycat serve' to initialize)\n", absData)
		return nil
	}
	if err != nil {
		report(false, "data-dir", err.Error())
		return fmt.Errorf("doctor found %d problem(s)", problems)
	}
	if info.Mode().Perm()&0o077 != 0 {
		report(false, "data-dir permissions", fmt.Sprintf("%s is %o (should be 0700)", absData, info.Mode().Perm()))
	} else {
		report(true, "data-dir permissions", fmt.Sprintf("%s (%o)", absData, info.Mode().Perm()))
	}
	dbPath := filepath.Join(absData, "relaycat.db")
	dbi, err := os.Stat(dbPath)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Printf("[INFO] database: %s does not exist yet\n", dbPath)
		return nil
	}
	if err != nil {
		report(false, "database", err.Error())
		return fmt.Errorf("doctor found %d problem(s)", problems)
	}
	if dbi.Mode().Perm()&0o077 != 0 {
		report(false, "database permissions", fmt.Sprintf("%s is %o (should be 0600)", dbPath, dbi.Mode().Perm()))
	} else {
		report(true, "database permissions", "0600")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := database.Open(ctx, dbPath)
	if err != nil {
		report(false, "database open", err.Error())
		return fmt.Errorf("doctor found %d problem(s)", problems)
	}
	defer db.Close()
	cur, err := db.CurrentVersion(ctx)
	if err != nil {
		report(false, "schema", err.Error())
	} else if cur > database.LatestSchemaVersion() {
		report(false, "schema", fmt.Sprintf("database version %d is newer than supported %d", cur, database.LatestSchemaVersion()))
	} else if cur < database.LatestSchemaVersion() {
		report(false, "schema", fmt.Sprintf("database at v%d; migration to v%d will run on next serve", cur, database.LatestSchemaVersion()))
	} else {
		report(true, "schema", fmt.Sprintf("v%d (%d applied migrations)", cur, func() int { m, _ := db.AppliedMigrations(ctx); return len(m) }()))
	}
	if err := db.IntegrityCheck(ctx); err != nil {
		report(false, "sqlite integrity", err.Error())
	} else {
		report(true, "sqlite integrity", "ok")
	}
	return doctorVault(ctx, db, &problems)
}

func doctorVault(ctx context.Context, db *database.DB, problems *int) error {
	m, err := vault.NewManager(ctx, db)
	if err != nil {
		fmt.Printf("[WARN] vault: %v\n", err)
		*problems++
		return fmt.Errorf("doctor found %d problem(s)", *problems)
	}
	st := m.Status(ctx)
	if !st.Initialized {
		fmt.Println("[INFO] vault: not initialized yet (set a password on first Dashboard launch)")
		return nil
	}
	fmt.Printf("[OK] vault: initialized, format v%d, currently locked, %d unlock method(s)\n", st.FormatVersion, st.SlotCount)
	slots, err := m.ListSlots(ctx)
	if err != nil {
		fmt.Printf("[WARN] vault slots: %v\n", err)
		*problems++
	} else {
		for _, sl := range slots {
			detail := sl.KindName + " / " + sl.Label
			if sl.KDF != "" {
				detail += " (" + sl.KDF + ")"
			}
			fmt.Printf("     - %s: %s\n", sl.ID, detail)
		}
	}
	capCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	for _, c := range m.Capabilities(capCtx) {
		if c.Available {
			fmt.Printf("[INFO] unlock capability %s: available — %s\n", c.Kind, c.Detail)
		} else {
			fmt.Printf("[INFO] unlock capability %s: unavailable — %s\n", c.Kind, c.Reason)
		}
	}
	if *problems > 0 {
		return fmt.Errorf("doctor found %d problem(s)", *problems)
	}
	return nil
}

func cmdBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	dataDirFlag := fs.String("data-dir", "", "data directory (default ~/.relaycat)")
	out := fs.String("out", "", "output backup file (default ./relaycat-backup-<timestamp>.rcbackup)")
	force := fs.Bool("force", false, "overwrite destination if it exists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dataDir := *dataDirFlag
	if dataDir == "" {
		dataDir = defaultDataDir()
	}
	absData, _ := filepath.Abs(dataDir)
	dest := *out
	if dest == "" {
		dest = backup.DefaultPath("")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	size, err := backup.Create(ctx, filepath.Join(absData, "relaycat.db"), dest, *force)
	if err != nil {
		return err
	}
	fmt.Printf("Backup written: %s (%d bytes, mode 0600)\n", dest, size)
	fmt.Println("The backup contains encrypted records only; no plaintext credentials or Vault password are included.")
	fmt.Println("Store the Vault password / recovery code separately — the backup cannot be unlocked without an unlock method.")
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	dataDirFlag := fs.String("data-dir", "", "data directory (default ~/.relaycat)")
	in := fs.String("in", "", "backup file to restore")
	force := fs.Bool("force", false, "replace an existing database (the old database is preserved as .pre-restore-*)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" {
		return errors.New("--in is required")
	}
	dataDir := *dataDirFlag
	if dataDir == "" {
		dataDir = defaultDataDir()
	}
	absData, _ := filepath.Abs(dataDir)
	if err := os.MkdirAll(absData, 0o700); err != nil {
		return fmt.Errorf("prepare data directory: %w", err)
	}
	dirLock, err := lockDataDir(absData)
	if err != nil {
		return err
	}
	defer dirLock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	old, err := backup.Restore(ctx, *in, filepath.Join(absData, "relaycat.db"), *force)
	if err != nil {
		return err
	}
	fmt.Printf("Restored database to %s (mode 0600)\n", filepath.Join(absData, "relaycat.db"))
	if old != "" {
		fmt.Printf("Previous database preserved at %s\n", old)
	}
	fmt.Println("Start relaycat serve and unlock with the Vault password or another registered unlock method.")
	return nil
}
