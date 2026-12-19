// Package remotehelper implements the root-owned privileged helper that runs
// only on RelayCat-managed Linux servers. It accepts a fixed allowlist of typed
// operations over stdin/stdout JSON; it never executes arbitrary shell input.
package remotehelper

import (
	"context"
	"net/http"
	"os/exec"
	"path/filepath"
	"time"

	"relaycat/internal/singbox"
)

// Paths are fixed, root-owned locations. Callers cannot supply paths.
type Paths struct {
	EtcDir        string
	ConfigDir     string
	ConfigPath    string
	SingBoxBin    string
	BackupDir     string
	BackupKeyPath string
	OwnedMarker   string
	RunDir        string
	ServiceName   string
}

// DefaultPaths returns the production layout.
func DefaultPaths() Paths {
	etc := "/etc/relaycat"
	return Paths{
		EtcDir:        etc,
		ConfigDir:     filepath.Join(etc, "sing-box"),
		ConfigPath:    filepath.Join(etc, "sing-box", "config.json"),
		SingBoxBin:    "/usr/local/libexec/relaycat/sing-box",
		BackupDir:     "/var/lib/relaycat/backups",
		BackupKeyPath: filepath.Join(etc, "backup.key"),
		OwnedMarker:   filepath.Join(etc, "relaycat-owned.json"),
		RunDir:        "/run",
		ServiceName:   "relaycat-sing-box.service",
	}
}

// VerifyOutcome is the result of end-to-end proxy verification.
type VerifyOutcome struct {
	Listener bool
	Proxy    bool
	TCP      bool
	UDP      bool
	Note     string
}

// VerifyFunc verifies a deployed server config. The production implementation
// runs a transient local sing-box SOCKS client against the live inbound and
// checks TCP and UDP echo through the encrypted SS2022 tunnel.
type VerifyFunc func(ctx context.Context, cfg *singbox.ServerConfig, host string) (VerifyOutcome, error)

// Runtime groups injectable side effects for tests.
type Runtime struct {
	Run        func(ctx context.Context, name string, args ...string) ([]byte, error)
	LookPath   func(file string) (string, error)
	HTTPClient *http.Client
	Verify     VerifyFunc
	Now        func() time.Time
}

func defaultRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.CombinedOutput()
}

func normalizeRuntime(rt Runtime) Runtime {
	if rt.Run == nil {
		rt.Run = defaultRun
	}
	if rt.LookPath == nil {
		rt.LookPath = defaultLookPath
	}
	if rt.HTTPClient == nil {
		rt.HTTPClient = &http.Client{Timeout: 3 * time.Minute}
	}
	if rt.Now == nil {
		rt.Now = time.Now
	}
	return rt
}

// Server executes helper operations.
type Server struct {
	Paths   Paths
	Runtime Runtime
	Backups *backupStore
}

// New creates a helper server with explicit paths and runtime.
func New(paths Paths, rt Runtime) *Server {
	rt = normalizeRuntime(rt)
	return &Server{
		Paths:   paths,
		Runtime: rt,
		Backups: &backupStore{dir: paths.BackupDir, keyPath: paths.BackupKeyPath, now: rt.Now},
	}
}

// NewProduction returns the helper configured for real servers.
func NewProduction() *Server {
	return New(DefaultPaths(), Runtime{})
}
